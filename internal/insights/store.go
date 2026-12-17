package insights

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"hash/crc32"
	"io"
)

// Ring geometry (plan section 6): 90 daily slots, then 92 weekly slots,
// about two years, plus one scratch slot for atomic slot writes.
const (
	DailySlots   = 90
	WeeklySlots  = 92
	TotalSlots   = DailySlots + WeeklySlots
	headerSize   = 4096
	headerCopies = 2
	dataStart    = headerSize * headerCopies
)

// magic names the store format; 002 has 40-byte rows (RowSize).
var magic = [8]byte{'P', 'V', 'I', 'N', 'S', '0', '0', '2'}

// FileSize is the exact size of a store for rowsPerSlot rows: two header
// copies, the slots and the scratch slot. It never grows.
func FileSize(rowsPerSlot int) int64 {
	return int64(dataStart) + int64(TotalSlots+1)*int64(rowsPerSlot)*RowSize
}

// File is what the store needs of its file: positioned reads and writes and
// a durable sync. The size is fixed at creation.
type File interface {
	io.ReaderAt
	io.WriterAt
	Sync() error
}

// header is the store's state. Stamps hold, per slot, the day (daily) or
// week (weekly) number it holds, plus one: 0 is an empty slot.
type header struct {
	gen         uint64
	rowsPerSlot uint32
	stamps      [TotalSlots]uint32
	// pending is the slot (plus one) the scratch slot is being copied to; 0
	// when none. pendingCRC is the scratch's checksum.
	pending      uint32
	pendingCRC   uint32
	pendingStamp uint32
}

func (h *header) encode() []byte {
	b := make([]byte, headerSize)
	copy(b[0:8], magic[:])
	binary.LittleEndian.PutUint64(b[8:16], h.gen)
	binary.LittleEndian.PutUint32(b[16:20], h.rowsPerSlot)
	binary.LittleEndian.PutUint32(b[20:24], h.pending)
	binary.LittleEndian.PutUint32(b[24:28], h.pendingCRC)
	binary.LittleEndian.PutUint32(b[28:32], h.pendingStamp)
	for i, s := range h.stamps {
		binary.LittleEndian.PutUint32(b[64+4*i:], s)
	}
	binary.LittleEndian.PutUint32(b[headerSize-4:], crc32.ChecksumIEEE(b[:headerSize-4]))
	return b
}

func decodeHeader(b []byte) (*header, bool) {
	if len(b) != headerSize || !bytes.Equal(b[0:8], magic[:]) {
		return nil, false
	}
	if crc32.ChecksumIEEE(b[:headerSize-4]) != binary.LittleEndian.Uint32(b[headerSize-4:]) {
		return nil, false
	}
	h := &header{
		gen:          binary.LittleEndian.Uint64(b[8:16]),
		rowsPerSlot:  binary.LittleEndian.Uint32(b[16:20]),
		pending:      binary.LittleEndian.Uint32(b[20:24]),
		pendingCRC:   binary.LittleEndian.Uint32(b[24:28]),
		pendingStamp: binary.LittleEndian.Uint32(b[28:32]),
	}
	for i := range h.stamps {
		h.stamps[i] = binary.LittleEndian.Uint32(b[64+4*i:])
	}
	return h, true
}

// Store is the fixed-size ring on one file. It is not safe for concurrent
// use; the Counter serialises access.
type Store struct {
	f    File
	rows int
	h    *header
}

// ErrUnreadable is a store whose headers are both invalid or whose geometry
// does not match: the caller moves it aside and reserves a fresh one.
var ErrUnreadable = errors.New("insights: store unreadable")

// Format writes an empty store over f (which must already be FileSize long).
func Format(f File, rowsPerSlot int) (*Store, error) {
	s := &Store{f: f, rows: rowsPerSlot, h: &header{rowsPerSlot: uint32(rowsPerSlot)}}
	zero := make([]byte, rowsPerSlot*RowSize)
	for i := 0; i <= TotalSlots; i++ {
		if _, err := f.WriteAt(zero, s.slotOffset(i)); err != nil {
			return nil, fmt.Errorf("insights: format: %w", err)
		}
	}
	for c := 0; c < headerCopies; c++ {
		s.h.gen = uint64(c + 1)
		if _, err := f.WriteAt(s.h.encode(), int64(c*headerSize)); err != nil {
			return nil, fmt.Errorf("insights: format: %w", err)
		}
	}
	if err := f.Sync(); err != nil {
		return nil, fmt.Errorf("insights: format: %w", err)
	}
	return s, nil
}

// Open reads a store and finishes any slot copy a crash interrupted.
func Open(f File, rowsPerSlot int) (*Store, error) {
	var best *header
	for c := 0; c < headerCopies; c++ {
		b := make([]byte, headerSize)
		if _, err := f.ReadAt(b, int64(c*headerSize)); err != nil {
			continue
		}
		if h, ok := decodeHeader(b); ok && (best == nil || h.gen > best.gen) {
			best = h
		}
	}
	if best == nil || int(best.rowsPerSlot) != rowsPerSlot {
		return nil, ErrUnreadable
	}
	s := &Store{f: f, rows: rowsPerSlot, h: best}
	if best.pending != 0 {
		if err := s.recover(); err != nil {
			return nil, err
		}
	}
	return s, nil
}

func (s *Store) slotOffset(i int) int64 {
	return int64(dataStart) + int64(i)*int64(s.rows)*RowSize
}

const scratch = TotalSlots

// recover finishes an interrupted copy: if the scratch slot holds what the
// header says, it is copied to its slot; otherwise the slot was never
// touched (the header is written only after the scratch is durable), so the
// copy is dropped.
func (s *Store) recover() error {
	slot := int(s.h.pending) - 1
	if slot < 0 || slot >= TotalSlots {
		return ErrUnreadable
	}
	b := make([]byte, s.rows*RowSize)
	if _, err := s.f.ReadAt(b, s.slotOffset(scratch)); err != nil {
		return fmt.Errorf("insights: recover: %w", err)
	}
	if crc32.ChecksumIEEE(b) == s.h.pendingCRC {
		if _, err := s.f.WriteAt(b, s.slotOffset(slot)); err != nil {
			return fmt.Errorf("insights: recover: %w", err)
		}
		if err := s.f.Sync(); err != nil {
			return err
		}
		s.h.stamps[slot] = s.h.pendingStamp
	}
	s.h.pending, s.h.pendingCRC, s.h.pendingStamp = 0, 0, 0
	return s.writeHeader()
}

func (s *Store) writeHeader() error {
	s.h.gen++
	copyIdx := int(s.h.gen % headerCopies)
	if _, err := s.f.WriteAt(s.h.encode(), int64(copyIdx*headerSize)); err != nil {
		return fmt.Errorf("insights: header: %w", err)
	}
	return s.f.Sync()
}

// writeSlot replaces slot i with t, stamped stamp, atomically: the bytes go
// to the scratch slot first, then the header records the copy, then the
// slot is overwritten in place. A crash at any point leaves the old slot or
// the new one, never a mix.
func (s *Store) writeSlot(i int, t *table, stamp uint32) error {
	b := t.encode()
	if _, err := s.f.WriteAt(b, s.slotOffset(scratch)); err != nil {
		return fmt.Errorf("insights: write: %w", err)
	}
	if err := s.f.Sync(); err != nil {
		return err
	}
	s.h.pending, s.h.pendingCRC, s.h.pendingStamp = uint32(i+1), crc32.ChecksumIEEE(b), stamp
	if err := s.writeHeader(); err != nil {
		return err
	}
	if _, err := s.f.WriteAt(b, s.slotOffset(i)); err != nil {
		return fmt.Errorf("insights: write: %w", err)
	}
	if err := s.f.Sync(); err != nil {
		return err
	}
	s.h.stamps[i] = stamp
	s.h.pending, s.h.pendingCRC, s.h.pendingStamp = 0, 0, 0
	return s.writeHeader()
}

func (s *Store) readSlot(i int) (*table, error) {
	b := make([]byte, s.rows*RowSize)
	if _, err := s.f.ReadAt(b, s.slotOffset(i)); err != nil {
		return nil, fmt.Errorf("insights: read: %w", err)
	}
	t, err := decodeTable(b, s.rows)
	if err != nil {
		return nil, ErrUnreadable
	}
	return t, nil
}

// DailySlot and WeeklySlot place a day (days since the Unix epoch, UTC) and
// its week in the ring. Weeks start on Monday (day 0 was a Thursday).
func DailySlot(day uint32) int   { return int(day % DailySlots) }
func WeekOf(day uint32) uint32   { return (day + 3) / 7 }
func WeeklySlot(week uint32) int { return DailySlots + int(week%WeeklySlots) }

// Day loads the stored table for day, or an empty one when its slot holds
// another day.
func (s *Store) Day(day uint32) (*table, error) {
	i := DailySlot(day)
	if s.h.stamps[i] != day+1 {
		return newTable(s.rows), nil
	}
	return s.readSlot(i)
}

// PutDay stores day's table. When its slot still holds an older day, that
// day is first folded into its week (passing rows only, plan section 5).
func (s *Store) PutDay(day uint32, t *table, threshold uint32) error {
	i := DailySlot(day)
	if old := s.h.stamps[i]; old != 0 && old != day+1 {
		if old-1 > day {
			return errors.New("insights: refusing to overwrite a later day")
		}
		if err := s.fold(old-1, threshold); err != nil {
			return err
		}
	}
	return s.writeSlot(i, t, day+1)
}

// fold adds a day's passing rows into its week's slot. A held day-row never
// feeds any total.
func (s *Store) fold(day uint32, threshold uint32) error {
	src, err := s.readSlot(DailySlot(day))
	if err != nil {
		return err
	}
	week := WeekOf(day)
	wi := WeeklySlot(week)
	dst := newTable(s.rows)
	if s.h.stamps[wi] == week+1 {
		if dst, err = s.readSlot(wi); err != nil {
			return err
		}
	}
	for j, k := range src.keys {
		if src.counters[j].Senders >= threshold {
			dst.add(k, src.counters[j])
		}
	}
	dst.overflow.add(src.overflow)
	return s.writeSlot(wi, dst, week+1)
}

// Stamp reports what slot i holds (day or week number plus one, 0 empty).
func (s *Store) Stamp(i int) uint32 { return s.h.stamps[i] }
