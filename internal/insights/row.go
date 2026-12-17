package insights

import (
	"encoding/binary"
	"errors"
)

// RowSize is the fixed size of one stored row (plan section 6): a key of
// indexes into the vocabulary, then four counters. It was 32 bytes until the
// beacon's regions and via were added (2026-12-17); the store's magic changed
// with it, so a store of the old size is unreadable and moved aside.
const RowSize = 40

// Source says where a row's counts came from (plan section 4).
type Source uint8

const (
	SourceNone     Source = 0 // an empty row
	SourceRequest  Source = 1 // 4a: measured by the runtime
	SourceApp      Source = 2 // 4c: the app's own counts
	SourceBeacon   Source = 3 // 4d: page beacons
	SourceOverflow Source = 255
)

// Status classes for 4a.
const (
	Status2xx uint8 = 2
	Status3xx uint8 = 3
	Status4xx uint8 = 4
	Status5xx uint8 = 5
)

// LatencyBucket maps a duration in milliseconds to the plan's buckets:
// under 50 ms, 200 ms, 1 s, 5 s, more (0 to 4).
func LatencyBucket(ms int64) uint8 {
	switch {
	case ms < 50:
		return 0
	case ms < 200:
		return 1
	case ms < 1000:
		return 2
	case ms < 5000:
		return 3
	default:
		return 4
	}
}

// StatusClass maps an HTTP status to its class (0 when out of range).
func StatusClass(code int) uint8 {
	if code < 200 || code > 599 {
		return 0
	}
	return uint8(code / 100)
}

// Key identifies a row. Every field is a small index, so no label can carry
// anything the vocabulary did not declare.
type Key struct {
	Source   Source
	Route    uint8
	Status   uint8
	Latency  uint8
	SignedIn bool
	Dims     [MaxDimensions]uint8
	Kind     uint8
	Action   uint8
	Outcome  uint8
	// From and To are a beacon move's regions (0: none); Via is the route a
	// person came back from (0: none, ViaOther for a path the routes do not
	// name).
	From  uint8
	To    uint8
	Via   uint8
	Vocab uint16 // the vocabulary version the row was counted under
}

// Counters are a row's figures. Senders is the number of distinct senders
// (in a daily slot) or the sum of passing day-rows' senders (in a weekly
// slot: sender-days).
type Counters struct {
	Count   uint32
	Senders uint32
	Visible uint32 // seconds visible (beacons)
	Active  uint32 // seconds active (beacons)
}

func (c *Counters) add(o Counters) {
	c.Count = satAdd(c.Count, o.Count)
	c.Senders = satAdd(c.Senders, o.Senders)
	c.Visible = satAdd(c.Visible, o.Visible)
	c.Active = satAdd(c.Active, o.Active)
}

func satAdd(a, b uint32) uint32 {
	if s := a + b; s >= a {
		return s
	}
	return ^uint32(0)
}

// encode writes the row into b (RowSize bytes).
func encodeRow(b []byte, k Key, c Counters) {
	_ = b[RowSize-1]
	b[0] = byte(k.Source)
	b[1] = k.Route
	b[2] = k.Status
	b[3] = k.Latency
	if k.SignedIn {
		b[4] = 1
	} else {
		b[4] = 0
	}
	copy(b[5:9], k.Dims[:])
	b[9] = k.Kind
	b[10] = k.Action
	b[11] = k.Outcome
	binary.LittleEndian.PutUint16(b[12:14], k.Vocab)
	b[14], b[15], b[16] = k.From, k.To, k.Via
	clear(b[17:24]) // reserved
	binary.LittleEndian.PutUint32(b[24:28], c.Count)
	binary.LittleEndian.PutUint32(b[28:32], c.Senders)
	binary.LittleEndian.PutUint32(b[32:36], c.Visible)
	binary.LittleEndian.PutUint32(b[36:40], c.Active)
}

var errBadRow = errors.New("insights: malformed row")

func decodeRow(b []byte) (Key, Counters, error) {
	if len(b) != RowSize {
		return Key{}, Counters{}, errBadRow
	}
	if b[4] > 1 || !allZero(b[17:24]) {
		return Key{}, Counters{}, errBadRow
	}
	var k Key
	k.Source = Source(b[0])
	k.Route, k.Status, k.Latency = b[1], b[2], b[3]
	k.SignedIn = b[4] == 1
	copy(k.Dims[:], b[5:9])
	k.Kind, k.Action, k.Outcome = b[9], b[10], b[11]
	k.Vocab = binary.LittleEndian.Uint16(b[12:14])
	k.From, k.To, k.Via = b[14], b[15], b[16]
	c := Counters{
		Count:   binary.LittleEndian.Uint32(b[24:28]),
		Senders: binary.LittleEndian.Uint32(b[28:32]),
		Visible: binary.LittleEndian.Uint32(b[32:36]),
		Active:  binary.LittleEndian.Uint32(b[36:40]),
	}
	return k, c, nil
}

// table is one slot's rows: at most rows-1 keys, then one overflow row that
// takes every key once the table is full (plan section 6).
type table struct {
	rows     int
	keys     []Key
	counters []Counters
	index    map[Key]int
	overflow Counters
}

func newTable(rows int) *table {
	return &table{rows: rows, index: map[Key]int{}}
}

// add counts c under k, into the overflow row when the table is full.
// It reports whether k had a row of its own.
func (t *table) add(k Key, c Counters) bool {
	if i, ok := t.index[k]; ok {
		t.counters[i].add(c)
		return true
	}
	if len(t.keys) < t.rows-1 {
		t.index[k] = len(t.keys)
		t.keys = append(t.keys, k)
		t.counters = append(t.counters, c)
		return true
	}
	t.overflow.add(c)
	return false
}

// encode writes the table as exactly rows*RowSize bytes; unused rows are
// zero (SourceNone).
func (t *table) encode() []byte {
	b := make([]byte, t.rows*RowSize)
	for i, k := range t.keys {
		encodeRow(b[i*RowSize:], k, t.counters[i])
	}
	if t.overflow != (Counters{}) {
		encodeRow(b[(t.rows-1)*RowSize:], Key{Source: SourceOverflow}, t.overflow)
	}
	return b
}

func decodeTable(b []byte, rows int) (*table, error) {
	if len(b) != rows*RowSize {
		return nil, errBadRow
	}
	t := newTable(rows)
	for i := 0; i < rows; i++ {
		k, c, err := decodeRow(b[i*RowSize : (i+1)*RowSize])
		if err != nil {
			return nil, err
		}
		switch {
		case k.Source == SourceNone:
			if c != (Counters{}) {
				return nil, errBadRow
			}
		case k.Source == SourceOverflow:
			if i != rows-1 {
				return nil, errBadRow
			}
			t.overflow = c
		case i == rows-1:
			return nil, errBadRow // the last row is the overflow row only
		default:
			if _, dup := t.index[k]; dup {
				return nil, errBadRow
			}
			t.index[k] = len(t.keys)
			t.keys = append(t.keys, k)
			t.counters = append(t.counters, c)
		}
	}
	return t, nil
}

// ViaOther is the via index of a path the declared routes do not name.
const ViaOther uint8 = 255

func allZero(b []byte) bool {
	for _, x := range b {
		if x != 0 {
			return false
		}
	}
	return true
}
