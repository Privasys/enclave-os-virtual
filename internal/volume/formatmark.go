package volume

import (
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"strings"
	"time"

	"go.uber.org/zap"
	"golang.org/x/sys/unix"
)

// The format mark: the only thing that lets Create format a volume it finds.
//
// A volume is created in steps (LV, LUKS header, filesystem) and any of them
// may be the last one a crash allows. The next attempt must finish the job,
// but "no header" and "no filesystem" are also what a damaged or briefly
// unreadable disk looks like, and formatting that one destroys an app's data.
// So the LV carries an LVM tag that says how far its creation got:
//
//	markReserved  the LV exists, nothing was ever written on it
//	markNoFS      it has a LUKS header, and no filesystem was ever finished
//	(none)        the volume is complete, or older than the marks: whatever
//	              it looks like, it is NEVER formatted
//
// lvcreate sets the first tag in the same LVM transaction that creates the
// LV; the second replaces it, in one transaction too, once luksFormat is done
// and before mkfs starts; it is removed only after the filesystem was written,
// flushed and read back.
//
// The tags live in the LVM metadata, on a disk the host controls: they protect
// against accidents, not against the host, which can destroy data anyway.
const (
	markReserved = "eov_reserved"
	markNoFS     = "eov_no_filesystem"
)

// mark is what an LV's tags say about its creation.
type mark int

const (
	markNone mark = iota
	markIsReserved
	markIsNoFS
)

// parseMark reads the output of `lvs -o lv_tags`. Both marks at once is a
// state no code here writes: an error.
func parseMark(tags string) (mark, error) {
	var reserved, noFS bool
	for _, t := range strings.Split(strings.TrimSpace(tags), ",") {
		switch strings.TrimSpace(t) {
		case markReserved:
			reserved = true
		case markNoFS:
			noFS = true
		}
	}
	switch {
	case reserved && noFS:
		return markNone, errors.New("volume: the LV carries both format marks")
	case reserved:
		return markIsReserved, nil
	case noFS:
		return markIsNoFS, nil
	}
	return markNone, nil
}

// readMark reads an LV's mark. An error is never "no mark".
func readMark(lvName string) (mark, error) {
	cmd := exec.Command("lvs", "--noheadings", "-o", "lv_tags", VGName+"/"+lvName)
	cmd.Env = lvmEnv(os.Environ(), "lvs")
	out, err := cmd.Output()
	if err != nil {
		return markNone, fmt.Errorf("volume: read the format mark of %s: %w", lvName, err)
	}
	return parseMark(string(out))
}

// headerState is what is known about an LV's LUKS header.
type headerState int

const (
	headerPresent headerState = iota
	// headerAbsent: cryptsetup answered "not LUKS". A damaged header gives
	// that answer too.
	headerAbsent
)

// probeHeader asks cryptsetup whether lvPath carries a LUKS header. Only its
// definite answers count: a read error, a busy device or a missing binary is
// an error, never "no header".
func probeHeader(lvPath string) (headerState, error) {
	err := luksProbe(lvPath)
	if err == nil {
		return headerPresent, nil
	}
	var ee *exec.ExitError
	if errors.As(err, &ee) && ee.ExitCode() == notLuksExit {
		// cryptsetup gives the same answer when it cannot READ the header
		// (seen with 2.8.4 on a device that only returns errors), so the
		// bytes are read here too.
		if rerr := readStart(lvPath); rerr != nil {
			return headerAbsent, fmt.Errorf("the start of the disk cannot be read: %w", rerr)
		}
		return headerAbsent, nil
	}
	return headerAbsent, fmt.Errorf("the LUKS header check failed: %w", err)
}

// headerArea is where a LUKS2 header and its copy live, with their key slots.
const headerArea = 16 << 20

// readStart reads the header area of a device, past the page cache; tests
// replace it.
var readStart = func(path string) error {
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()
	if err := unix.Fadvise(int(f.Fd()), 0, headerArea, unix.FADV_DONTNEED); err != nil {
		return err
	}
	_, err = io.Copy(io.Discard, io.LimitReader(f, headerArea))
	return err
}

// mayFormat decides whether an LV found on disk may get a LUKS header. nil
// with format=false: it has one, use it. An error: leave the disk alone.
func mayFormat(header headerState, headerErr error, m mark) (format bool, err error) {
	if headerErr != nil {
		return false, headerErr
	}
	if header == headerPresent {
		return false, nil
	}
	if m != markIsReserved {
		return false, errors.New("the volume exists, carries no readable LUKS header and is not marked as never formatted: its header may be damaged")
	}
	return true, nil
}

// mayMakeFS decides whether an opened volume that already had its header may
// get a filesystem. A header under markReserved is a crash between luksFormat
// and the change of mark: no mkfs ever ran there either.
func mayMakeFS(hasFS bool, fsErr error, m mark) (makeFS bool, err error) {
	if fsErr == nil && hasFS {
		return false, nil
	}
	if m != markNone {
		// Never written sectors read as an error on dm-integrity, so with a
		// mark an error is the expected answer.
		return true, nil
	}
	if fsErr != nil {
		return false, fmt.Errorf("the start of the volume cannot be read: %w", fsErr)
	}
	return false, errors.New("the volume opens but carries no ext4 filesystem, and is not marked as unfinished: its data may be damaged")
}

// refuse is the error of a volume that is left as it is.
func (m *Manager) refuse(name, lvName string, why error) error {
	m.log.Error("REFUSING the volume: nothing was written to it",
		zap.String("container", name), zap.String("lv", lvName), zap.Error(why))
	return fmt.Errorf("volume: %q refused, nothing was written to it: %w. The disk may be damaged or briefly unreadable; to deliberately DISCARD the volume, delete it via the volumes API and redeploy", name, why)
}

// ErrKeyUnproven: a volume with no data yet was not prepared, because too few
// vaults answered to show that its key is the right one. Trying again later is
// safe.
var ErrKeyUnproven = errors.New("too few vaults answered to prove the volume's key, so the empty volume was not prepared; nothing was written, try again when every vault answers")

func (m *Manager) refuseUnproven(name string) error {
	m.log.Error("REFUSING to prepare a new volume under a key that nothing proves", zap.String("container", name))
	return fmt.Errorf("volume: %q: %w", name, ErrKeyUnproven)
}

// setNoFS moves an LV from markReserved to markNoFS in one LVM transaction.
func setNoFS(lvName string) error {
	return run("lvchange", "--addtag", markNoFS, "--deltag", markReserved, VGName+"/"+lvName)
}

// clearMarks declares the volume complete.
func clearMarks(lvName string) error {
	return run("lvchange", "--deltag", markNoFS, "--deltag", markReserved, VGName+"/"+lvName)
}

// commitFS flushes a filesystem just made, reads it back, and only then
// removes the mark.
func commitFS(lvName, mapperPath string) error {
	f, err := os.OpenFile(mapperPath, os.O_RDWR, 0)
	if err != nil {
		return fmt.Errorf("flush the new filesystem: %w", err)
	}
	serr := f.Sync()
	if cerr := f.Close(); serr == nil {
		serr = cerr
	}
	if serr != nil {
		return fmt.Errorf("flush the new filesystem: %w", serr)
	}
	ok, err := hasExt4(mapperPath)
	if err != nil {
		return fmt.Errorf("read the new filesystem back: %w", err)
	}
	if !ok {
		return errors.New("the new filesystem does not read back")
	}
	if err := clearMarks(lvName); err != nil {
		return fmt.Errorf("remove the format mark: %w", err)
	}
	return nil
}

// now is time.Now; tests replace it.
var now = time.Now

// luksFormatArgs is how a volume is formatted; the tests on a kernel without
// dm-integrity leave that layer out.
//
// aes-xts-plain64 is not an AEAD cipher, so the integrity layer is
// hmac-sha256: per-sector authenticated encryption through dm-integrity tags.
//
// 4096-byte sectors keep the mapped device 4k-aligned, so the page cache never
// read-modify-writes a partial tail page. With 512-byte sectors the integrity
// tags leave a tail that is not 4k-aligned, and the RMW read of never-written
// sectors fails with INTEGRITY AEAD ERROR -> EIO at the end of mkfs (large
// volumes hit it; small ones dodge it by the luck of their alignment). Also 8x
// fewer hmac tags.
var luksFormatArgs = []string{
	"--type", "luks2",
	"--cipher", "aes-xts-plain64",
	"--key-size", "512",
	"--hash", "sha256",
	"--integrity", "hmac-sha256",
	"--sector-size", "4096",
	"--iter-time", "2000",
	"--key-file=-",
	"--batch-mode",
}
