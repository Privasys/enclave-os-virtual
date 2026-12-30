package bootstrap

import (
	"errors"
	"fmt"
	"testing"
)

// The figure and the refusal come from one reading: where the figure says
// enough, the test is allowed, and just below it is not.
func TestMemoryFigure(t *testing.T) {
	prev := readMemInfo
	t.Cleanup(func() { readMemInfo = prev })
	for _, c := range []struct {
		kib, mib int
		enough   bool
	}{
		{2048 << 10, 2048, true},
		{2048<<10 - 1, 1792, false},
		{2304<<10 - 1, 2048, true},
		{2304 << 10, 2304, true},
		{255 << 10, 0, false},
	} {
		readMemInfo = func() ([]byte, error) {
			return fmt.Appendf(nil, "MemTotal:       16384000 kB\nMemFree:  1 kB\nMemAvailable:   %d kB\n", c.kib), nil
		}
		f, err := ReadMemoryFigure()
		if err != nil || *f != (MemoryFigure{TotalMiB: 16000, AvailableMiB: c.mib, NeededMiB: 2048}) {
			t.Errorf("%d KiB: %+v, %v", c.kib, f, err)
		}
		if err := EnoughMemoryToTestAKey(); (err == nil) != c.enough || err != nil && !errors.Is(err, ErrLowMemory) {
			t.Errorf("%d KiB: the test of a key: %v", c.kib, err)
		}
	}
	// No figure is not a figure of zero.
	for _, raw := range []string{"", "MemTotal: 8 kB\n", "MemAvailable: 9000000 kB\n", "MemTotal: 8 kB\nMemAvailable: x kB\n"} {
		readMemInfo = func() ([]byte, error) { return []byte(raw), nil }
		if f, err := ReadMemoryFigure(); err == nil || f != nil {
			t.Errorf("%q: %+v, %v", raw, f, err)
		}
	}
	readMemInfo = func() ([]byte, error) { return nil, errors.New("unreadable") }
	if f, err := ReadMemoryFigure(); err == nil || f != nil {
		t.Errorf("unreadable: %+v, %v", f, err)
	}
	if err := EnoughMemoryToTestAKey(); !errors.Is(err, ErrLowMemory) {
		t.Errorf("unreadable: %v", err)
	}
}
