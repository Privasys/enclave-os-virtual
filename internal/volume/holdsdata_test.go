package volume

import (
	"errors"
	"os/exec"
	"runtime"
	"strings"
	"testing"
)

// exitErr returns a real *exec.ExitError with the given code, as run wraps it.
func exitErr(t *testing.T, code string) error {
	t.Helper()
	err := exec.Command("sh", "-c", "exit "+code).Run()
	if err == nil {
		t.Fatal("no error")
	}
	return errors.Join(errors.New("cryptsetup isLuks /dev/x"), err)
}

// withProbe replaces the cryptsetup probe for one test.
func withProbe(t *testing.T, err error) {
	t.Helper()
	oldProbe, oldRead := luksProbe, readStart
	luksProbe = func(string) error { return err }
	readStart = func(string) error { return nil }
	t.Cleanup(func() { luksProbe, readStart = oldProbe, oldRead })
}

func TestProbeHeaderOnlyTrustsDefiniteAnswers(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX shell")
	}
	for _, c := range []struct {
		desc  string
		err   error
		state headerState
		fails bool
	}{
		{"a header", nil, headerPresent, false},
		{"not LUKS (exit 1)", exitErr(t, "1"), headerAbsent, false},
		{"wrong device (exit 4)", exitErr(t, "4"), headerAbsent, true},
		{"busy (exit 5)", exitErr(t, "5"), headerAbsent, true},
		{"no binary", exec.ErrNotFound, headerAbsent, true},
	} {
		withProbe(t, c.err)
		s, err := probeHeader("/dev/x")
		if s != c.state || (err != nil) != c.fails {
			t.Errorf("%s: %v, %v", c.desc, s, err)
		}
	}
	// "Not LUKS" from a disk that cannot be read is no answer.
	withProbe(t, exitErr(t, "1"))
	readStart = func(string) error { return errors.New("EIO") }
	if _, err := probeHeader("/dev/x"); err == nil {
		t.Error("an unreadable header counts as absent")
	}
}

func TestHoldsDataFailsClosed(t *testing.T) {
	fail := errors.New("busy")
	for _, c := range []struct {
		desc      string
		exists    bool
		header    headerState
		headerErr error
		mark      mark
		markErr   error
		holds     bool
		err       bool
	}{
		{"no LV", false, headerPresent, fail, markNone, fail, false, false},
		{"a header", true, headerPresent, nil, markNone, fail, true, false},
		{"a header, still marked", true, headerPresent, nil, markIsReserved, nil, true, false},
		{"reserved, never formatted", true, headerAbsent, nil, markIsReserved, nil, false, false},
		{"no header and no mark", true, headerAbsent, nil, markNone, nil, true, true},
		{"no header, had one", true, headerAbsent, nil, markIsNoFS, nil, true, true},
		{"header check failed", true, headerAbsent, fail, markIsReserved, nil, true, true},
		{"mark unreadable", true, headerAbsent, nil, markNone, fail, true, true},
	} {
		holds, err := holdsData(c.exists,
			func() (headerState, error) { return c.header, c.headerErr },
			func() (mark, error) { return c.mark, c.markErr }, "app")
		if holds != c.holds || (err != nil) != c.err {
			t.Errorf("%s: holds %v err %v", c.desc, holds, err)
		}
		if err != nil && !strings.Contains(err.Error(), "counts as holding data") {
			t.Errorf("%s: message %v", c.desc, err)
		}
	}
}
