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

func TestHoldsDataFailsClosed(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX shell")
	}
	for _, c := range []struct {
		desc   string
		exists bool
		probe  func() error
		holds  bool
		err    bool
	}{
		{"no LV", false, func() error { t.Fatal("probed without an LV"); return nil }, false, false},
		{"a header", true, func() error { return nil }, true, false},
		{"not LUKS (exit 1)", true, func() error { return exitErr(t, "1") }, false, false},
		{"wrong device (exit 4)", true, func() error { return exitErr(t, "4") }, true, true},
		{"busy (exit 5)", true, func() error { return exitErr(t, "5") }, true, true},
		{"no binary", true, func() error { return exec.ErrNotFound }, true, true},
	} {
		holds, err := holdsData(c.exists, c.probe, "app")
		if holds != c.holds || (err != nil) != c.err {
			t.Errorf("%s: holds %v err %v", c.desc, holds, err)
		}
		if err != nil && !strings.Contains(err.Error(), "counts as holding data") {
			t.Errorf("%s: message %v", c.desc, err)
		}
	}
}
