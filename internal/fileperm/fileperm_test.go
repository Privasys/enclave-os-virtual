package fileperm

import (
	"os"
	"path/filepath"
	"runtime"
	"testing"
)

func TestTighten(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX modes")
	}
	dir := t.TempDir()
	for _, c := range []struct {
		mode    os.FileMode
		changed bool
	}{
		{0o644, true},
		{0o640, true},
		{0o604, true},
		{0o600, false},
		{0o400, false},
	} {
		p := filepath.Join(dir, "f")
		os.Remove(p)
		if err := os.WriteFile(p, []byte("x"), c.mode); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(p, c.mode); err != nil {
			t.Fatal(err)
		}
		old, changed, err := Tighten(p)
		if err != nil || old != c.mode || changed != c.changed {
			t.Errorf("%o: old %o changed %v err %v", c.mode, old, changed, err)
		}
		fi, _ := os.Stat(p)
		if c.changed && fi.Mode().Perm() != OwnerOnly {
			t.Errorf("%o: now %o", c.mode, fi.Mode().Perm())
		}
		if !c.changed && fi.Mode().Perm() != c.mode {
			t.Errorf("%o: changed to %o", c.mode, fi.Mode().Perm())
		}
	}
}

func TestTightenMissingIsNoError(t *testing.T) {
	if _, changed, err := Tighten(filepath.Join(t.TempDir(), "none")); err != nil || changed {
		t.Fatalf("changed %v err %v", changed, err)
	}
}

func TestTightenRefusesASymlink(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX symlinks")
	}
	dir := t.TempDir()
	target := filepath.Join(dir, "target")
	if err := os.WriteFile(target, []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(target, 0o644); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(dir, "link")
	if err := os.Symlink(target, link); err != nil {
		t.Fatal(err)
	}
	if _, changed, err := Tighten(link); err == nil || changed {
		t.Fatalf("a symlink was accepted: changed %v err %v", changed, err)
	}
	if fi, _ := os.Stat(target); fi.Mode().Perm() != 0o644 {
		t.Fatalf("the link's target was changed to %o", fi.Mode().Perm())
	}
}
