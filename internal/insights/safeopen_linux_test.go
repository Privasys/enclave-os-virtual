//go:build linux

package insights

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"

	"golang.org/x/sys/unix"
)

func requireRoot(t *testing.T) {
	t.Helper()
	if os.Geteuid() != 0 {
		// The CI root step sets this: there a skip would look green while
		// the safe-open checks never ran.
		if os.Getenv("PRIVASYS_ROOT_TESTS") == "1" {
			t.Fatal("must run as root here (PRIVASYS_ROOT_TESTS=1)")
		}
		t.Skip("needs root: the store checks root ownership")
	}
}

func reopen(t *testing.T, root string, rows int) (*os.File, []string) {
	t.Helper()
	f, s, moved, err := OpenOnVolume(root, rows)
	if err != nil {
		t.Fatalf("open: %v (moved %v)", err, moved)
	}
	if s == nil {
		t.Fatal("no store")
	}
	st, _ := f.Stat()
	if st.Size() != FileSize(rows) {
		t.Fatalf("size %d, want %d", st.Size(), FileSize(rows))
	}
	return f, moved
}

func TestReserveAndReopen(t *testing.T) {
	requireRoot(t)
	root := t.TempDir()
	f, moved := reopen(t, root, 10)
	f.Close()
	if len(moved) != 0 {
		t.Errorf("moved on a fresh volume: %v", moved)
	}
	f, moved = reopen(t, root, 10)
	f.Close()
	if len(moved) != 0 {
		t.Errorf("moved on reopen: %v", moved)
	}
	st, _ := os.Stat(filepath.Join(root, DirName, FileName))
	if st.Mode().Perm() != 0o600 {
		t.Errorf("mode %v", st.Mode().Perm())
	}
}

// Each safe-write rule: whatever the app left at the store's paths is moved
// aside, never followed or written through.
func TestUnsafePathsAreMovedAside(t *testing.T) {
	requireRoot(t)
	outside := t.TempDir()
	target := filepath.Join(outside, "victim")
	os.WriteFile(target, []byte("keep me"), 0o644)

	cases := map[string]func(root string){
		"symlinked directory": func(root string) {
			os.Symlink(outside, filepath.Join(root, DirName))
		},
		"symlinked file": func(root string) {
			os.Mkdir(filepath.Join(root, DirName), 0o700)
			os.Symlink(target, filepath.Join(root, DirName, FileName))
		},
		"hard-linked file": func(root string) {
			os.Mkdir(filepath.Join(root, DirName), 0o700)
			other := filepath.Join(root, "app-file")
			os.WriteFile(other, make([]byte, FileSize(10)), 0o600)
			os.Link(other, filepath.Join(root, DirName, FileName))
		},
		"file owned by another user": func(root string) {
			os.Mkdir(filepath.Join(root, DirName), 0o700)
			p := filepath.Join(root, DirName, FileName)
			os.WriteFile(p, make([]byte, FileSize(10)), 0o600)
			os.Chown(p, 1000, 1000)
		},
		"directory owned by another user": func(root string) {
			p := filepath.Join(root, DirName)
			os.Mkdir(p, 0o777)
			os.Chown(p, 1000, 1000)
		},
		"directory is a file": func(root string) {
			os.WriteFile(filepath.Join(root, DirName), []byte("x"), 0o600)
		},
		// Opened without blocking, refused by its type, moved aside.
		"file is a FIFO": func(root string) {
			os.Mkdir(filepath.Join(root, DirName), 0o700)
			syscall.Mkfifo(filepath.Join(root, DirName, FileName), 0o600)
		},
	}
	for name, setup := range cases {
		t.Run(name, func(t *testing.T) {
			root := t.TempDir()
			setup(root)
			f, moved := reopen(t, root, 10)
			f.Close()
			if len(moved) == 0 {
				t.Error("nothing was moved aside")
			}
			if b, _ := os.ReadFile(target); string(b) != "keep me" {
				t.Fatal("a file outside the volume was written")
			}
			st, err := os.Lstat(filepath.Join(root, DirName, FileName))
			if err != nil || !st.Mode().IsRegular() {
				t.Fatalf("no fresh regular store: %v", err)
			}
			if sys := st.Sys().(*syscall.Stat_t); sys.Uid != 0 || sys.Nlink != 1 {
				t.Errorf("fresh store uid %d nlink %d", sys.Uid, sys.Nlink)
			}
		})
	}
}

// Another geometry (rows_per_slot changed) is kept aside, never merged.
func TestOtherGeometryMovedAside(t *testing.T) {
	requireRoot(t)
	root := t.TempDir()
	f, _ := reopen(t, root, 10)
	f.Close()
	f, moved := reopen(t, root, 20)
	f.Close()
	if len(moved) != 2 || !strings.Contains(moved[0], "another size") || !strings.Contains(moved[1], "removed") {
		t.Fatalf("moved %v", moved)
	}
	if left, _ := filepath.Glob(filepath.Join(root, DirName, FileName+".bad-*")); len(left) != 0 {
		t.Fatalf("a moved-aside store was kept: %v", left)
	}
}

// A volume too small for the store refuses with ErrNoRoom and leaves no
// partial file behind.
func TestFullVolumeRefused(t *testing.T) {
	requireRoot(t)
	root := t.TempDir()
	if err := unix.Mount("tmpfs", root, "tmpfs", 0, "size=1m"); err != nil {
		t.Skipf("tmpfs mount: %v", err)
	}
	defer unix.Unmount(root, 0)
	_, _, _, err := OpenOnVolume(root, 20000)
	if !errors.Is(err, ErrNoRoom) {
		t.Fatalf("err = %v, want ErrNoRoom", err)
	}
	if _, err := os.Lstat(filepath.Join(root, DirName, FileName)); err == nil {
		t.Error("a partial store was left behind")
	}
}

// PrepareDir leaves a root-owned plain directory for the mask to cover,
// setting aside anything else an app may have put there first.
func TestPrepareDir(t *testing.T) {
	requireRoot(t)
	outside := t.TempDir()
	for name, setup := range map[string]func(root string){
		"absent":                func(string) {},
		"already right":         func(root string) { os.Mkdir(filepath.Join(root, DirName), 0o700) },
		"a symlink":             func(root string) { os.Symlink(outside, filepath.Join(root, DirName)) },
		"a file":                func(root string) { os.WriteFile(filepath.Join(root, DirName), []byte("x"), 0o600) },
		"owned by another user": func(root string) { p := filepath.Join(root, DirName); os.Mkdir(p, 0o777); os.Chown(p, 1000, 1000) },
	} {
		t.Run(name, func(t *testing.T) {
			root := t.TempDir()
			setup(root)
			if _, err := PrepareDir(root); err != nil {
				t.Fatal(err)
			}
			st, err := os.Lstat(filepath.Join(root, DirName))
			if err != nil || !st.IsDir() || st.Mode()&os.ModeSymlink != 0 {
				t.Fatalf("not a plain directory: %v %v", st, err)
			}
			if sys := st.Sys().(*syscall.Stat_t); sys.Uid != 0 {
				t.Fatalf("owned by %d", sys.Uid)
			}
		})
	}
}

// A store in the old format (32-byte rows, magic PVINS001) is never read as
// the new one: it is unreadable, moved aside, and removed once the fresh
// store is in place.
func TestOldFormatStoreIsReplaced(t *testing.T) {
	requireRoot(t)
	root := t.TempDir()
	f, _ := reopen(t, root, 10)
	old := make([]byte, headerSize)
	copy(old, "PVINS001")
	for c := 0; c < headerCopies; c++ {
		if _, err := f.WriteAt(old, int64(c*headerSize)); err != nil {
			t.Fatal(err)
		}
	}
	f.Close()
	f, moved := reopen(t, root, 10)
	f.Close()
	if len(moved) != 2 || !strings.Contains(moved[0], "unreadable") || !strings.Contains(moved[1], "removed") {
		t.Fatalf("moved %v", moved)
	}
}

// Pruning never follows what an app may have planted under the aside name: a
// symlink is removed itself and its target is untouched, and a directory is
// left in place.
func TestPruneAsideNeverFollows(t *testing.T) {
	requireRoot(t)
	root := t.TempDir()
	f, _ := reopen(t, root, 10)
	f.Close()
	outside := filepath.Join(t.TempDir(), "keep")
	if err := os.WriteFile(outside, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	dir := filepath.Join(root, DirName)
	if err := os.Symlink(outside, filepath.Join(dir, FileName+".bad-1")); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(filepath.Join(dir, FileName+".bad-2"), 0o700); err != nil {
		t.Fatal(err)
	}
	f, moved := reopen(t, root, 10)
	f.Close()
	if _, err := os.Stat(outside); err != nil {
		t.Fatal("the symlink's target was removed")
	}
	if _, err := os.Lstat(filepath.Join(dir, FileName+".bad-1")); err == nil {
		t.Fatal("the symlink was kept")
	}
	if _, err := os.Lstat(filepath.Join(dir, FileName+".bad-2")); err != nil {
		t.Fatal("a directory was removed")
	}
	if len(moved) != 2 {
		t.Fatalf("notes %v", moved)
	}
}
