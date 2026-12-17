//go:build linux

package insights

import (
	"errors"
	"fmt"
	"os"
	"strconv"
	"strings"
	"time"

	"golang.org/x/sys/unix"
)

// Paths under the app volume's root (plan section 6). The directory is
// masked inside the container, so the app sees it empty.
const (
	DirName  = ".privasys"
	FileName = "insights"
)

// ErrNoRoom is a volume that cannot hold the reserved store.
var ErrNoRoom = errors.New("insights: the app volume cannot hold the insights store")

const resolveSafe = unix.RESOLVE_BENEATH | unix.RESOLVE_NO_SYMLINKS | unix.RESOLVE_NO_XDEV | unix.RESOLVE_NO_MAGICLINKS

// OpenOnVolume opens (or reserves) the store on the volume mounted at root,
// as the TD's root on the host side of the mount, where the app controls the
// filesystem's contents. Every path is opened with openat2 beneath root,
// with no symlink and no mount crossing. The directory and the file must be
// root-owned, a plain directory and a regular file with exactly one link;
// anything else is moved aside, logged by the caller through moved, and a
// fresh store is reserved in full (fallocate) so later writes only overwrite
// space already held.
func OpenOnVolume(root string, rowsPerSlot int) (f *os.File, s *Store, moved []string, err error) {
	rootFD, err := unix.Open(root, unix.O_PATH|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, nil, nil, fmt.Errorf("insights: open volume root: %w", err)
	}
	defer unix.Close(rootFD)

	dirFD, m, err := safeDir(rootFD)
	moved = append(moved, m...)
	if err != nil {
		return nil, nil, moved, err
	}
	defer unix.Close(dirFD)

	size := FileSize(rowsPerSlot)
	for attempt := 0; attempt < 2; attempt++ {
		fd, created, note, err := openFile(dirFD)
		if note != "" {
			moved = append(moved, note)
		}
		if err != nil {
			return nil, nil, moved, err
		}
		var st unix.Stat_t
		if err := unix.Fstat(fd, &st); err != nil {
			unix.Close(fd)
			return nil, nil, moved, err
		}
		if st.Mode&unix.S_IFMT != unix.S_IFREG || st.Uid != 0 || st.Nlink != 1 {
			unix.Close(fd)
			name, err := moveAside(dirFD, FileName)
			if err != nil {
				return nil, nil, moved, err
			}
			moved = append(moved, "file not a root-owned single-link regular file: moved to "+name)
			continue
		}
		file := os.NewFile(uintptr(fd), FileName)
		if created || st.Size == 0 {
			if err := unix.Fallocate(fd, 0, 0, size); err != nil {
				file.Close()
				unix.Unlinkat(dirFD, FileName, 0)
				if errors.Is(err, unix.ENOSPC) || errors.Is(err, unix.EDQUOT) {
					return nil, nil, moved, ErrNoRoom
				}
				return nil, nil, moved, fmt.Errorf("insights: reserve: %w", err)
			}
			s, err := Format(file, rowsPerSlot)
			if err != nil {
				file.Close()
				return nil, nil, moved, err
			}
			return file, s, append(moved, pruneAside(dirFD)...), nil
		}
		if st.Size == size {
			if s, err := Open(file, rowsPerSlot); err == nil {
				return file, s, append(moved, pruneAside(dirFD)...), nil
			}
		}
		// Another geometry (rows_per_slot changed: a new vocabulary) or an
		// unreadable store: kept aside, never merged.
		file.Close()
		name, err := moveAside(dirFD, FileName)
		if err != nil {
			return nil, nil, moved, err
		}
		moved = append(moved, "store of another size or unreadable: moved to "+name)
	}
	return nil, nil, moved, errors.New("insights: could not reserve a fresh store")
}

func safeDir(rootFD int) (int, []string, error) {
	var moved []string
	for attempt := 0; attempt < 2; attempt++ {
		if err := unix.Mkdirat(rootFD, DirName, 0o700); err != nil && !errors.Is(err, unix.EEXIST) {
			return -1, moved, fmt.Errorf("insights: mkdir: %w", err)
		}
		fd, err := unix.Openat2(rootFD, DirName, &unix.OpenHow{
			Flags:   unix.O_RDONLY | unix.O_DIRECTORY | unix.O_NOFOLLOW | unix.O_CLOEXEC,
			Resolve: resolveSafe,
		})
		if err == nil {
			var st unix.Stat_t
			if err := unix.Fstat(fd, &st); err == nil && st.Mode&unix.S_IFMT == unix.S_IFDIR && st.Uid == 0 {
				return fd, moved, nil
			}
			unix.Close(fd)
		}
		// A symlink, a non-directory, or a directory someone else owns.
		name, merr := moveAside(rootFD, DirName)
		if merr != nil {
			return -1, moved, merr
		}
		moved = append(moved, "directory not a root-owned directory: moved to "+name)
	}
	return -1, moved, errors.New("insights: could not make a safe directory")
}

func openFile(dirFD int) (fd int, created bool, note string, err error) {
	fd, err = unix.Openat2(dirFD, FileName, &unix.OpenHow{
		Flags:   unix.O_RDWR | unix.O_CREAT | unix.O_EXCL | unix.O_NOFOLLOW | unix.O_CLOEXEC,
		Mode:    0o600,
		Resolve: resolveSafe,
	})
	if err == nil {
		return fd, true, "", nil
	}
	if !errors.Is(err, unix.EEXIST) {
		return -1, false, "", fmt.Errorf("insights: create: %w", err)
	}
	// O_NONBLOCK: a FIFO or a device node planted here is refused by the type
	// check on the open descriptor, and the open itself must neither block nor
	// wait on it. It changes nothing for the regular file this must be.
	fd, err = unix.Openat2(dirFD, FileName, &unix.OpenHow{
		Flags:   unix.O_RDWR | unix.O_NOFOLLOW | unix.O_NONBLOCK | unix.O_CLOEXEC,
		Resolve: resolveSafe,
	})
	if err != nil {
		// A symlink (ELOOP) or another type: move it aside and retry.
		name, merr := moveAside(dirFD, FileName)
		if merr != nil {
			return -1, false, "", merr
		}
		fd, created, _, err := openFile(dirFD)
		return fd, created, "file not openable without following a link: moved to " + name, err
	}
	return fd, false, "", nil
}

// moveAside renames name within its directory, never following it.
func moveAside(dirFD int, name string) (string, error) {
	aside := name + ".bad-" + strconv.FormatInt(time.Now().UnixNano(), 10)
	if err := unix.Renameat2(dirFD, name, dirFD, aside, unix.RENAME_NOREPLACE); err != nil {
		return "", fmt.Errorf("insights: move aside: %w", err)
	}
	return aside, nil
}

// PrepareDir makes sure the store's directory exists on the volume mounted
// at root as a root-owned plain directory (anything else is moved aside), so
// the container's mask over /data/.privasys always has a directory to cover:
// a container runtime skips a masked path that does not exist, and an app
// running as root could then create its own there first. Run for every app
// with a volume, insights or not, before its container starts.
func PrepareDir(root string) ([]string, error) {
	rootFD, err := unix.Open(root, unix.O_PATH|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, fmt.Errorf("insights: open volume root: %w", err)
	}
	defer unix.Close(rootFD)
	dirFD, moved, err := safeDir(rootFD)
	if err != nil {
		return moved, err
	}
	unix.Close(dirFD)
	return moved, nil
}

// pruneAside removes, once a fresh store is in place, every store an earlier
// open moved aside in the runtime's directory ("insights.bad-*"): their rows
// are from before the threshold, nobody can read them, and keeping them
// would let what sits on the volume grow without bound (Security,
// 2026-12-17). Each is removed with unlinkat beneath the directory already
// opened safely, so a symlink is removed itself, never followed; a directory
// is left in place. It returns one note per entry removed or left.
func pruneAside(dirFD int) []string {
	dup, err := unix.Dup(dirFD)
	if err != nil {
		return []string{"moved-aside stores not listed: " + err.Error()}
	}
	d := os.NewFile(uintptr(dup), DirName)
	names, err := d.Readdirnames(-1)
	d.Close()
	if err != nil {
		return []string{"moved-aside stores not listed: " + err.Error()}
	}
	var notes []string
	for _, n := range names {
		if !strings.HasPrefix(n, FileName+".bad-") {
			continue
		}
		if err := unix.Unlinkat(dirFD, n, 0); err != nil {
			notes = append(notes, "moved-aside entry "+n+" left in place: "+err.Error())
			continue
		}
		notes = append(notes, "moved-aside store "+n+" removed")
	}
	return notes
}
