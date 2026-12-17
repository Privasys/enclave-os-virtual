//go:build !linux

package insights

import (
	"errors"
	"os"
)

// ErrNoRoom is a volume that cannot hold the reserved store.
var ErrNoRoom = errors.New("insights: the app volume cannot hold the insights store")

// OpenOnVolume needs Linux (openat2): the runtime only ever runs there.
func OpenOnVolume(root string, rowsPerSlot int) (*os.File, *Store, []string, error) {
	return nil, nil, nil, errors.New("insights: the store needs Linux")
}

// PrepareDir needs Linux, like the store.
func PrepareDir(root string) ([]string, error) {
	return nil, errors.New("insights: the store needs Linux")
}
