package launcher

import "fmt"

// refuseKeyOverData refuses to create a volume key when the container's volume
// already holds data (a LUKS header), or when that cannot be told. Every vault
// answering "absent" then means the deploy named a stale handle (the key moved
// to a new handle or vault group) or the vaults did not return it; a key
// created now could never open that data, and would leave a second value
// behind at the handle.
func refuseKeyOverData(holdsData func(string) (bool, error), name, handle string) error {
	holds, err := holdsData(name)
	if err != nil {
		return fmt.Errorf("key handle %q is absent on this constellation, and whether the volume of %q holds data could not be checked: refusing to create a key: %w", handle, name, err)
	}
	if holds {
		return fmt.Errorf("key handle %q is absent on this constellation, but the volume of %q already holds data: refusing to create a key (a stale key handle, or a key move in progress); redeploy with the key's current handle, or retry after the move", handle, name)
	}
	return nil
}
