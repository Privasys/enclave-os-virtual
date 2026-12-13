package volume

import (
	"fmt"

	"github.com/containerd/containerd/v2/pkg/identifiers"
)

// ValidName refuses a container name that is not a containerd identifier:
// letters and digits, with single '.', '_' or '-' between them, at most 76
// characters. Every LV, mapper and mount path is built from the name
// ("vol-<name>", "container-<name>", MountBase/<name>), so each entry point
// checks it first: no name can reach a path with '/', "..", a leading dot or
// an empty component.
func ValidName(name string) error {
	if err := identifiers.Validate(name); err != nil {
		return fmt.Errorf("volume: invalid container name: %w", err)
	}
	return nil
}
