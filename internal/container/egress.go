package container

import (
	"fmt"

	"github.com/Privasys/enclave-os-virtual/internal/manifest"
	"github.com/Privasys/enclave-os-virtual/internal/network"
)

// egressFor is the network confinement network.Attach installs for spec, or
// nil when it asks for none.
//
// Refused under the user-namespace remap: the owner match compares the uid
// as seen from the user namespace that owns the container's netns, and with
// the remap that is not the uid the manifest names. Until that mapping is
// built and tested, a confined app does not load on such a host rather than
// loading with rules that may let the wrong uid out, or none.
func egressFor(spec manifest.Container, usernsRemap bool) (*network.Egress, error) {
	e, err := network.EgressFor(spec.Network, spec.Port, spec.HealthCheck)
	if err != nil || e == nil {
		return e, err
	}
	if usernsRemap {
		return nil, fmt.Errorf("network.egress %s is not supported with userns remap yet", manifest.EgressProxyOnly)
	}
	return e, nil
}
