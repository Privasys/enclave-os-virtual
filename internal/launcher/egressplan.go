package launcher

import (
	"errors"

	"github.com/Privasys/enclave-os-virtual/internal/container"
	"github.com/Privasys/enclave-os-virtual/internal/network"
	"go.uber.org/zap"
)

// plannedEgressFact is the one place an app's planned OID 5.3 is computed:
// from its validated load request's network block, built exactly as the
// container manager builds the rules it installs (network.EgressFor), so the
// fact the vault leg carries and the fact the install must read back to
// cannot drift. "" when the app asks for no confinement.
func plannedEgressFact(req LoadRequest) (string, error) {
	e, err := network.EgressFor(req.Network, req.Port, req.HealthCheck)
	if err != nil {
		return "", err
	}
	return network.PlannedEgressFact(e), nil
}

// closeVolume unmounts and locks an app's volume; tests replace it.
var closeVolume = func(l *Launcher, name string) error { return l.volMgr.Close(name) }

// closeRefusedVolume undoes the volume side of a load whose container was
// refused over its confinement (container.ErrEgressRefused): the key was
// released for rules that are not in place, so the app does not start and
// nothing opened with the key stays in reach. The insights store on the
// volume is closed first (an open file keeps the filesystem busy), then the
// volume is unmounted and locked, and the branches derived from the key are
// zeroed.
func (l *Launcher) closeRefusedVolume(name string, ins *appInsights, branches ...[]byte) {
	if ins != nil {
		ins.close()
	}
	for _, b := range branches {
		clear(b)
	}
	if err := closeVolume(l, name); err != nil {
		l.log.Error("confinement refused: the volume could not be closed", zap.String("container", name), zap.Error(err))
		return
	}
	l.log.Warn("confinement refused: the app was not started and its volume is closed", zap.String("container", name))
}

// refusedOverConfinement says whether a failed create was refused over its
// confinement on a vault-keyed volume, the case closeRefusedVolume undoes.
func (l *Launcher) refusedOverConfinement(req LoadRequest, err error) bool {
	return errors.Is(err, container.ErrEgressRefused) && req.Storage != "" && req.KeyHandle != "" && l.volMgr != nil
}
