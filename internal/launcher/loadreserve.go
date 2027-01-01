package launcher

import (
	"context"
	"fmt"
	"time"
)

// vaultCallTimeout bounds each vault round-trip a load makes (the private
// registry credential, the volume key). A vault that never answers must fail
// the load, not hold it for good.
const vaultCallTimeout = 5 * time.Minute

// loadReservation is what a load holds while it runs without l.mu (its
// download, its key, its volume):
// the name, hostname and port it will take, and the image the prune must keep.
type loadReservation struct {
	image    string
	hostname string
	port     int
	// ctx ends when the load is cancelled (CancelLoads); a deletion of the
	// app's volume waits only for such a load (loadvolume.go).
	ctx context.Context
}

// reserveLoadLocked checks a load against the containers loaded and the loads
// on their way, and reserves what it will take. l.mu must be held.
func (l *Launcher) reserveLoadLocked(name string, r loadReservation) error {
	if _, exists := l.specs[name]; exists {
		return fmt.Errorf("launcher: container %q already loaded", name)
	}
	// A key rotation of this app is talking to the vaults without l.mu: a
	// load now would open the volume with whatever generation the vaults
	// hold mid-rotation. Refused; the platform retries the load.
	if l.rotating[name] {
		return fmt.Errorf("launcher: container %q has a volume key rotation running; load it again when it ends", name)
	}
	if _, exists := l.reserved[name]; exists {
		return fmt.Errorf("launcher: container %q is already being loaded", name)
	}
	// One owner per hostname (hostnames.go): no other app's canonical name,
	// load on its way or direct domain.
	if r.hostname != "" {
		if err := l.claimHostLocked(name, r.hostname); err != nil {
			return fmt.Errorf("launcher: %w", err)
		}
	}
	// Check for duplicate host port. Containers share the host network
	// namespace, so two apps cannot both bind the same TCP port — if we
	// let a second Load through, the container would crash on bind and
	// the manager would be left with a STOPPED task and a dangling
	// in-memory spec. This bit us after an unattended VM restart where
	// the registry had two GPU apps both pinned to 8080.
	if r.port > 0 {
		for _, s := range l.specs {
			if s.Port == r.port {
				return fmt.Errorf("launcher: host port %d already in use by %q", r.port, s.Name)
			}
		}
		for other, o := range l.reserved {
			if o.port == r.port {
				return fmt.Errorf("launcher: host port %d already in use by %q", r.port, other)
			}
		}
	}
	l.reserved[name] = r
	return nil
}

// releaseLoad drops a load's reservation once it has finished, either way.
func (l *Launcher) releaseLoad(name string) {
	l.mu.Lock()
	delete(l.reserved, name)
	l.mu.Unlock()
}

// AbandonLoad forgets the "pulling" entry of a load that was cancelled, so the
// stopped container does not stay listed.
func (l *Launcher) AbandonLoad(name string) {
	if l.mgr != nil {
		l.mgr.Forget(name)
	}
}
