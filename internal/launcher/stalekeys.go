package launcher

import (
	"context"
	"time"

	"go.uber.org/zap"

	"github.com/Privasys/enclave-os-virtual/internal/vaultkey"
)

// staleDiscardWindow is how long the vaults accept DiscardCarry after the
// carried create; the re-check retries the discard within it.
const staleDiscardWindow = 15 * time.Minute

// StaleRecheckInterval is how often RunStaleRecheck re-checks the list.
const StaleRecheckInterval = 10 * time.Minute

// recordStale adds the stale generation err carries, if any, to the list.
func (l *Launcher) recordStale(err error) {
	if ok, rerr := l.cfg.StaleKeys.Record(err); ok && rerr != nil {
		l.log.Error("stale key generation not recorded on /data: the ERROR line above is the only trace", zap.Error(rerr))
	}
}

// RecheckStaleKeys asks the members that still hold each stale generation
// whether they still do, retrying the discard while the vaults accept it, and
// keeps only the members that do not answer it absent; an entry no member
// holds any more leaves the list.
func (l *Launcher) RecheckStaleKeys(ctx context.Context) {
	if l.cfg.StaleKeys == nil {
		return
	}
	for _, e := range l.cfg.StaleKeys.Entries() {
		cfg := vaultkey.Config{
			Endpoints:                e.TargetEndpoints,
			MrenclaveHex:             e.VaultMrenclave,
			AttestationServerURL:     e.AttestationServer,
			PinnedAttestationServers: l.pinnedVaultServers(),
			MgmtURL:                  l.cfg.MgmtURL,
			EnclaveID:                l.cfg.EnclaveID,
			EnclaveToken:             l.cfg.EnclaveToken,
			EgressFact:               e.EgressFact,
		}
		cctx, cancel := context.WithTimeout(ctx, vaultCallTimeout)
		left := vaultkey.StaleRemaining(cctx, l.log, cfg, e.StaleHandle, e.ImageDigest, e.AppID, time.Since(e.At) < staleDiscardWindow)
		cancel()
		if err := l.cfg.StaleKeys.Update(e.StaleHandle, left); err != nil {
			l.log.Error("stale key list not updated", zap.String("handle", e.StaleHandle), zap.Error(err))
			continue
		}
		if len(left) == 0 {
			l.log.Info("stale key generation gone from every member: removed from the list", zap.String("handle", e.StaleHandle))
		} else {
			l.log.Error("STALE KEY GENERATION still held", zap.String("stale_handle", e.StaleHandle), zap.Strings("target_endpoints", left))
		}
	}
}

// RunStaleRecheck re-checks the list now, then every StaleRecheckInterval,
// until ctx ends.
func (l *Launcher) RunStaleRecheck(ctx context.Context) {
	t := time.NewTicker(StaleRecheckInterval)
	defer t.Stop()
	for {
		l.RecheckStaleKeys(ctx)
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}
