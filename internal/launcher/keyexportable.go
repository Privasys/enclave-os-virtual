package launcher

import (
	"context"
	"encoding/hex"
	"time"

	"github.com/Privasys/enclave-os-virtual/internal/vaultkey"
	"go.uber.org/zap"
)

// keyExportableRead is replaced in tests.
var keyExportableRead = vaultkey.KeyExportableChain

// readKeyExportable reads OID 6.2 for a container's volume key: whether a
// person may export it, from the key's policy for this exact handle. It
// returns nil when the read fails, so 6.2 is left out rather than guessed.
// The key's earlier generations count too (KeyExportableChain): those on the
// same group, and those a renewal left on another group (recorded on /data).
func (l *Launcher) readKeyExportable(ctx context.Context, name string, cfg vaultkey.Config, handle string, imageDigest, appID []byte) *bool {
	rctx, cancel := context.WithTimeout(ctx, vaultCallTimeout)
	defer cancel()
	recorded, err := keyPredecessors(hex.EncodeToString(appID))
	if err != nil {
		l.log.Warn("key predecessors not read: OID 6.2 left out", zap.String("container", name), zap.Error(err))
		return nil
	}
	recorded = l.fillPredecessorExpiries(rctx, name, cfg, imageDigest, appID, recorded)
	v, err := keyExportableRead(rctx, l.log, cfg, handle, imageDigest, appID, recorded, time.Now())
	if err != nil {
		l.log.Warn("key exportability not read: OID 6.2 left out",
			zap.String("container", name), zap.String("handle", handle), zap.Error(err))
		return nil
	}
	l.log.Info("key exportability read (OID 6.2)",
		zap.String("container", name), zap.String("handle", handle), zap.Bool("exportable", v))
	return &v
}

// keyExportableApplied is called after a 6.2 read is applied or dropped;
// tests use it to wait for the read. Nil in production.
var keyExportableApplied func(name string)

// refreshKeyExportable reads 6.2 for the key generation a container now runs
// on (a load, a rotation, a renewal or a re-home) without holding the
// launcher lock. The read asks every vault of the group, and earlier
// generations too, with a timeout of minutes: under the lock, one slow vault
// stalled every launcher call for each container in turn (m1, 2026-12-11:
// about 15 minutes after a boot). Until the read answers, 6.2 is left out,
// never a value for an earlier generation. A result is applied only if no
// newer read or unload came for the container meanwhile, and its serving
// extensions are then re-minted.
//
// Must be called with l.mu held.
func (l *Launcher) refreshKeyExportable(name string, cfg vaultkey.Config, handle string, imageDigest, appID []byte) {
	delete(l.keyExportable, name)
	l.exportableReads++
	n := l.exportableReads
	l.exportablePending[name] = n
	imageDigest = append([]byte(nil), imageDigest...)
	appID = append([]byte(nil), appID...)
	cfg.Endpoints = append([]string(nil), cfg.Endpoints...)
	go func() {
		v := l.readKeyExportable(context.Background(), name, cfg, handle, imageDigest, appID)
		l.mu.Lock()
		defer l.mu.Unlock()
		if hook := keyExportableApplied; hook != nil {
			defer hook(name)
		}
		if l.exportablePending[name] != n {
			return // a newer generation, or the container was unloaded
		}
		delete(l.exportablePending, name)
		if v == nil {
			return
		}
		l.keyExportable[name] = v
		if err := l.remintServingExtensions(name); err != nil {
			l.log.Warn("OID 6.2 read, but the serving extensions were not re-minted; it lands on the next issuance",
				zap.String("container", name), zap.Error(err))
		}
	}()
}
