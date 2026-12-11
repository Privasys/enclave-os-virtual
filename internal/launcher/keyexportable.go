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

// setKeyExportable records 6.2 for a container after its key changed
// generation (a rotation, a renewal or a re-home), dropping a value that no
// longer describes the key it runs on. Must be called with l.mu held.
func (l *Launcher) setKeyExportable(name string, v *bool) {
	if v == nil {
		delete(l.keyExportable, name)
		return
	}
	l.keyExportable[name] = v
}
