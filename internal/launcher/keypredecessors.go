package launcher

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/Privasys/enclave-os-virtual/internal/vaultkey"
	"go.uber.org/zap"
)

// keyPredecessorPath records, per app id, the earlier generations of its
// volume key that a renewal left on ANOTHER vault group (same bytes, older
// rules), so OID 6.2 can check they are gone. It lives on the manager's
// encrypted /data, written only by this runtime, and survives reboots. A
// replaced VM loses it: 6.2 is then left out for a moved key, never claimed.
var keyPredecessorPath = "/data/manager-key-predecessors.json"

var keyPredecessorMu sync.Mutex

func readKeyPredecessors() (map[string][]vaultkey.Predecessor, error) {
	raw, err := os.ReadFile(keyPredecessorPath)
	if errors.Is(err, os.ErrNotExist) {
		return map[string][]vaultkey.Predecessor{}, nil
	}
	if err != nil {
		return nil, err
	}
	rec := map[string][]vaultkey.Predecessor{}
	if err := json.Unmarshal(raw, &rec); err != nil {
		return nil, err
	}
	return rec, nil
}

func writeKeyPredecessors(rec map[string][]vaultkey.Predecessor) error {
	raw, err := json.MarshalIndent(rec, "", "  ")
	if err != nil {
		return err
	}
	tmp := keyPredecessorPath + ".tmp"
	if err := os.WriteFile(tmp, raw, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, keyPredecessorPath)
}

// recordKeyPredecessor adds p to the app's earlier generations (replacing an
// entry for the same handle), and drops those long past their expiry.
func recordKeyPredecessor(appIDHex string, p vaultkey.Predecessor, now time.Time) error {
	keyPredecessorMu.Lock()
	defer keyPredecessorMu.Unlock()
	rec, err := readKeyPredecessors()
	if err != nil {
		return err
	}
	var kept []vaultkey.Predecessor
	for _, q := range rec[appIDHex] {
		if q.Handle != p.Handle && !longExpired(q, now) {
			kept = append(kept, q)
		}
	}
	rec[appIDHex] = append(kept, p)
	return writeKeyPredecessors(rec)
}

// keyPredecessors is the app's recorded earlier generations. An unreadable
// record is an error: the caller then leaves 6.2 out.
func keyPredecessors(appIDHex string) ([]vaultkey.Predecessor, error) {
	keyPredecessorMu.Lock()
	defer keyPredecessorMu.Unlock()
	rec, err := readKeyPredecessors()
	if err != nil {
		return nil, err
	}
	return rec[appIDHex], nil
}

// longExpired: a week past the generation's expiry, when no vault can serve
// it any more, the entry is no longer needed.
func longExpired(p vaultkey.Predecessor, now time.Time) bool {
	return p.ExpiresAt > 0 && now.After(time.Unix(int64(p.ExpiresAt), 0).Add(7*24*time.Hour))
}

// sameVaultGroup reports whether two vault configurations name the same group:
// the same build and the same set of endpoints.
func sameVaultGroup(a, b vaultkey.Config) bool {
	if !strings.EqualFold(a.MrenclaveHex, b.MrenclaveHex) || len(a.Endpoints) != len(b.Endpoints) {
		return false
	}
	x, y := slices.Clone(a.Endpoints), slices.Clone(b.Endpoints)
	slices.Sort(x)
	slices.Sort(y)
	return slices.Equal(x, y)
}

// recordMovedPredecessor records the generation a renewal moved away from. Its
// expiry is read from its own vaults; when that read fails the entry is kept
// with no expiry, so 6.2 stays out until the generation reads gone.
func (l *Launcher) recordMovedPredecessor(ctx context.Context, req RotateRequest, oldCfg vaultkey.Config, digest, appID []byte) {
	rctx, cancel := context.WithTimeout(ctx, vaultCallTimeout)
	defer cancel()
	exp, err := vaultkey.KeyExpiry(rctx, l.log, oldCfg, req.OldHandle, digest, appID)
	if err != nil {
		l.log.Warn("moved key: the previous generation's expiry was not read; 6.2 waits until it reads gone",
			zap.String("name", req.Name), zap.String("handle", req.OldHandle), zap.Error(err))
	}
	p := vaultkey.Predecessor{Handle: req.OldHandle, Endpoints: oldCfg.Endpoints, Threshold: oldCfg.Threshold,
		Mrenclave: oldCfg.MrenclaveHex, AttestationServer: oldCfg.AttestationServerURL, ExpiresAt: exp}
	if err := recordKeyPredecessor(hex.EncodeToString(appID), p, time.Now()); err != nil {
		l.log.Error("moved key: the previous generation could not be recorded; 6.2 is left out for this key",
			zap.String("name", req.Name), zap.Error(err))
	}
}

// keyExpiryRead is replaced in tests.
var keyExpiryRead = vaultkey.KeyExpiry

// fillPredecessorExpiries retries the expiry read of recorded predecessors
// whose expiry was not read at the renewal, and records it when it succeeds:
// without it such a predecessor could only ever be shown gone by its vaults.
func (l *Launcher) fillPredecessorExpiries(ctx context.Context, name string, cfg vaultkey.Config, imageDigest, appID []byte, recorded []vaultkey.Predecessor) []vaultkey.Predecessor {
	out := slices.Clone(recorded)
	for i, p := range out {
		if p.ExpiresAt != 0 {
			continue
		}
		pc := vaultkey.Config{Endpoints: p.Endpoints, Threshold: p.Threshold, MrenclaveHex: p.Mrenclave,
			AttestationServerURL: p.AttestationServer, PinnedAttestationServers: cfg.PinnedAttestationServers,
			MgmtURL: cfg.MgmtURL, EnclaveID: cfg.EnclaveID, EnclaveToken: cfg.EnclaveToken, EgressFact: cfg.EgressFact}
		exp, err := keyExpiryRead(ctx, l.log, pc, p.Handle, imageDigest, appID)
		if err != nil || exp == 0 {
			continue
		}
		out[i].ExpiresAt = exp
		if err := recordKeyPredecessor(hex.EncodeToString(appID), out[i], time.Now()); err != nil {
			l.log.Warn("a recorded predecessor's expiry was read but not saved", zap.String("container", name), zap.Error(err))
		}
	}
	return out
}
