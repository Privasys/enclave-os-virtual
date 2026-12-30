package launcher

// Part 0 of the emergency re-vault design: do not lose data by accident.
//
// A vault-backed volume's key exists outside the volume only in its group.
// While the volume is open the kernel holds the key, so the data stays
// readable even if the group can no longer give the key back; once the volume
// is closed, it can only be opened again from the group. Two rules follow:
//
//  1. Before a load replaces a running app, the key the new load will use is
//     rebuilt from its group and tested against the volume's header, and that
//     very key is used. If either step fails, the running app stays as it is.
//  2. A stop leaves the volume open (unmounted) when its key cannot be
//     rebuilt now, unless the owner asked to close it anyway. The control
//     plane can also ask to keep it open.
//
// Each check records the margin it saw (how many members gave the key), which
// the status report carries.

import (
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
	"time"

	"go.uber.org/zap"

	"github.com/Privasys/enclave-os-virtual/internal/bootstrap"
	"github.com/Privasys/enclave-os-virtual/internal/oids"
	"github.com/Privasys/enclave-os-virtual/internal/vaultkey"
)

// KeyMargin is the last margin seen for a container's volume key.
type KeyMargin struct {
	Handle string `json:"handle"`
	vaultkey.Margin
	// Error is why the key could not be rebuilt, when it could not.
	Error string `json:"error,omitempty"`
	// ReplaceRefused is set when a load that would have replaced the running
	// app was refused for this reason; the running app was kept.
	ReplaceRefused string `json:"replace_refused,omitempty"`
}

// StopOptions are the choices a stop can make about a vault-backed volume.
type StopOptions struct {
	// KeepVolume leaves the volume open whatever its margin (the control
	// plane's choice, for example for a stop it makes itself).
	KeepVolume bool
	// ForceClose closes the volume even when its key cannot be rebuilt: the
	// owner's override, after being told the data will be lost.
	ForceClose bool
}

// vaultCallTimeoutPart0 bounds one rebuild; the same limit as a load's.
var vaultCallTimeoutPart0 = vaultCallTimeout

// volumeVaultConfig addresses the group holding req's volume key.
// Its vault leg carries the app's planned confinement (OID 5.3), from the
// instance's own validated request; a request whose plan cannot be built
// (never one that loaded) carries none, which a profile requiring 5.3 refuses.
func (l *Launcher) volumeVaultConfig(req LoadRequest) vaultkey.Config {
	plan, err := plannedEgressFact(req)
	if err != nil {
		l.log.Error("volume key call: the network confinement plan could not be built", zap.String("container", req.Name), zap.Error(err))
	}
	return vaultkey.Config{
		Endpoints:                req.VaultEndpoints,
		MrenclaveHex:             req.VaultMrenclave,
		AttestationServerURL:     req.VaultAttestationServer,
		PinnedAttestationServers: l.pinnedVaultServers(),
		MgmtURL:                  l.cfg.MgmtURL,
		EnclaveID:                l.cfg.EnclaveID,
		EnclaveToken:             l.cfg.EnclaveToken,
		EgressFact:               plan,
	}
}

// rebuildVolumeKeyFn is vaultkey.RebuildVolumeKey; tests replace it.
var rebuildVolumeKeyFn = vaultkey.RebuildVolumeKey

// renewResolveFn and renewFn are the vault calls of a key renewal; tests
// replace them.
var (
	renewResolveFn = vaultkey.ResolveOrProvision
	renewFn        = vaultkey.Renew
)

// rotateFn is the vault call of a key rotation; tests replace it.
var rotateFn = vaultkey.Rotate

// volumeOpenFn, addVolumeKeyFn, removeVolumeKeyFn and testVolumeKeyFn reach
// the volume manager; tests replace them (the real ones run cryptsetup).
var (
	volumeOpenFn      = func(l *Launcher, name string) bool { return l.volMgr != nil && l.volMgr.IsOpen(name) }
	addVolumeKeyFn    = func(l *Launcher, name, key, next string) error { return l.volMgr.AddKey(name, key, next) }
	removeVolumeKeyFn = func(l *Launcher, name, key string) error { return l.volMgr.RemoveKey(name, key) }
	testVolumeKeyFn   = func(l *Launcher, name, key string) error { return l.volMgr.TestKey(name, key) }
)

// enoughMemoryFn refuses the test of a key while memory is short; tests
// replace it. Never asked on a load: an app is not kept down for it.
var enoughMemoryFn = bootstrap.EnoughMemoryToTestAKey

// refDigest is the manifest digest an image reference pins, or nil.
func refDigest(image string) []byte {
	i := strings.LastIndex(image, "@sha256:")
	if i < 0 {
		return nil
	}
	d, err := hex.DecodeString(image[i+len("@sha256:"):])
	if err != nil || len(d) != 32 {
		return nil
	}
	return d
}

// rebuildAndTest rebuilds req's volume key from its group (export only) and
// tests it against the volume's header. It records the margin seen.
func (l *Launcher) rebuildAndTest(ctx context.Context, req LoadRequest, digest []byte) (string, error) {
	vctx, cancel := context.WithTimeout(ctx, vaultCallTimeoutPart0)
	defer cancel()
	cfg := l.volumeVaultConfig(req)
	cfg.TestKey = func(k string) error { return testVolumeKeyFn(l, req.Name, k) }
	key, margin, err := rebuildVolumeKeyFn(vctx, l.log, cfg, req.KeyHandle, digest, oids.IDBytes(req.AppId))
	l.noteMargin(req.Name, req.KeyHandle, margin, err)
	if err != nil {
		return "", err
	}
	if err := testVolumeKeyFn(l, req.Name, key); err != nil {
		l.noteMargin(req.Name, req.KeyHandle, margin, fmt.Errorf("the rebuilt key does not open the volume's header: %w", err))
		return "", fmt.Errorf("the key %s, rebuilt from its group, does not open this volume's header: %w", req.KeyHandle, err)
	}
	// The key opened the volume, so the shares that gave it are right.
	margin.Confirm()
	l.noteMargin(req.Name, req.KeyHandle, margin, nil)
	return key, nil
}

// PrepareReplace runs before a load replaces a running app whose
// vault-backed volume is open: it rebuilds the key the new load will use,
// tests it against the volume's header, and hands it to the load. An error
// means the running app must be left as it is.
func (l *Launcher) PrepareReplace(ctx context.Context, req *LoadRequest) error {
	if req.Storage == "" || req.KeyHandle == "" || req.Restore != nil || !volumeOpenFn(l, req.Name) {
		return nil
	}
	if err := l.checkApprovedConstellation(req.AppId, req.VaultMrenclave, req.VaultEndpoints); err != nil {
		return fmt.Errorf("vault constellation: %w", err)
	}
	digest := refDigest(req.Image)
	if digest == nil {
		l.mu.Lock()
		digest = append([]byte(nil), l.imageDigests[req.Name]...)
		l.mu.Unlock()
	}
	key, err := l.rebuildAndTest(ctx, *req, digest)
	if err != nil {
		l.log.Error("replacing load refused: the running app keeps its volume open",
			zap.String("container", req.Name), zap.String("handle", req.KeyHandle), zap.Error(err))
		l.backupMu.Lock()
		if km, ok := l.keyMargins[req.Name]; ok {
			km.ReplaceRefused = err.Error()
			l.keyMargins[req.Name] = km
		}
		l.backupMu.Unlock()
		return fmt.Errorf("launcher: %q keeps running: %w", req.Name, err)
	}
	req.preparedKey = key
	l.log.Info("replacing load: volume key rebuilt and tested before the stop",
		zap.String("container", req.Name), zap.String("handle", req.KeyHandle))
	return nil
}

// UnloadWithOptions stops a container like Unload. For a vault-backed volume
// it first checks that the key can still be rebuilt from its group and opens
// the header; if not, the volume is left open, unless opts.ForceClose.
func (l *Launcher) UnloadWithOptions(ctx context.Context, name string, opts StopOptions) error {
	keep, err := l.stopKeepsVolume(ctx, name, opts)
	if err != nil {
		return err
	}
	return l.unload(ctx, name, keep)
}

// stopKeepsVolume decides whether a stop leaves name's volume open.
func (l *Launcher) stopKeepsVolume(ctx context.Context, name string, opts StopOptions) (bool, error) {
	keep := opts.KeepVolume
	if keep && opts.ForceClose {
		return false, errors.New("launcher: a stop cannot both keep and force-close a volume")
	}
	if !keep && !opts.ForceClose && volumeOpenFn(l, name) {
		l.backupMu.Lock()
		base, ok := l.backupBases[name]
		l.backupMu.Unlock()
		l.mu.Lock()
		digest := append([]byte(nil), l.imageDigests[name]...)
		l.mu.Unlock()
		if ok && base.KeyHandle != "" {
			if _, err := l.rebuildAndTest(ctx, base, digest); err != nil {
				keep = true
				l.log.Error("stop: the volume key cannot be rebuilt now, so the volume stays open and its data readable; only the owner's forced close closes it",
					zap.String("container", name), zap.String("handle", base.KeyHandle), zap.Error(err))
			}
		}
	}
	return keep, nil
}

// noteKeyMoved records a volume key's new handle and group after a rotation
// or renewal, so the next check rebuilds the key the volume opens with.
func (l *Launcher) noteKeyMoved(name, handle string, endpoints []string, mrenclave, attServer string) {
	l.backupMu.Lock()
	defer l.backupMu.Unlock()
	base, ok := l.backupBases[name]
	if !ok {
		return
	}
	base.KeyHandle = handle
	base.VaultEndpoints, base.VaultMrenclave, base.VaultAttestationServer = endpoints, mrenclave, attServer
	l.backupBases[name] = base
}

// currentKeyReadBack rebuilds the key name's volume runs on now, tests it on
// the volume, and requires a right share from every vault. A rotation deletes
// the previous key's slot only after this: until then the old key still opens
// the volume, and after it nothing else does. It returns that key: the caller
// must not remove a slot of the same value.
func (l *Launcher) currentKeyReadBack(ctx context.Context, name, oldHandle string, digest []byte) (string, error) {
	l.backupMu.Lock()
	base, ok := l.backupBases[name]
	l.backupMu.Unlock()
	if !ok || base.KeyHandle == "" || base.KeyHandle == oldHandle {
		return "", fmt.Errorf("%q does not run on a newer key than %s", name, oldHandle)
	}
	key, err := l.rebuildAndTest(ctx, base, digest)
	if err != nil {
		return "", err
	}
	if m := l.keyMarginOf(name); m == nil || m.Handle != base.KeyHandle || !m.Every() {
		return "", fmt.Errorf("not every vault returns a right share of %s", base.KeyHandle)
	}
	return key, nil
}

// noteMargin records the margin seen for name's key.
func (l *Launcher) noteMargin(name, handle string, m vaultkey.Margin, err error) {
	km := KeyMargin{Handle: handle, Margin: m}
	if km.At.IsZero() {
		km.At = time.Now().UTC()
	}
	if err != nil {
		km.Error = err.Error()
	}
	l.backupMu.Lock()
	l.keyMargins[name] = km
	l.backupMu.Unlock()
	l.log.Info("volume key margin", zap.String("container", name), zap.String("handle", handle),
		zap.Int("gave", m.Gave), zap.Int("members", m.Members), zap.Int("threshold", m.Threshold), zap.Error(err))
}

// keyMarginOf returns name's last recorded margin, or nil.
func (l *Launcher) keyMarginOf(name string) *KeyMargin {
	l.backupMu.Lock()
	defer l.backupMu.Unlock()
	if km, ok := l.keyMargins[name]; ok {
		return &km
	}
	return nil
}

// ClearPreparedKey drops the key PrepareReplace handed to the load, once the
// load has used it, so it does not linger in a request kept for logs or a
// retry.
func (r *LoadRequest) ClearPreparedKey() { r.preparedKey = "" }
