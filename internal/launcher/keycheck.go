package launcher

import (
	"context"
	"errors"
	"fmt"
	"slices"

	"github.com/Privasys/enclave-os-virtual/internal/oids"
	"github.com/Privasys/enclave-os-virtual/internal/vaultkey"
	"github.com/Privasys/enclave-os-virtual/internal/volume"
)

// ErrKeyMoving refuses a key check while the key is being rotated or renewed.
var ErrKeyMoving = errors.New("a rotation or renewal of this key is running; check it again when it has ended")

// CheckVolumeKey reads the key of name's volume from every vault and tests it
// on the volume's header. It creates, moves and changes nothing, and the app
// keeps running. ready is asked first: its error leaves the check unknown
// before any vault is asked.
func (l *Launcher) CheckVolumeKey(ctx context.Context, name string, ready func() error) (vaultkey.KeyCheck, error) {
	base, digest, err := l.keyInUse(name)
	if err != nil {
		return vaultkey.KeyCheck{}, err
	}
	if err := ready(); err != nil {
		return vaultkey.UnknownKeyCheck(base.KeyHandle, err), nil
	}
	ctx, cancel := context.WithTimeout(ctx, vaultCallTimeoutPart0)
	defer cancel()
	data := &vaultkey.DataTest{
		Test:     func(k string) error { return testVolumeKeyFn(l, name, k) },
		WrongKey: func(err error) bool { return errors.Is(err, volume.ErrKeyOpensNothing) },
	}
	cfg := l.volumeVaultConfig(base)
	cfg.TestKey = data.Try
	key, margin, err := rebuildVolumeKeyFn(ctx, l.log, cfg, base.KeyHandle, digest, oids.IDBytes(base.AppId))
	if err == nil {
		err = data.Try(key)
	}
	check := vaultkey.NewKeyCheck(base.KeyHandle, margin, err, data)
	// A key that moved meanwhile may have lost its slot or its vaults for a
	// good reason: what was seen says nothing about the key in use now.
	if now, _, err := l.keyInUse(name); err != nil || now.KeyHandle != base.KeyHandle || !slices.Equal(now.VaultEndpoints, base.VaultEndpoints) {
		return vaultkey.UnknownKeyCheck(base.KeyHandle, errors.New("the key or the app changed during the check")), nil
	}
	return check, nil
}

// keyInUse is the load whose key name's volume runs on now, and the image
// digest its vaults know the app by.
func (l *Launcher) keyInUse(name string) (LoadRequest, []byte, error) {
	l.mu.RLock()
	_, loaded := l.specs[name]
	digest, rotating := slices.Clone(l.imageDigests[name]), l.rotating[name]
	l.mu.RUnlock()
	switch {
	case !loaded:
		return LoadRequest{}, nil, fmt.Errorf("launcher: container %q: %w", name, ErrNotLoaded)
	case rotating:
		return LoadRequest{}, nil, fmt.Errorf("launcher: container %q: %w", name, ErrKeyMoving)
	}
	l.backupMu.Lock()
	base, ok := l.backupBases[name]
	l.backupMu.Unlock()
	if !ok || base.KeyHandle == "" {
		return LoadRequest{}, nil, fmt.Errorf("launcher: container %q: %w", name, vaultkey.ErrNoVaultKey)
	}
	return base, digest, nil
}
