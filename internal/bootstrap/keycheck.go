package bootstrap

import (
	"context"
	"errors"
	"fmt"

	"go.uber.org/zap"

	"github.com/Privasys/enclave-os-virtual/internal/vaultkey"
	"github.com/Privasys/enclave-os-virtual/internal/volume"
)

// readDataKeyFn reads the key loc names from every vault, export only. Tests
// replace it.
var readDataKeyFn = func(ctx context.Context, log *zap.Logger, cfg Config, loc *vaultLocator, test func(string) error) (string, vaultkey.Margin, error) {
	none := vaultkey.Margin{Members: len(loc.Endpoints), Threshold: loc.Threshold}
	appID, err := enclaveIDBytes(loc.EnclaveID)
	if err != nil {
		return "", none, err
	}
	bearer, err := FetchBootAttestationToken(ctx, cfg, loc)
	if err != nil {
		return "", none, err
	}
	return vaultkey.RebuildVolumeKey(ctx, log, vaultkey.Config{
		Endpoints:            loc.Endpoints,
		Threshold:            loc.Threshold,
		MrenclaveHex:         loc.Mrenclave,
		AttestationServerURL: loc.AttestationServer,
		// Checked against the image's pin (pinLocator).
		PinnedAttestationServers: []string{loc.AttestationServer},
		AttestationToken:         bearer,
		TestKey:                  test,
	}, loc.Handle, nil, appID)
}

// CheckDataKey reads the key of /data from every vault its header names and
// tests it on that header. It creates and changes nothing. ErrDataKeyBusy
// while a renewal or a rotation runs, vaultkey.ErrNoVaultKey on a volume whose
// key is not held by the vaults.
func CheckDataKey(ctx context.Context, log *zap.Logger, cfg Config, device string) (vaultkey.KeyCheck, error) {
	unlock, err := lockDataKey()
	if err != nil {
		return vaultkey.KeyCheck{}, fmt.Errorf("key check: %w", err)
	}
	defer unlock()
	loc, err := dataKeyLocator(ctx, device)
	if errors.Is(err, errNoLocator) {
		return vaultkey.KeyCheck{}, fmt.Errorf("key check: %s: %w", device, vaultkey.ErrNoVaultKey)
	}
	if err != nil {
		return vaultkey.KeyCheck{}, fmt.Errorf("key check: %w", err)
	}
	if err := EnoughMemoryToTestAKey(); err != nil {
		return vaultkey.UnknownKeyCheck(loc.Handle, err), nil
	}
	data := &vaultkey.DataTest{
		Test:     func(k string) error { return luksTestKey(ctx, device, k) },
		WrongKey: func(err error) bool { return errors.Is(err, volume.ErrKeyOpensNothing) },
	}
	key, margin, err := readDataKeyFn(ctx, log, applyDefaults(cfg), loc, data.Try)
	if err == nil {
		err = data.Try(key)
	}
	return vaultkey.NewKeyCheck(loc.Handle, margin, err, data), nil
}

// dataKeyLocator is exportLocator; tests replace it.
var dataKeyLocator = exportLocator
