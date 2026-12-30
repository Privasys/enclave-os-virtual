package bootstrap

import (
	"context"
	"errors"
	"fmt"
	"os"
	"slices"
	"strings"
	"time"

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
	bearer, err := fetchBootToken(ctx, cfg, loc, "", purposeKeyCheck)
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

// bootCheckWait is the wait between two tries of a check-only boot. Tests
// shorten it.
var bootCheckWait = 20 * time.Second

// CheckDataKeyAtBoot is CheckDataKey for a check-only boot. Right after a boot
// the network can still fail, so an unknown answer is tried again, three times
// in all.
func CheckDataKeyAtBoot(ctx context.Context, log *zap.Logger, cfg Config, device string) vaultkey.KeyCheck {
	var c vaultkey.KeyCheck
	for try := 1; ; try++ {
		var err error
		if c, err = CheckDataKey(ctx, log, cfg, device); err != nil {
			c = vaultkey.UnknownKeyCheck("", err)
		}
		if c.Result != vaultkey.CheckUnknown || try == 3 || ctx.Err() != nil {
			return c
		}
		fmt.Fprintf(os.Stderr, "manager-bootstrap: key check: %s (trying again)\n", c.Reason)
		select {
		case <-ctx.Done():
		case <-time.After(bootCheckWait):
		}
	}
}

// KeyCheckLine is a check as one console line: the result, the key's
// generation and how many vaults gave which answer. The console belongs to the
// host; nothing here is derived from the key.
func KeyCheckLine(c vaultkey.KeyCheck) string {
	generation := "unknown"
	if _, n, err := splitGeneration(c.Handle); err == nil {
		generation = fmt.Sprintf("v%d", n)
	}
	count := map[string]int{}
	for _, m := range c.Members {
		count[m.State]++
	}
	states := make([]string, 0, len(count))
	for s, n := range count {
		states = append(states, fmt.Sprintf("%s:%d", s, n))
	}
	slices.Sort(states)
	return fmt.Sprintf("DATA KEY CHECK: result=%s generation=%s opens_data=%s vaults=%d threshold=%d states=%s reason=%q",
		c.Result, generation, c.OpensData, len(c.Members), c.Threshold, strings.Join(states, ","), c.Reason)
}
