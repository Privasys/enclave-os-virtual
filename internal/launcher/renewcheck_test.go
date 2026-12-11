package launcher

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/Privasys/enclave-os-virtual/internal/vaultkey"
	"github.com/Privasys/enclave-os-virtual/internal/volume"
	"go.uber.org/zap"
)

// A renewal whose old handle gives a key that does not open the volume is
// refused before any vault call that creates the new generation, and the
// volume's recorded vaults stay as they were.
func TestRenewRefusesAKeyThatDoesNotOpenTheVolume(t *testing.T) {
	prevResolve, prevRenew, prevTest := renewResolveFn, renewFn, testVolumeKeyFn
	t.Cleanup(func() { renewResolveFn, renewFn, testVolumeKeyFn = prevResolve, prevRenew, prevTest })

	const volumeKey = "aa11"
	renewResolveFn = func(context.Context, *zap.Logger, vaultkey.Config, string, string, []byte, []byte) (string, string, bool, error) {
		return "bb22", "vault", false, nil // some other vault's key
	}
	renewed := false
	renewFn = func(context.Context, *zap.Logger, vaultkey.Config, vaultkey.Config, string, string, string, []byte, []byte, []byte, bool) (string, string, vaultkey.NarrowResult, error) {
		renewed = true
		return "bb22", "vault", vaultkey.NarrowResult{}, nil
	}
	testVolumeKeyFn = func(_ *Launcher, _, key string) error {
		if key != volumeKey {
			return errors.New("no key available with this passphrase")
		}
		return nil
	}

	l := &Launcher{
		log:              zap.NewNop(),
		volMgr:           &volume.Manager{},
		persistentVolume: map[string]bool{"app": true},
		imageDigests:     map[string][]byte{"app": {1}},
		backupBases:      map[string]LoadRequest{"app": {KeyHandle: "app/v1", VaultEndpoints: []string{"real:1"}}},
	}
	err := l.RotateVolumeKey(context.Background(), RotateRequest{
		Name: "app", Phase: RotatePhaseRenew, OldHandle: "evil/v1", NewHandle: "evil/v2",
		VaultEndpoints: []string{"evil:1"}, VaultMrenclave: "00",
	})
	if err == nil || !strings.Contains(err.Error(), "does not open this volume") {
		t.Fatalf("err = %v, want the renewal refused", err)
	}
	if renewed {
		t.Fatal("the new generation was created before the old key was checked")
	}
	if b := l.backupBases["app"]; b.KeyHandle != "app/v1" || b.VaultEndpoints[0] != "real:1" {
		t.Fatalf("recorded key config changed: %+v", b)
	}
}
