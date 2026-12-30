package launcher

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"testing"

	"go.uber.org/zap"

	"github.com/Privasys/enclave-os-virtual/internal/bootstrap"
	"github.com/Privasys/enclave-os-virtual/internal/vaultkey"
	"github.com/Privasys/enclave-os-virtual/internal/volume"
)

// Each phase that tests a key is refused while memory is short, with no vault
// asked and no slot touched, and goes through when sent again. A deletion of
// the previous generation and a load are never refused for memory.
func TestLowMemory(t *testing.T) {
	prevMem, prevRotate, prevRenew := enoughMemoryFn, rotateFn, renewFn
	prevResolve, prevRebuild, prevOpen := renewResolveFn, rebuildVolumeKeyFn, volumeOpenFn
	prevTest, prevAdd, prevRemove := testVolumeKeyFn, addVolumeKeyFn, removeVolumeKeyFn
	t.Cleanup(func() {
		enoughMemoryFn, rotateFn, renewFn = prevMem, prevRotate, prevRenew
		renewResolveFn, rebuildVolumeKeyFn, volumeOpenFn = prevResolve, prevRebuild, prevOpen
		testVolumeKeyFn, addVolumeKeyFn, removeVolumeKeyFn = prevTest, prevAdd, prevRemove
	})
	low, looked := true, 0
	enoughMemoryFn = func() error {
		if looked++; low {
			return fmt.Errorf("%w: a test", bootstrap.ErrLowMemory)
		}
		return nil
	}
	every := vaultkey.Margin{Members: 1, Threshold: 1, Reads: []vaultkey.MemberRead{{Endpoint: "v", State: "ok"}}}
	// app/v1 holds aa, app/v2 bb; a renewal keeps aa.
	vaults, slots := 0, map[string]bool{}
	renewResolveFn = func(_ context.Context, _ *zap.Logger, c vaultkey.Config, _, _ string, _, _ []byte) (string, string, bool, error) {
		vaults++
		if c.OnRead != nil {
			c.OnRead(every, nil)
		}
		return "aa", "vault:app/v1", true, nil
	}
	rotateFn = func(context.Context, *zap.Logger, vaultkey.Config, vaultkey.Config, string, string, string, []byte, []byte) (string, string, bool, error) {
		vaults++
		return "bb", "vault:app/v2", true, nil
	}
	renewFn = func(context.Context, *zap.Logger, vaultkey.Config, vaultkey.Config, string, string, string, []byte, []byte, []byte, bool) (string, string, vaultkey.NarrowResult, error) {
		vaults++
		return "aa", "vault:app/v2", vaultkey.NarrowResult{}, nil
	}
	rebuildVolumeKeyFn = func(context.Context, *zap.Logger, vaultkey.Config, string, []byte, []byte) (string, vaultkey.Margin, error) {
		vaults++
		return "bb", every, nil
	}
	testVolumeKeyFn = func(_ *Launcher, _, key string) error {
		if !slots[key] {
			return volume.ErrKeyOpensNothing
		}
		return nil
	}
	addVolumeKeyFn = func(_ *Launcher, _, _, next string) error { slots[next] = true; return nil }
	removeVolumeKeyFn = func(_ *Launcher, _, key string) error { delete(slots, key); return nil }

	for _, tc := range []struct {
		phase         RotatePhase
		runs          string
		before, after map[string]bool
		origin        string
	}{
		{RotatePhaseAdd, "app/v1", map[string]bool{"aa": true}, map[string]bool{"aa": true, "bb": true}, "vault:app/v2"},
		{RotatePhaseRenew, "app/v1", map[string]bool{"aa": true}, map[string]bool{"aa": true}, "vault:app/v2"},
		{RotatePhaseRetire, "app/v2", map[string]bool{"aa": true, "bb": true}, map[string]bool{"bb": true}, "vault:app/v2"},
	} {
		t.Run(string(tc.phase), func(t *testing.T) {
			low, vaults, slots = true, 0, maps.Clone(tc.before)
			l := New(Config{}, zap.NewNop())
			l.volMgr = &volume.Manager{}
			l.persistentVolume["app"] = true
			l.imageDigests["app"] = []byte{1}
			l.appIDs["app"] = make([]byte, 16)
			l.volumeEncryption["app"] = "vault:" + tc.runs
			l.backupBases["app"] = LoadRequest{Name: "app", KeyHandle: tc.runs}
			req := RotateRequest{Name: "app", Phase: tc.phase, OldHandle: "app/v1", NewHandle: "app/v2"}
			err := l.RotateVolumeKey(context.Background(), req)
			if !errors.Is(err, bootstrap.ErrLowMemory) || vaults != 0 || !maps.Equal(slots, tc.before) ||
				l.volumeEncryption["app"] != "vault:"+tc.runs || l.backupBases["app"].KeyHandle != tc.runs || l.rotating["app"] {
				t.Fatalf("short of memory: err %v, %d vault calls, slots %v, on %s", err, vaults, slots, l.volumeEncryption["app"])
			}
			low = false
			if err := l.RotateVolumeKey(context.Background(), req); err != nil || !maps.Equal(slots, tc.after) || l.volumeEncryption["app"] != tc.origin {
				t.Fatalf("sent again: err %v, slots %v, on %s", err, slots, l.volumeEncryption["app"])
			}
		})
	}

	low, looked = true, 0
	l := New(Config{}, zap.NewNop())
	l.volMgr = &volume.Manager{}
	l.persistentVolume["app"] = true
	l.imageDigests["app"] = []byte{1}
	err := l.RotateVolumeKey(context.Background(), RotateRequest{Name: "app", Phase: RotatePhaseRenewRetire, OldHandle: "app/v1", NewHandle: "app/v2"})
	if !errors.Is(err, vaultkey.ErrNotRetired) || looked != 0 {
		t.Fatalf("renew-retire: %v, memory looked at %d times", err, looked)
	}
	volumeOpenFn = func(*Launcher, string) bool { return true }
	slots = map[string]bool{"bb": true}
	req := replaceReq()
	if err := l.PrepareReplace(context.Background(), &req); err != nil || req.preparedKey != "bb" || looked != 0 {
		t.Fatalf("a load: %v, memory looked at %d times", err, looked)
	}
}
