package launcher

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/Privasys/enclave-os-virtual/internal/vaultkey"
	"github.com/Privasys/enclave-os-virtual/internal/volume"
	"go.uber.org/zap"
)

// rotateTestLauncher is a loaded vault-backed app, with the renewal's vault
// calls replaced: resolve answers at once, renew waits for release.
func rotateTestLauncher(t *testing.T, inRenew chan<- struct{}, release <-chan struct{}) *Launcher {
	t.Helper()
	prevResolve, prevRenew, prevTest := renewResolveFn, renewFn, testVolumeKeyFn
	t.Cleanup(func() { renewResolveFn, renewFn, testVolumeKeyFn = prevResolve, prevRenew, prevTest })
	renewResolveFn = func(context.Context, *zap.Logger, vaultkey.Config, string, string, []byte, []byte) (string, string, bool, error) {
		return "aa11", "vault", false, nil
	}
	testVolumeKeyFn = func(*Launcher, string, string) error { return nil }
	renewFn = func(context.Context, *zap.Logger, vaultkey.Config, vaultkey.Config, string, string, string, []byte, []byte, []byte, bool) (string, string, vaultkey.NarrowResult, error) {
		inRenew <- struct{}{}
		<-release
		return "aa11", "vault:app/v2", vaultkey.NarrowResult{}, nil
	}
	l := New(Config{}, zap.NewNop())
	l.volMgr = &volume.Manager{}
	l.persistentVolume["app"] = true
	l.imageDigests["app"] = []byte{1}
	l.volumeEncryption["app"] = "vault:app/v1"
	l.loadSeq = 1
	l.instances["app"] = 1
	return l
}

func renewReq() RotateRequest {
	return RotateRequest{Name: "app", Phase: RotatePhaseRenew, OldHandle: "app/v1", NewHandle: "app/v2",
		VaultEndpoints: []string{"v:1"}, VaultMrenclave: "00"}
}

// While a renewal waits on the vaults, the launcher lock is free: every
// app's call to the manager can read launcher state (2026-12-17, a dev vault
// roll renewed every app and stalled them all).
func TestRotateLeavesTheLockFreeDuringVaultCalls(t *testing.T) {
	inRenew, release := make(chan struct{}), make(chan struct{})
	l := rotateTestLauncher(t, inRenew, release)
	done := make(chan error, 1)
	go func() { done <- l.RotateVolumeKey(context.Background(), renewReq()) }()
	<-inRenew

	got := make(chan struct{})
	go func() {
		l.mu.RLock()
		l.mu.RUnlock()
		l.mu.Lock()
		l.mu.Unlock()
		close(got)
	}()
	select {
	case <-got:
	case <-time.After(2 * time.Second):
		t.Fatal("l.mu is held while the renewal waits on the vaults")
	}

	// A second rotation of the same app is refused meanwhile.
	if err := l.RotateVolumeKey(context.Background(), renewReq()); err == nil || !strings.Contains(err.Error(), "already running") {
		t.Fatalf("a concurrent rotation: %v", err)
	}
	close(release)
	if err := <-done; err != nil {
		t.Fatalf("renew: %v", err)
	}
	if l.volumeEncryption["app"] != "vault:app/v2" {
		t.Fatalf("not applied: %q", l.volumeEncryption["app"])
	}
	if l.rotating["app"] {
		t.Fatal("the rotation mark was left behind")
	}
}

// An app unloaded or replaced while its key was with the vaults: nothing is
// applied to it.
func TestRotateAppliesNothingToAnAppThatChanged(t *testing.T) {
	for name, change := range map[string]func(l *Launcher){
		"unloaded": func(l *Launcher) { delete(l.persistentVolume, "app") },
		"replaced": func(l *Launcher) { l.imageDigests["app"] = []byte{2} },
		// An unload and a reload of the same image: the new instance opened
		// its volume key on its own, so it is not the one being rotated.
		"reloaded on the same image": func(l *Launcher) { l.loadSeq++; l.instances["app"] = l.loadSeq },
	} {
		t.Run(name, func(t *testing.T) {
			inRenew, release := make(chan struct{}), make(chan struct{})
			l := rotateTestLauncher(t, inRenew, release)
			done := make(chan error, 1)
			go func() { done <- l.RotateVolumeKey(context.Background(), renewReq()) }()
			<-inRenew
			l.mu.Lock()
			change(l)
			l.mu.Unlock()
			close(release)
			if err := <-done; err == nil || !strings.Contains(err.Error(), "nothing applied") {
				t.Fatalf("err = %v", err)
			}
			if l.volumeEncryption["app"] != "vault:app/v1" {
				t.Fatalf("applied anyway: %q", l.volumeEncryption["app"])
			}
		})
	}
}

// A load of an app whose key rotation is running is refused: it would open
// the volume with whatever generation the vaults hold mid-rotation.
func TestLoadRefusedDuringItsRotation(t *testing.T) {
	inRenew, release := make(chan struct{}), make(chan struct{})
	l := rotateTestLauncher(t, inRenew, release)
	done := make(chan error, 1)
	go func() { done <- l.RotateVolumeKey(context.Background(), renewReq()) }()
	<-inRenew
	l.mu.Lock()
	err := l.reserveLoadLocked("app", loadReservation{image: "img@sha256:ab"})
	other := l.reserveLoadLocked("other", loadReservation{image: "img@sha256:cd"})
	l.mu.Unlock()
	if err == nil || !strings.Contains(err.Error(), "rotation running") {
		t.Fatalf("a load during its rotation: %v", err)
	}
	if other != nil {
		t.Fatalf("another app's load was refused: %v", other)
	}
	close(release)
	<-done
	l.mu.Lock()
	err = l.reserveLoadLocked("app", loadReservation{image: "img@sha256:ab"})
	l.mu.Unlock()
	if err != nil && strings.Contains(err.Error(), "rotation running") {
		t.Fatalf("still refused after the rotation ended: %v", err)
	}
}
