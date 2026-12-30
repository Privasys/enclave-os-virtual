package launcher

import (
	"context"
	"errors"
	"fmt"
	"testing"

	"go.uber.org/zap"

	"github.com/Privasys/enclave-os-virtual/internal/manifest"
	"github.com/Privasys/enclave-os-virtual/internal/vaultkey"
	"github.com/Privasys/enclave-os-virtual/internal/volume"
)

func checkedLauncher() *Launcher {
	l := New(Config{}, zap.NewNop())
	req := replaceReq()
	l.specs["app"] = manifest.Container{Name: "app"}
	l.imageDigests["app"] = []byte{1}
	l.backupBases["app"] = req
	return l
}

func ready() error { return nil }

// The check reads the key the volume runs on and tests it there. Only
// cryptsetup's definite answer makes it a failure.
func TestCheckVolumeKey(t *testing.T) {
	wrong := fmt.Errorf("x: %w", volume.ErrKeyOpensNothing)
	for name, tc := range map[string]struct {
		opens  error
		result string
	}{"opens": {nil, vaultkey.CheckPass}, "wrong key": {wrong, vaultkey.CheckFail}, "busy": {errors.New("busy"), vaultkey.CheckUnknown}} {
		p := &part0{open: true, opens: func(string) error { return tc.opens }, rebuild: func(string) (string, vaultkey.Margin, error) {
			return "aa", vaultkey.Margin{Members: 1, Threshold: 1, Reads: []vaultkey.MemberRead{{Endpoint: "a:1", State: vaultkey.StateOK}}}, nil
		}}
		p.install(t)
		l := checkedLauncher()
		c, err := l.CheckVolumeKey(context.Background(), "app", ready)
		if err != nil || c.Result != tc.result || c.Handle != replaceReq().KeyHandle {
			t.Errorf("%s: %+v, %v", name, c, err)
		}
		if l.keyMarginOf("app") != nil {
			t.Errorf("%s: the check changed the app's recorded margin", name)
		}
	}
}

// No vault is asked when there is too little memory, no such app, no vault
// key, or a key on the move.
func TestCheckVolumeKeyAsksNoVaultWithoutReason(t *testing.T) {
	p := &part0{open: true, rebuild: goodKey, opens: func(string) error { return nil }}
	p.install(t)
	l := checkedLauncher()
	low := errors.New("too little memory")
	if c, err := l.CheckVolumeKey(context.Background(), "app", func() error { return low }); err != nil || c.Result != vaultkey.CheckUnknown || c.Reason != low.Error() {
		t.Errorf("low memory: %+v, %v", c, err)
	}
	if _, err := l.CheckVolumeKey(context.Background(), "other", ready); !errors.Is(err, ErrNotLoaded) {
		t.Errorf("not loaded: %v", err)
	}
	l.rotating = map[string]bool{"app": true}
	if _, err := l.CheckVolumeKey(context.Background(), "app", ready); !errors.Is(err, ErrKeyMoving) {
		t.Errorf("rotating: %v", err)
	}
	l = checkedLauncher()
	l.backupBases["app"] = LoadRequest{Name: "app"}
	if _, err := l.CheckVolumeKey(context.Background(), "app", ready); !errors.Is(err, vaultkey.ErrNoVaultKey) {
		t.Errorf("no vault key: %v", err)
	}
	if len(p.rebuilds) != 0 {
		t.Errorf("vaults asked for %v", p.rebuilds)
	}
}

// A key that moves during the check loses its old slot for a good reason: the
// result is unknown, never a failure.
func TestCheckVolumeKeyDuringAMove(t *testing.T) {
	for name, move := range map[string]func(*Launcher){
		"moved":    func(l *Launcher) { l.noteKeyMoved("app", "k/v9", []string{"a:1"}, "m", "s") },
		"moving":   func(l *Launcher) { l.mu.Lock(); l.rotating = map[string]bool{"app": true}; l.mu.Unlock() },
		"unloaded": func(l *Launcher) { l.mu.Lock(); delete(l.specs, "app"); l.mu.Unlock() },
	} {
		l := checkedLauncher()
		p := &part0{open: true, rebuild: goodKey, opens: func(string) error { move(l); return volume.ErrKeyOpensNothing }}
		p.install(t)
		if c, err := l.CheckVolumeKey(context.Background(), "app", ready); err != nil || c.Result != vaultkey.CheckUnknown {
			t.Errorf("%s: %+v, %v", name, c, err)
		}
	}
}
