package launcher

import (
	"context"
	"errors"
	"strings"
	"testing"

	"go.uber.org/zap"

	"github.com/Privasys/enclave-os-virtual/internal/vaultkey"
)

// part0 replaces the vault and volume calls: open says whether the volume is
// open, rebuild answers a rebuild, and opens says whether a key opens the
// header. It records the handles rebuilt.
type part0 struct {
	open     bool
	rebuild  func(handle string) (string, vaultkey.Margin, error)
	opens    func(key string) error
	rebuilds []string
}

func (p *part0) install(t *testing.T) {
	t.Helper()
	prevOpen, prevTest, prevRebuild := volumeOpenFn, testVolumeKeyFn, rebuildVolumeKeyFn
	volumeOpenFn = func(*Launcher, string) bool { return p.open }
	testVolumeKeyFn = func(_ *Launcher, _, key string) error { return p.opens(key) }
	rebuildVolumeKeyFn = func(_ context.Context, _ *zap.Logger, _ vaultkey.Config, handle string, _, _ []byte) (string, vaultkey.Margin, error) {
		p.rebuilds = append(p.rebuilds, handle)
		return p.rebuild(handle)
	}
	t.Cleanup(func() { volumeOpenFn, testVolumeKeyFn, rebuildVolumeKeyFn = prevOpen, prevTest, prevRebuild })
}

func goodKey(handle string) (string, vaultkey.Margin, error) {
	return "k-" + handle, vaultkey.Margin{Gave: 3, Members: 3, Threshold: 2}, nil
}

func replaceReq() LoadRequest {
	return LoadRequest{Name: "app", Image: "example.invalid/x@sha256:" + strings.Repeat("ab", 32), Port: 10001,
		Storage: "1G", KeyHandle: "apps.privasys.org/x/storage-kek/v2",
		VaultEndpoints: []string{"a:1", "b:1", "c:1"}, VaultMrenclave: strings.Repeat("1", 64), VaultAttestationServer: "https://as.test"}
}

// The key the new load will use is rebuilt and tested before the running app
// is stopped, and that very key goes to the load.
func TestPrepareReplaceHandsTheTestedKeyToTheLoad(t *testing.T) {
	p := &part0{open: true, rebuild: goodKey, opens: func(string) error { return nil }}
	p.install(t)
	l := New(Config{}, zap.NewNop())
	req := replaceReq()
	if err := l.PrepareReplace(context.Background(), &req); err != nil {
		t.Fatal(err)
	}
	if req.preparedKey != "k-"+req.KeyHandle || len(p.rebuilds) != 1 || p.rebuilds[0] != req.KeyHandle {
		t.Fatalf("prepared %q, rebuilt %v", req.preparedKey, p.rebuilds)
	}
	if km := l.keyMarginOf("app"); km == nil || km.Gave != 3 || km.Error != "" {
		t.Fatalf("margin = %+v", km)
	}
}

// If the key cannot be rebuilt, or a key from another group or generation
// does not open the header, the replace is refused and the running app kept.
func TestPrepareReplaceRefusesAKeyThatCannotOpenTheVolume(t *testing.T) {
	for name, p := range map[string]*part0{
		"not rebuilt": {open: true, opens: func(string) error { return nil },
			rebuild: func(string) (string, vaultkey.Margin, error) {
				return "", vaultkey.Margin{Gave: 1, Members: 3, Threshold: 2}, errors.New("1 of 3 gave it")
			}},
		"another key": {open: true, rebuild: goodKey,
			opens: func(string) error { return errors.New("No key available with this passphrase") }},
	} {
		p.install(t)
		l := New(Config{}, zap.NewNop())
		req := replaceReq()
		err := l.PrepareReplace(context.Background(), &req)
		if err == nil || !strings.Contains(err.Error(), "keeps running") || req.preparedKey != "" {
			t.Errorf("%s: err %v, prepared %q", name, err, req.preparedKey)
		}
		if km := l.keyMarginOf("app"); km == nil || km.Error == "" || km.ReplaceRefused == "" {
			t.Errorf("%s: margin = %+v; want the error and the refusal recorded", name, km)
		}
	}
}

// Nothing to check when the volume is not open, or the app has no
// vault-backed volume, or the load is a restore.
func TestPrepareReplaceOnlyForAnOpenVaultVolume(t *testing.T) {
	p := &part0{open: false, rebuild: goodKey, opens: func(string) error { return nil }}
	p.install(t)
	l := New(Config{}, zap.NewNop())
	req := replaceReq()
	if err := l.PrepareReplace(context.Background(), &req); err != nil || len(p.rebuilds) != 0 {
		t.Fatalf("closed volume: %v, rebuilt %v", err, p.rebuilds)
	}
	p.open = true
	req.KeyHandle = ""
	if err := l.PrepareReplace(context.Background(), &req); err != nil || len(p.rebuilds) != 0 {
		t.Fatalf("no key handle: %v, rebuilt %v", err, p.rebuilds)
	}
}

// A stop keeps the volume open when its key cannot be rebuilt now, closes it
// when it can, and follows the explicit choices.
func TestStopKeepsTheVolumeWhenItsKeyCannotBeRebuilt(t *testing.T) {
	ok := &part0{open: true, rebuild: goodKey, opens: func(string) error { return nil }}
	gone := &part0{open: true, opens: func(string) error { return nil },
		rebuild: func(string) (string, vaultkey.Margin, error) {
			return "", vaultkey.Margin{Gave: 1, Members: 2, Threshold: 2}, errors.New("1 of 2 gave it")
		}}
	cases := []struct {
		name string
		p    *part0
		opts StopOptions
		keep bool
	}{
		{"key rebuilt: closed", ok, StopOptions{}, false},
		{"key not rebuilt: kept", gone, StopOptions{}, true},
		{"key not rebuilt, owner forces: closed", gone, StopOptions{ForceClose: true}, false},
		{"keep asked: kept", ok, StopOptions{KeepVolume: true}, true},
	}
	for _, c := range cases {
		c.p.install(t)
		c.p.rebuilds = nil
		l := New(Config{}, zap.NewNop())
		l.backupBases["app"] = replaceReq()
		keep, err := l.stopKeepsVolume(context.Background(), "app", c.opts)
		if err != nil || keep != c.keep {
			t.Errorf("%s: keep %v err %v", c.name, keep, err)
		}
		if c.opts.ForceClose && len(c.p.rebuilds) != 0 {
			t.Errorf("%s: rebuilt on a forced close", c.name)
		}
	}
	l := New(Config{}, zap.NewNop())
	if _, err := l.stopKeepsVolume(context.Background(), "app", StopOptions{KeepVolume: true, ForceClose: true}); err == nil {
		t.Error("keep and force-close together accepted")
	}
}

// After a rotation the stop check rebuilds the key the volume now opens with.
func TestStopChecksTheKeyAfterARotation(t *testing.T) {
	p := &part0{open: true, rebuild: goodKey, opens: func(string) error { return nil }}
	p.install(t)
	l := New(Config{}, zap.NewNop())
	l.backupBases["app"] = replaceReq()
	l.noteKeyMoved("app", "apps.privasys.org/x/storage-kek/v3", []string{"d:1", "e:1"}, strings.Repeat("2", 64), "https://as.test")
	if _, err := l.stopKeepsVolume(context.Background(), "app", StopOptions{}); err != nil {
		t.Fatal(err)
	}
	if len(p.rebuilds) != 1 || p.rebuilds[0] != "apps.privasys.org/x/storage-kek/v3" {
		t.Fatalf("rebuilt %v", p.rebuilds)
	}
}

func TestClearPreparedKey(t *testing.T) {
	req := LoadRequest{preparedKey: "k"}
	req.ClearPreparedKey()
	if req.preparedKey != "" {
		t.Fatal("the prepared key stayed")
	}
}
