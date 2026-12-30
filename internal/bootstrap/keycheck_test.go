package bootstrap

import (
	"context"
	"errors"
	"fmt"
	"path/filepath"
	"strings"
	"testing"

	"go.uber.org/zap"

	"github.com/Privasys/enclave-os-virtual/internal/vaultkey"
	"github.com/Privasys/enclave-os-virtual/internal/volume"
)

func TestCheckDataKey(t *testing.T) {
	prevLoc, prevRead, prevTest, prevMem, prevLock := dataKeyLocator, readDataKeyFn, luksTestKey, readMemInfo, dataKeyLock
	t.Cleanup(func() {
		dataKeyLocator, readDataKeyFn, luksTestKey, readMemInfo, dataKeyLock = prevLoc, prevRead, prevTest, prevMem, prevLock
	})
	dataKeyLock = filepath.Join(t.TempDir(), "lock")
	var locErr, readErr, opens error
	mem, asked := "MemAvailable: 9000000 kB\n", 0
	dataKeyLocator = func(context.Context, string) (*vaultLocator, error) { return locFixture(), locErr }
	readMemInfo = func() ([]byte, error) { return []byte(mem), nil }
	luksTestKey = func(context.Context, string, string) error { return opens }
	readDataKeyFn = func(context.Context, *zap.Logger, Config, *vaultLocator, func(string) error) (string, vaultkey.Margin, error) {
		asked++
		return "aa", vaultkey.Margin{Members: 1, Threshold: 1, Reads: []vaultkey.MemberRead{{Endpoint: "a:1", State: vaultkey.StateOK}}}, readErr
	}
	check := func() (vaultkey.KeyCheck, error) {
		return CheckDataKey(context.Background(), zap.NewNop(), Config{}, "/dev/x")
	}
	if c, err := check(); err != nil || c.Result != vaultkey.CheckPass || c.Handle != locFixture().Handle {
		t.Fatalf("%+v, %v", c, err)
	}
	opens = fmt.Errorf("x: %w", volume.ErrKeyOpensNothing)
	if c, err := check(); err != nil || c.Result != vaultkey.CheckFail {
		t.Fatalf("wrong key: %+v, %v", c, err)
	}
	opens, readErr = nil, errors.New("the control plane does not answer")
	if c, err := check(); err != nil || c.Result != vaultkey.CheckUnknown || c.Reason != readErr.Error() {
		t.Fatalf("no read: %+v, %v", c, err)
	}

	asked, mem = 0, "MemAvailable: 1000000 kB\n"
	if c, err := check(); err != nil || c.Result != vaultkey.CheckUnknown || c.Reason == "" {
		t.Fatalf("low memory: %+v, %v", c, err)
	}
	locErr = fmt.Errorf("%w: x", errNoLocator)
	if _, err := check(); !errors.Is(err, vaultkey.ErrNoVaultKey) {
		t.Fatalf("no locator: %v", err)
	}
	unlock, err := lockDataKey()
	if err != nil {
		t.Fatal(err)
	}
	defer unlock()
	if _, err := check(); !errors.Is(err, ErrDataKeyBusy) {
		t.Fatalf("during a renewal: %v", err)
	}
	if asked != 0 {
		t.Fatalf("the vaults were asked %d times", asked)
	}
}

// A check-only boot tries an unknown answer again and prints one line with no
// handle in it.
func TestCheckDataKeyAtBoot(t *testing.T) {
	prevLoc, prevRead, prevTest, prevMem, prevLock, prevWait := dataKeyLocator, readDataKeyFn, luksTestKey, readMemInfo, dataKeyLock, bootCheckWait
	t.Cleanup(func() {
		dataKeyLocator, readDataKeyFn, luksTestKey, readMemInfo, dataKeyLock, bootCheckWait = prevLoc, prevRead, prevTest, prevMem, prevLock, prevWait
	})
	dataKeyLock, bootCheckWait = filepath.Join(t.TempDir(), "lock"), 0
	loc := locFixture()
	loc.Handle = "apps.privasys.org/abc/manager/data/v16"
	dataKeyLocator = func(context.Context, string) (*vaultLocator, error) { return loc, nil }
	readMemInfo = func() ([]byte, error) { return []byte("MemAvailable: 9000000 kB\n"), nil }
	var opens error
	luksTestKey = func(context.Context, string, string) error { return opens }
	tries, down := 0, 1
	readDataKeyFn = func(context.Context, *zap.Logger, Config, *vaultLocator, func(string) error) (string, vaultkey.Margin, error) {
		tries++
		if tries <= down {
			return "", vaultkey.Margin{Threshold: 2}, errors.New("no network")
		}
		return "aa", vaultkey.Margin{Members: 3, Threshold: 2, Reads: []vaultkey.MemberRead{{Endpoint: "a", State: "ok"}, {Endpoint: "b", State: "ok"}, {Endpoint: "c", State: "ok"}}}, nil
	}
	run := func() string {
		tries = 0
		return KeyCheckLine(CheckDataKeyAtBoot(context.Background(), zap.NewNop(), Config{}, "/dev/x"))
	}
	if got, want := run(), `DATA KEY CHECK: result=pass generation=v16 opens_data=yes vaults=3 threshold=2 states=ok:3 reason=""`; got != want || tries != 2 {
		t.Fatalf("%d tries: %s", tries, got)
	}
	down = 9
	if got, want := run(), `DATA KEY CHECK: result=unknown generation=v16 opens_data=not_tested vaults=0 threshold=2 states= reason="no network"`; got != want || tries != 3 {
		t.Fatalf("%d tries: %s", tries, got)
	}
	down, opens = 0, volume.ErrKeyOpensNothing
	if got := run(); tries != 1 || !strings.Contains(got, "result=fail generation=v16 opens_data=no ") {
		t.Fatalf("%d tries: %s", tries, got)
	}
}
