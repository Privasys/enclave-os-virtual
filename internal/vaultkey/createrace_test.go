package vaultkey

import (
	"context"
	"errors"
	"strings"
	"testing"

	vault "github.com/Privasys/enclave-vaults-client/go/vault"
	"go.uber.org/zap"
)

// raceConn is a fake vault connection whose ExportKey can make a share appear
// after a number of exports (a key move landing between collect and create),
// and whose CreateKey can answer "already exists".
type raceConn struct {
	fakeConn
	exports  *int
	appearAt int // after this many exports across the fleet, the share appears
	appear   func()
	exists   bool
}

func (c raceConn) ExportKey(ctx context.Context, handle string) ([]byte, error) {
	*c.exports++
	if c.appear != nil && *c.exports == c.appearAt {
		c.appear()
	}
	return c.fakeConn.ExportKey(ctx, handle)
}

func (c raceConn) CreateKey(ctx context.Context, handle string, m []byte, g string) (uint64, error) {
	if c.exists {
		return 0, errors.New("key already exists")
	}
	return c.fakeConn.CreateKey(ctx, handle, m, g)
}

func raceFleet(t *testing.T, vs map[string]*fakeVault, wrap func(ep string, fc fakeConn) vaultConn) {
	t.Helper()
	fleet(t, vs)
	prev := dial
	dial = func(ctx context.Context, ep string, o vault.DialOptions) (vaultConn, error) {
		v, ok := vs[ep]
		if !ok {
			return nil, errors.New("unreachable")
		}
		return wrap(ep, fakeConn{v}), nil
	}
	t.Cleanup(func() { dial = prev })
}

func createdAny(vs map[string]*fakeVault, handle string) bool {
	for _, v := range vs {
		if _, ok := v.created[handle]; ok {
			return true
		}
	}
	return false
}

// A stale handle over a volume that holds data: BeforeProvision refuses, and no
// vault is asked to create anything.
func TestBeforeProvisionRefusalCreatesNothing(t *testing.T) {
	vs := map[string]*fakeVault{"a:1": {}, "b:1": {}, "c:1": {}}
	fleet(t, vs)
	cfg := cfgOf("a:1", "b:1", "c:1")
	cfg.BeforeProvision = func() error { return errors.New("the volume already holds data") }
	_, _, _, err := ResolveOrProvision(context.Background(), zap.NewNop(), cfg, "k/v19", "grant", nil, nil)
	if err == nil || !strings.Contains(err.Error(), "already holds data") {
		t.Fatalf("err = %v", err)
	}
	if createdAny(vs, "k/v19") {
		t.Fatal("a share was created")
	}
}

// A key move lands between the first collect and the create: the second
// collect sees it and nothing is created.
func TestKeyAppearingBeforeCreateRefuses(t *testing.T) {
	vs := map[string]*fakeVault{"a:1": {}, "b:1": {}, "c:1": {}}
	n := 0
	raceFleet(t, vs, func(ep string, fc fakeConn) vaultConn {
		return raceConn{fakeConn: fc, exports: &n, appearAt: 3, appear: func() {
			vs["a:1"].shares["k/v20"] = encodeShare(make([]byte, generationSize), &vault.Share{X: 1, Data: make([]byte, dekSize)})
		}}
	})
	_, _, _, err := ResolveOrProvision(context.Background(), zap.NewNop(), cfgOf("a:1", "b:1", "c:1"), "k/v20", "grant", nil, nil)
	if err == nil || !strings.Contains(err.Error(), "appeared on 1 of 3 vaults") {
		t.Fatalf("err = %v", err)
	}
	if createdAny(vs, "k/v20") {
		t.Fatal("a share was created")
	}
}

// A vault answers "already exists" on a first create attempt: someone else
// wrote the handle since both collects; the value is never used.
func TestCreateRacedIsNotUsed(t *testing.T) {
	vs := map[string]*fakeVault{"a:1": {}, "b:1": {}, "c:1": {}}
	n := 0
	raceFleet(t, vs, func(ep string, fc fakeConn) vaultConn {
		return raceConn{fakeConn: fc, exports: &n, exists: ep == "c:1"}
	})
	dek, _, _, err := ResolveOrProvision(context.Background(), zap.NewNop(), cfgOf("a:1", "b:1", "c:1"), "k/v20", "grant", nil, nil)
	if err == nil || dek != "" || !strings.Contains(err.Error(), "created by someone else on 1 of 3") {
		t.Fatalf("dek %q err %v", dek, err)
	}
}

// A clean first boot still creates.
func TestCleanFirstBootStillCreates(t *testing.T) {
	vs := map[string]*fakeVault{"a:1": {}, "b:1": {}, "c:1": {}}
	fleet(t, vs)
	dek, _, existed, err := ResolveOrProvision(context.Background(), zap.NewNop(), cfgOf("a:1", "b:1", "c:1"), "k/v1", "grant", nil, nil)
	if err != nil || dek == "" || existed {
		t.Fatalf("dek %q existed %v err %v", dek, existed, err)
	}
	for ep, v := range vs {
		if _, ok := v.created["k/v1"]; !ok {
			t.Errorf("%s: no share", ep)
		}
	}
}
