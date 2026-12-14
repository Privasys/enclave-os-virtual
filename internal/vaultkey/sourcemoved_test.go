package vaultkey

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"

	vault "github.com/Privasys/enclave-vaults-client/go/vault"
	"go.uber.org/zap"
	"go.uber.org/zap/zaptest/observer"
)

// policyConn counts policy reads on the source vaults and, after the first
// full read (one per source vault), applies a policy change on every source:
// a retire landing between the read and the target's create.
type policyConn struct {
	fakeConn
	reads   *int
	sources int
	change  func()
}

func (c policyConn) GetPolicyRaw(ctx context.Context, handle string) (json.RawMessage, uint32, error) {
	p, v, err := c.fakeConn.GetPolicyRaw(ctx, handle)
	if err == nil {
		*c.reads++
		if *c.reads == c.sources && c.change != nil {
			c.change()
		}
	}
	return p, v, err
}

const retired = `{"version":1,"principals":{"owner":"o"},"operations":[],"future_field":{"kept":true},"retired":["tee:old"]}`

func moveFleet(t *testing.T, change bool) map[string]*fakeVault {
	t.Helper()
	vs := map[string]*fakeVault{
		"a": source("m1"), "b": source("m2"), "c": source("m3"),
		"x": {member: "n1", billing: "b1"}, "y": {member: "n2", billing: "b1"},
	}
	fleet(t, vs)
	reads := 0
	var apply func()
	if change {
		apply = func() {
			for _, ep := range []string{"a", "b", "c"} {
				vs[ep].policies["k/v1"] = json.RawMessage(retired)
				vs[ep].versions["k/v1"] = 8
			}
		}
	}
	prev := dial
	dial = func(ctx context.Context, ep string, o vault.DialOptions) (vaultConn, error) {
		v, ok := vs[ep]
		if !ok {
			return nil, errors.New("unreachable")
		}
		return policyConn{fakeConn: fakeConn{v}, reads: &reads, sources: 3, change: apply}, nil
	}
	t.Cleanup(func() { dial = prev })
	return vs
}

// A policy change on the source during a carried renewal fails the renewal:
// it is never reported done with the older policy carried.
func TestRenewFailsWhenTheSourcePolicyMoved(t *testing.T) {
	moveFleet(t, true)
	hexKey, _, _, err := Renew(context.Background(), zap.NewNop(), cfgOf("a", "b", "c"), cfgOf("x", "y"), "k/v1", "k/v2", "g", material, nil, nil, false)
	if err == nil || hexKey != "" || !strings.Contains(err.Error(), "changed during the renewal (version 7, now 8)") {
		t.Fatalf("key %q err %v", hexKey, err)
	}
}

func TestRotateFailsWhenTheSourcePolicyMoved(t *testing.T) {
	moveFleet(t, true)
	hexKey, _, _, err := Rotate(context.Background(), zap.NewNop(), cfgOf("a", "b", "c"), cfgOf("x", "y"), "k/v1", "k/v2", "g", nil, nil)
	if err == nil || hexKey != "" || !strings.Contains(err.Error(), "changed during the renewal") {
		t.Fatalf("key %q err %v", hexKey, err)
	}
}

// Unchanged, the move succeeds as before.
func TestRenewSucceedsWhenTheSourceIsUnchanged(t *testing.T) {
	vs := moveFleet(t, false)
	if _, _, _, err := Renew(context.Background(), zap.NewNop(), cfgOf("a", "b", "c"), cfgOf("x", "y"), "k/v1", "k/v2", "g", material, nil, nil, false); err != nil {
		t.Fatal(err)
	}
	if r := vs["x"].created["k/v2"]; r == nil || r.PolicyVersion != 7 {
		t.Fatalf("create = %+v", r)
	}
}

// A source change during the move: the target generation is discarded on
// every target member, and the renewal fails without a stale entry.
func TestSourceMovedDiscardsTheTarget(t *testing.T) {
	vs := moveFleet(t, true)
	_, _, _, err := Renew(context.Background(), zap.NewNop(), cfgOf("a", "b", "c"), cfgOf("x", "y"), "k/v1", "k/v2", "g", material, nil, nil, false)
	var stale *StaleGenerationError
	if err == nil || errors.As(err, &stale) {
		t.Fatalf("err = %v", err)
	}
	for _, ep := range []string{"x", "y"} {
		if !vs[ep].discarded["k/v2"] {
			t.Errorf("%s: not discarded", ep)
		}
	}
}

// A target member that refuses the discard: the error names it as stale, and
// the line is logged at error level.
func TestUndiscardedTargetIsStale(t *testing.T) {
	vs := moveFleet(t, true)
	vs["y"].discardErr = &vault.ErrVaultError{Message: "the key was used"}
	core, logs := observer.New(zap.ErrorLevel)
	_, _, _, err := Renew(context.Background(), zap.New(core), cfgOf("a", "b", "c"), cfgOf("x", "y"), "k/v1", "k/v2", "g", material, nil, nil, false)
	var stale *StaleGenerationError
	if !errors.As(err, &stale) || stale.StaleHandle != "k/v2" || stale.SourceHandle != "k/v1" || len(stale.Members) != 1 || stale.Members[0] != "y" {
		t.Fatalf("err = %v (%+v)", err, stale)
	}
	if !strings.Contains(err.Error(), "changed during the renewal") {
		t.Fatalf("cause lost: %v", err)
	}
	got := logs.FilterMessageSnippet("STALE KEY GENERATION").All()
	if len(got) != 1 || got[0].ContextMap()["stale_handle"] != "k/v2" {
		t.Fatalf("logs: %+v", logs.All())
	}
}

// Every source member is frozen at the version read before the target is
// written.
func TestSourceIsFrozenBeforeTheWrite(t *testing.T) {
	vs := moveFleet(t, false)
	if _, _, _, err := Renew(context.Background(), zap.NewNop(), cfgOf("a", "b", "c"), cfgOf("x", "y"), "k/v1", "k/v2", "g", material, nil, nil, false); err != nil {
		t.Fatal(err)
	}
	for _, ep := range []string{"a", "b", "c"} {
		if vs[ep].frozen["k/v1"] != 7 {
			t.Errorf("%s: frozen %v", ep, vs[ep].frozen)
		}
	}
}

// A freeze refusal fails the move before anything is written.
func TestFreezeRefusedWritesNothing(t *testing.T) {
	vs := moveFleet(t, false)
	vs["b"].freezeErr = &vault.ErrVaultError{Message: "a freeze already holds"}
	_, _, _, err := Renew(context.Background(), zap.NewNop(), cfgOf("a", "b", "c"), cfgOf("x", "y"), "k/v1", "k/v2", "g", material, nil, nil, false)
	if err == nil || !strings.Contains(err.Error(), "refused to freeze") {
		t.Fatalf("err = %v", err)
	}
	for _, ep := range []string{"x", "y"} {
		if _, ok := vs[ep].created["k/v2"]; ok {
			t.Errorf("%s: written", ep)
		}
	}
}

// preFreeze lists the test source build as one without the freeze.
func preFreeze(t *testing.T) {
	t.Helper()
	prev := preFreezeVaultBuilds
	preFreezeVaultBuilds = map[string]string{strings.ToLower(testMre): "test-old"}
	t.Cleanup(func() { preFreezeVaultBuilds = prev })
}

// A source member on a listed build without the freeze: the carry runs
// unfrozen, says so at warn level, and completes.
func TestOldSourceBuildRunsUnfrozen(t *testing.T) {
	preFreeze(t)
	vs := moveFleet(t, false)
	vs["a"].oldBuild = true
	core, logs := observer.New(zap.WarnLevel)
	if _, _, _, err := Renew(context.Background(), zap.New(core), cfgOf("a", "b", "c"), cfgOf("x", "y"), "k/v1", "k/v2", "g", material, nil, nil, false); err != nil {
		t.Fatal(err)
	}
	if len(logs.FilterMessageSnippet("carry ran unfrozen").All()) != 1 {
		t.Fatalf("logs: %+v", logs.All())
	}
	if _, ok := vs["x"].created["k/v2"]; !ok {
		t.Fatal("not written")
	}
}

// A build that is not listed and answers unsupported is refused: nothing is
// written.
func TestUnlistedBuildUnsupportedRefused(t *testing.T) {
	vs := moveFleet(t, false)
	vs["a"].oldBuild = true
	_, _, _, err := Renew(context.Background(), zap.NewNop(), cfgOf("a", "b", "c"), cfgOf("x", "y"), "k/v1", "k/v2", "g", material, nil, nil, false)
	if err == nil || !strings.Contains(err.Error(), "refused to freeze") || !vault.IsUnsupported(err) {
		t.Fatalf("err = %v", err)
	}
	for _, ep := range []string{"x", "y"} {
		if _, ok := vs[ep].created["k/v2"]; ok {
			t.Errorf("%s: written", ep)
		}
	}
}

// On a listed build, any refusal other than unsupported is still refused.
func TestListedBuildOtherErrorRefused(t *testing.T) {
	for _, e := range []error{vault.ErrUnexpectedResponse, &vault.ErrVaultError{Message: "policy version moved"}, errors.New("dial: reset")} {
		preFreeze(t)
		vs := moveFleet(t, false)
		vs["a"].freezeErr = e
		_, _, _, err := Renew(context.Background(), zap.NewNop(), cfgOf("a", "b", "c"), cfgOf("x", "y"), "k/v1", "k/v2", "g", material, nil, nil, false)
		if err == nil || !strings.Contains(err.Error(), "refused to freeze") {
			t.Fatalf("%v: err = %v", e, err)
		}
		for _, ep := range []string{"x", "y"} {
			if _, ok := vs[ep].created["k/v2"]; ok {
				t.Errorf("%v: %s: written", e, ep)
			}
		}
	}
}

// The re-check keeps a member until it answers the stale handle absent or
// deleted, and retries the discard while asked to.
func TestStaleRemaining(t *testing.T) {
	vs := map[string]*fakeVault{"x": {member: "n1"}, "y": {member: "n2"}}
	fleet(t, vs)
	vs["y"].created["k/v2"] = nil
	vs["y"].discardErr = &vault.ErrVaultError{Message: "too old"}
	if left := StaleRemaining(context.Background(), zap.NewNop(), cfgOf("x", "y"), "k/v2", nil, nil, true); len(left) != 1 || left[0] != "y" {
		t.Fatalf("left = %v", left)
	}
	vs["y"].discardErr = nil
	if left := StaleRemaining(context.Background(), zap.NewNop(), cfgOf("x", "y"), "k/v2", nil, nil, true); len(left) != 0 {
		t.Fatalf("after a discard: left = %v", left)
	}
	vs["y"].created["k/v2"] = nil
	if left := StaleRemaining(context.Background(), zap.NewNop(), cfgOf("x", "y"), "k/v2", nil, nil, false); len(left) != 1 {
		t.Fatalf("no discard asked, still held: left = %v", left)
	}
	// Presence is asked without key material: no share is ever exported.
	if vs["x"].exports+vs["y"].exports != 0 {
		t.Fatalf("shares exported for a presence check: %d", vs["x"].exports+vs["y"].exports)
	}
}
