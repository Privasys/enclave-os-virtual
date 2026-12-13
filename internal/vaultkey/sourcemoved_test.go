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

// The stale generation is logged at error level with its handle, so it can be
// deleted by hand until the runtime can discard it itself.
func TestStaleGenerationIsLoggedAtError(t *testing.T) {
	moveFleet(t, true)
	core, logs := observer.New(zap.ErrorLevel)
	_, _, _, err := Renew(context.Background(), zap.New(core), cfgOf("a", "b", "c"), cfgOf("x", "y"), "k/v1", "k/v2", "g", material, nil, nil, false)
	if err == nil {
		t.Fatal("renewal reported done")
	}
	got := logs.FilterMessageSnippet("STALE KEY GENERATION").All()
	if len(got) != 1 || got[0].ContextMap()["stale_handle"] != "k/v2" {
		t.Fatalf("logs: %+v", logs.All())
	}
}
