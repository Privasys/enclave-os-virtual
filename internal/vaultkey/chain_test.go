package vaultkey

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"testing"
	"time"

	"go.uber.org/zap"
)

const (
	gen3 = "apps.privasys.org/0123/storage-kek/v3"
	gen2 = "apps.privasys.org/0123/storage-kek/v2"
	gen1 = "apps.privasys.org/0123/storage-kek/v1"
)

var chainApp, _ = hex.DecodeString(thisApp)

// group makes three vaults named after prefix holding the given handles with
// their policies; renewedFrom marks gen3 as renewed in place from gen2.
func group(prefix string, held map[string]json.RawMessage, inPlace bool) map[string]*fakeVault {
	vs := map[string]*fakeVault{}
	for i := 1; i <= 3; i++ {
		v := &fakeVault{member: prefix + string(rune('0'+i)), billing: "b1", policies: map[string]json.RawMessage{}, versions: map[string]uint32{}}
		for h, p := range held {
			v.policies[h] = p
			v.versions[h] = 1
		}
		if inPlace {
			v.renewedFrom = map[string]string{gen3: gen2}
		}
		vs[prefix+string(rune('0'+i))] = v
	}
	return vs
}

func merge(gs ...map[string]*fakeVault) map[string]*fakeVault {
	out := map[string]*fakeVault{}
	for _, g := range gs {
		for k, v := range g {
			out[k] = v
		}
	}
	return out
}

func chain(t *testing.T, recorded []Predecessor, now time.Time) (bool, error) {
	t.Helper()
	return KeyExportableChain(context.Background(), zap.NewNop(), cfgOf("a1", "a2", "a3"), gen3, nil, chainApp, recorded, now)
}

var (
	notExp = policyJSON(`"AnyTee"`)
	ownerExp = policyJSON(`"AnyTee"`, `"Owner"`)
)

func TestChainSaysNotExportableOnlyWhenEveryEarlierGenerationIsGone(t *testing.T) {
	// v3 not exportable, renewed in place from v2, which is gone, as is v1.
	fleet(t, group("a", map[string]json.RawMessage{gen3: notExp}, true))
	if v, err := chain(t, nil, time.Now()); err != nil || v {
		t.Fatalf("got %v, %v; want false", v, err)
	}
}

func TestChainCountsALiveExportablePredecessorOnTheSameGroup(t *testing.T) {
	// The narrowing case: v3 narrowed, v2 (same bytes) still lets the owner export.
	fleet(t, group("a", map[string]json.RawMessage{gen3: notExp, gen2: ownerExp}, true))
	if v, err := chain(t, nil, time.Now()); err != nil || !v {
		t.Fatalf("got %v, %v; want true", v, err)
	}
	// Two generations back, with v2 retired but v1 left.
	fleet(t, group("a", map[string]json.RawMessage{gen3: notExp, gen1: ownerExp}, true))
	if v, err := chain(t, nil, time.Now()); err != nil || !v {
		t.Fatalf("got %v, %v; want true", v, err)
	}
}

func TestChainNeverClaimsAnUnrecordedCarry(t *testing.T) {
	// v3 not renewed in place and nothing recorded: it may come from another group.
	fleet(t, group("a", map[string]json.RawMessage{gen3: notExp}, false))
	if v, err := chain(t, nil, time.Now()); err == nil {
		t.Fatalf("answered %v", v)
	}
}

func TestChainLeavesOutAnUnreadablePredecessor(t *testing.T) {
	g := group("a", map[string]json.RawMessage{gen3: notExp, gen2: ownerExp}, true)
	for _, v := range g {
		v.policyErr = nil
	}
	// v2 held, but its policy cannot be read on two of three vaults.
	g["a1"].policies[gen2] = json.RawMessage(`not json`)
	g["a2"].policies[gen2] = json.RawMessage(`not json`)
	fleet(t, g)
	if v, err := chain(t, nil, time.Now()); err == nil {
		t.Fatalf("answered %v", v)
	}
}

func TestChainChecksARecordedPredecessorOnItsOwnGroup(t *testing.T) {
	cur := group("a", map[string]json.RawMessage{gen3: notExp}, false)
	rec := []Predecessor{{Handle: gen2, Endpoints: []string{"x1", "x2", "x3"}, Threshold: 2, Mrenclave: testMre, ExpiresAt: 1000}}
	now := time.Unix(500, 0)

	fleet(t, merge(cur, group("x", map[string]json.RawMessage{gen2: ownerExp}, false)))
	if v, err := chain(t, rec, now); err != nil || !v {
		t.Fatalf("live exportable on the old group: %v, %v", v, err)
	}

	fleet(t, merge(cur, group("x", map[string]json.RawMessage{}, false)))
	if v, err := chain(t, rec, now); err != nil || v {
		t.Fatalf("gone from the old group: %v, %v", v, err)
	}

	fleet(t, cur) // the old group does not answer
	if v, err := chain(t, rec, now); err == nil {
		t.Fatalf("unreachable, not expired: answered %v", v)
	}
	if v, err := chain(t, rec, time.Unix(1000, 0).Add(25*time.Hour)); err != nil || v {
		t.Fatalf("unreachable and expired a day ago: %v, %v", v, err)
	}
	if v, err := chain(t, rec, time.Unix(1000, 0).Add(23*time.Hour)); err == nil {
		t.Fatalf("unreachable, within the drift margin: answered %v", v)
	}
}
