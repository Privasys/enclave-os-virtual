package vaultkey

import (
	"context"
	"encoding/hex"
	"strings"
	"testing"

	"go.uber.org/zap"
)

// A rebuild reports how many members gave the key; it never creates one.
func TestRebuildVolumeKeyReportsTheMargin(t *testing.T) {
	vs := map[string]*fakeVault{"a": source("m1"), "b": source("m2"), "c": source("m3")}
	fleet(t, vs)
	seed(t, "k/v1", material, vs["a"], vs["b"], vs["c"])
	key, m, err := RebuildVolumeKey(context.Background(), zap.NewNop(), cfgOf("a", "b", "c"), "k/v1", nil, nil)
	if err != nil || key != hex.EncodeToString(material) {
		t.Fatalf("rebuild: %v", err)
	}
	if m.Gave != 3 || m.Members != 3 || m.Threshold != 2 || m.At.IsZero() {
		t.Fatalf("margin = %+v", m)
	}

	// One member left of three, threshold 2: refused, the margin says why,
	// and nothing is created anywhere.
	delete(vs, "b")
	delete(vs, "c")
	fleet(t, vs)
	_, m, err = RebuildVolumeKey(context.Background(), zap.NewNop(), cfgOf("a", "b", "c"), "k/v1", nil, nil)
	if err == nil || !strings.Contains(err.Error(), "1 of 3 members gave it") || m.Gave != 1 {
		t.Fatalf("one member: %v, margin %+v", err, m)
	}
	// An absent key is not created.
	_, _, err = RebuildVolumeKey(context.Background(), zap.NewNop(), cfgOf("a", "b", "c"), "k/none", nil, nil)
	if err == nil {
		t.Fatal("rebuilt an absent key")
	}
	if _, made := vs["a"].created["k/none"]; made {
		t.Fatal("a rebuild created a key")
	}
}
