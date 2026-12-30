package vaultkey

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"

	vault "github.com/Privasys/enclave-vaults-client/go/vault"
	"go.uber.org/zap"
)

const testMre = "1111111111111111111111111111111111111111111111111111111111111111"

// fakeVault is one vault: its identity, the policies it holds, and what was
// created on it.
type fakeVault struct {
	member, billing string
	v1              bool
	policies        map[string]json.RawMessage
	versions        map[string]uint32
	policyErr       error
	created         map[string]*vault.Renewal // handle → renewal (nil: v1 create)
	deleted         map[string]bool
	tombstones      bool // a deleted handle answers "key deleted" (vault-v0.42.0+)
	deleteErr       error
	shares          map[string][]byte // handle → share payload
	keyType         vault.KeyType     // reported by GetKeyInfo; RawShare when empty
	keyInfoErr      error             // GetKeyInfo answers this, when set
	notExportable   bool              // GetKeyInfo reports the key not exportable
	caps            []string          // capabilities GetVaultIdentity lists
	refuseNarrow    bool              // CreateKeyRenewal refuses a narrowed create
	renewedFrom     map[string]string // GetKeyInfo's RenewedInPlaceFrom per handle
	oldBuild        bool              // FreezeForCarry answers like a build without it (an echo)
	freezeErr       error             // FreezeForCarry refuses with this, when set
	frozen          map[string]uint32 // handle → version frozen at
	discardErr      error             // DiscardCarry refuses with this, when set
	discarded       map[string]bool
	exports         int // ExportKey calls answered
}

func (v *fakeVault) setPolicy(handle string, p json.RawMessage) {
	if v.policies == nil {
		v.policies, v.versions = map[string]json.RawMessage{}, map[string]uint32{}
	}
	v.policies[handle] = p
	v.versions[handle] = max(v.versions[handle], 1)
}

// drop makes the vault hold nothing for handle.
func (v *fakeVault) drop(handle string) {
	delete(v.created, handle)
	delete(v.policies, handle)
	delete(v.shares, handle)
}

type fakeConn struct{ v *fakeVault }

func (c fakeConn) ExportKey(_ context.Context, handle string) ([]byte, error) {
	c.v.exports++
	if s, ok := c.v.shares[handle]; ok && !c.v.deleted[handle] {
		return s, nil
	}
	if c.v.tombstones && c.v.deleted[handle] {
		return nil, errors.New("key deleted at 2026-11-25T00:00:00Z; the handle is reserved until expiry")
	}
	return nil, &vault.ErrVaultError{Message: "key not found"}
}
func (c fakeConn) CreateKey(_ context.Context, handle string, m []byte, _ string) (uint64, error) {
	c.v.created[handle] = nil
	c.v.shares[handle] = m
	return 1, nil
}
func (c fakeConn) CreateKeyRenewal(_ context.Context, handle string, m []byte, _ string, r vault.Renewal) (uint64, error) {
	if c.v.v1 {
		return 0, vault.ErrUnsupported
	}
	if r.Narrow && c.v.refuseNarrow {
		return 0, errors.New("the grant's policy does not narrow the carried one")
	}
	c.v.created[handle] = &r
	c.v.shares[handle] = m
	p := r.Policy
	if p == nil {
		p = c.v.policies[r.Predecessor]
	}
	c.v.setPolicy(handle, p)
	return 1, nil
}
func (c fakeConn) GetPolicyRaw(_ context.Context, handle string) (json.RawMessage, uint32, error) {
	if c.v.policyErr != nil {
		return nil, 0, c.v.policyErr
	}
	p, ok := c.v.policies[handle]
	if !ok {
		return nil, 0, &vault.ErrVaultError{Message: "key not found"}
	}
	return p, c.v.versions[handle], nil
}
func (c fakeConn) GetVaultIdentity(context.Context) (vault.VaultIdentity, error) {
	if c.v.v1 {
		return vault.VaultIdentity{}, vault.ErrUnsupported
	}
	return vault.VaultIdentity{MemberID: c.v.member, BillingID: c.v.billing, MRENCLAVE: testMre, Capabilities: c.v.caps}, nil
}
func (c fakeConn) GetKeyInfo(_ context.Context, handle string) (vault.KeyInfo, error) {
	if c.v.keyInfoErr != nil {
		return vault.KeyInfo{}, c.v.keyInfoErr
	}
	if c.v.tombstones && c.v.deleted[handle] {
		return vault.KeyInfo{}, &vault.ErrKeyDeleted{}
	}
	_, made := c.v.created[handle]
	_, held := c.v.policies[handle]
	if !made && !held {
		return vault.KeyInfo{}, &vault.ErrVaultError{Message: "key not found"}
	}
	kt := c.v.keyType
	if kt == "" {
		kt = vault.RawShare
	}
	return vault.KeyInfo{Handle: handle, KeyType: kt, Exportable: !c.v.notExportable, RenewedInPlaceFrom: c.v.renewedFrom[handle]}, nil
}

// RetireKey applies the vault's member rule: in place (successor held here)
// this vault must be among the successor's members, on a move it must not.
func (c fakeConn) RetireKey(_ context.Context, handle, successor string, members []string) (bool, error) {
	if c.v.v1 {
		return false, vault.ErrUnsupported
	}
	if c.v.deleteErr != nil {
		return false, c.v.deleteErr
	}
	_, here := c.v.created[successor]
	if here != slices.Contains(members, c.v.member) {
		return false, fmt.Errorf("successor_members inconsistent with this vault (here=%v)", here)
	}
	if c.v.deleted == nil {
		c.v.deleted = map[string]bool{}
	}
	if c.v.deleted[handle] {
		return false, nil
	}
	c.v.deleted[handle] = true
	return true, nil
}
func (c fakeConn) Close() error { return nil }
func (c fakeConn) FreezeForCarry(_ context.Context, handle string, version uint32, seconds uint64) (uint32, uint64, error) {
	if c.v.oldBuild {
		return 0, 0, fmt.Errorf("freeze: %w", vault.ErrUnsupported)
	}
	if c.v.freezeErr != nil {
		return 0, 0, c.v.freezeErr
	}
	if c.v.frozen == nil {
		c.v.frozen = map[string]uint32{}
	}
	c.v.frozen[handle] = version
	return version, seconds, nil
}
func (c fakeConn) DiscardCarry(_ context.Context, handle string) error {
	if c.v.discardErr != nil {
		return c.v.discardErr
	}
	if c.v.discarded == nil {
		c.v.discarded = map[string]bool{}
	}
	c.v.discarded[handle] = true
	delete(c.v.shares, handle)
	delete(c.v.created, handle)
	return nil
}

// fleet installs fake vaults behind dial for the test.
func fleet(t *testing.T, vaults map[string]*fakeVault) {
	t.Helper()
	for _, v := range vaults {
		if v.created == nil {
			v.created = map[string]*vault.Renewal{}
		}
		if v.shares == nil {
			v.shares = map[string][]byte{}
		}
	}
	prev := dial
	dial = func(_ context.Context, ep string, _ vault.DialOptions) (vaultConn, error) {
		v, ok := vaults[ep]
		if !ok {
			return nil, fmt.Errorf("unreachable %s", ep)
		}
		return fakeConn{v}, nil
	}
	t.Cleanup(func() { dial = prev })
}

func cfgOf(eps ...string) Config {
	return Config{Endpoints: eps, Threshold: 2, MrenclaveHex: testMre, AttestationServerURL: "https://as.test", PinnedAttestationServers: []string{"https://as.test"}, AttestationToken: "t"}
}

const policy = `{"version":1,"principals":{"owner":"o"},"operations":[],"future_field":{"kept":true}}`

func source(member string) *fakeVault {
	return &fakeVault{member: member, billing: "b1",
		policies: map[string]json.RawMessage{"k/v1": json.RawMessage(policy)},
		versions: map[string]uint32{"k/v1": 7}}
}

var material = bytes.Repeat([]byte{9}, dekSize)

func TestRenewInPlaceSendsOnlyThePredecessor(t *testing.T) {
	vs := map[string]*fakeVault{"a": source("m1"), "b": source("m2"), "c": source("m3")}
	fleet(t, vs)
	c := cfgOf("a", "b", "c")
	if _, _, _, err := Renew(context.Background(), zap.NewNop(), c, c, "k/v1", "k/v2", "g", material, nil, nil, false); err != nil {
		t.Fatal(err)
	}
	for ep, v := range vs {
		r := v.created["k/v2"]
		if r == nil || r.Predecessor != "k/v1" || r.Policy != nil || r.KeyCheck != nil {
			t.Fatalf("%s: in-place create = %+v", ep, r)
		}
	}
}

func TestRenewMoveCarriesThePolicyVerbatim(t *testing.T) {
	vs := map[string]*fakeVault{
		"a": source("m1"), "b": source("m2"), "c": source("m3"),
		"x": {member: "n1", billing: "b1"}, "y": {member: "n2", billing: "b1"},
	}
	fleet(t, vs)
	if _, _, _, err := Renew(context.Background(), zap.NewNop(), cfgOf("a", "b", "c"), cfgOf("x", "y"), "k/v1", "k/v2", "g", material, nil, nil, false); err != nil {
		t.Fatal(err)
	}
	for _, ep := range []string{"x", "y"} {
		r := vs[ep].created["k/v2"]
		// The move names the old handle, so the target vaults record "carried
		// from k/v1" on the key itself (audit only: never in place).
		if r == nil || r.Predecessor != "k/v1" || string(r.Policy) != policy || r.PolicyVersion != 7 || r.SourceBillingID != "b1" || r.KeyCheck == nil {
			t.Fatalf("%s: carried create = %+v", ep, r)
		}
	}
}

func TestRotateNeverGoesInPlace(t *testing.T) {
	vs := map[string]*fakeVault{"a": source("m1"), "b": source("m2")}
	fleet(t, vs)
	c := cfgOf("a", "b")
	if _, _, _, err := Rotate(context.Background(), zap.NewNop(), c, c, "k/v1", "k/v2", "g", nil, nil); err != nil {
		t.Fatal(err)
	}
	r := vs["a"].created["k/v2"]
	// A rotation is a fresh value: it names no predecessor.
	if r == nil || r.Predecessor != "" || string(r.Policy) != policy || r.KeyCheck == nil {
		t.Fatalf("rotation create = %+v", r)
	}
}

func TestMoveRefusesDisagreeingSources(t *testing.T) {
	stale := source("m2")
	stale.versions["k/v1"] = 6
	vs := map[string]*fakeVault{"a": source("m1"), "b": stale, "x": {member: "n1", billing: "b1"}, "y": {member: "n2", billing: "b1"}}
	fleet(t, vs)
	_, _, _, err := Renew(context.Background(), zap.NewNop(), cfgOf("a", "b"), cfgOf("x", "y"), "k/v1", "k/v2", "g", material, nil, nil, false)
	if err == nil || !strings.Contains(err.Error(), "disagree") {
		t.Fatalf("err = %v", err)
	}
	if len(vs["x"].created) != 0 {
		t.Fatal("created on the target despite disagreement")
	}
}

func TestMoveNeedsThresholdSources(t *testing.T) {
	down := source("m2")
	down.policyErr = errors.New("timeout")
	vs := map[string]*fakeVault{"a": source("m1"), "b": down, "x": {member: "n1", billing: "b1"}, "y": {member: "n2", billing: "b1"}}
	fleet(t, vs)
	if _, _, _, err := Renew(context.Background(), zap.NewNop(), cfgOf("a", "b"), cfgOf("x", "y"), "k/v1", "k/v2", "g", material, nil, nil, false); err == nil {
		t.Fatal("moved on one source answer with threshold 2")
	}
}

func TestMoveRefusesAnotherBillingConfiguration(t *testing.T) {
	vs := map[string]*fakeVault{"a": source("m1"), "b": source("m2"), "x": {member: "n1", billing: "prod"}, "y": {member: "n2", billing: "prod"}}
	fleet(t, vs)
	_, _, _, err := Renew(context.Background(), zap.NewNop(), cfgOf("a", "b"), cfgOf("x", "y"), "k/v1", "k/v2", "g", material, nil, nil, false)
	if err == nil || !strings.Contains(err.Error(), "billing") {
		t.Fatalf("err = %v", err)
	}
}

func v1Source() *fakeVault {
	v := source("")
	v.v1 = true
	return v
}

// v1 vault builds (no GetVaultIdentity) are no longer supported: a renewal
// whose target or source is one is refused, and nothing is created.
func TestV1TargetIsRefused(t *testing.T) {
	vs := map[string]*fakeVault{"a": {v1: true}, "b": {v1: true}}
	fleet(t, vs)
	c := cfgOf("a", "b")
	_, _, _, err := Renew(context.Background(), zap.NewNop(), c, c, "k/v1", "k/v2", "g", material, nil, nil, false)
	if err == nil || !strings.Contains(err.Error(), "v1 vault build") {
		t.Fatalf("err = %v", err)
	}
	if len(vs["a"].created) != 0 || len(vs["b"].created) != 0 {
		t.Fatalf("created on a v1 target: %v %v", vs["a"].created, vs["b"].created)
	}
}

func TestV1SourceIsRefused(t *testing.T) {
	vs := map[string]*fakeVault{"a": v1Source(), "b": v1Source(), "x": {member: "n1", billing: "b1"}, "y": {member: "n2", billing: "b1"}}
	fleet(t, vs)
	_, _, _, err := Renew(context.Background(), zap.NewNop(), cfgOf("a", "b"), cfgOf("x", "y"), "k/v1", "k/v2", "g", material, nil, nil, false)
	if err == nil || !strings.Contains(err.Error(), "v1 vault build") {
		t.Fatalf("err = %v", err)
	}
	_, _, _, err = Rotate(context.Background(), zap.NewNop(), cfgOf("a", "b"), cfgOf("x", "y"), "k/v1", "k/v2", "g", nil, nil)
	if err == nil || len(vs["x"].created) != 0 || len(vs["y"].created) != 0 {
		t.Fatalf("rotate from a v1 source: err = %v, created = %v %v", err, vs["x"].created, vs["y"].created)
	}
}

// The interim id must equal the vault's own (enclave-os-vault v2.rs).
func TestImplicitBillingIDMatchesTheVault(t *testing.T) {
	got := vault.ImplicitBillingID("https://privasys.id", "privasys-platform")
	sum := sha256.Sum256([]byte("privasys-billing-implicit-v0\nhttps://privasys.id\nprivasys-platform"))
	if got != hex.EncodeToString(sum[:]) {
		t.Fatalf("ImplicitBillingID = %s", got)
	}
}

func TestMixedBuildConstellationIsRefused(t *testing.T) {
	vs := map[string]*fakeVault{"a": {v1: true}, "b": source("m2")}
	fleet(t, vs)
	c := cfgOf("a", "b")
	if _, _, _, err := Renew(context.Background(), zap.NewNop(), c, c, "k/v1", "k/v2", "g", material, nil, nil, false); err == nil {
		t.Fatal("renewed on a half-v1 constellation")
	}
}

func TestDuplicateMemberIsRefused(t *testing.T) {
	vs := map[string]*fakeVault{"a": source("m1"), "b": source("m1")}
	fleet(t, vs)
	c := cfgOf("a", "b")
	if _, _, _, err := Renew(context.Background(), zap.NewNop(), c, c, "k/v1", "k/v2", "g", material, nil, nil, false); err == nil {
		t.Fatal("two endpoints with one member id accepted")
	}
}

// seed stores a 2-of-n split of key under handle on the given vaults.
func seed(t *testing.T, handle string, key []byte, vs ...*fakeVault) {
	t.Helper()
	shares, err := vault.ShamirSplit(key, 2, len(vs))
	if err != nil {
		t.Fatal(err)
	}
	gen := bytes.Repeat([]byte{byte(len(handle))}, generationSize)
	for i, v := range vs {
		v.created[handle] = &vault.Renewal{}
		v.shares[handle] = encodeShare(gen, shares[i])
		if _, ok := v.policies[handle]; !ok {
			v.setPolicy(handle, json.RawMessage(policy))
		}
	}
}

func inPlace(t *testing.T) (map[string]*fakeVault, Config) {
	vs := map[string]*fakeVault{"a": source("m1"), "b": source("m2")}
	fleet(t, vs)
	seed(t, "k/v1", material, vs["a"], vs["b"])
	seed(t, "k/v2", material, vs["a"], vs["b"])
	return vs, cfgOf("a", "b")
}

func noneDeleted(vs map[string]*fakeVault) bool {
	for _, v := range vs {
		if len(v.deleted) != 0 {
			return false
		}
	}
	return true
}

func TestRetireInPlaceDeletesOnEveryVault(t *testing.T) {
	vs, c := inPlace(t)
	if err := RetirePredecessor(context.Background(), zap.NewNop(), c, c, "k/v1", "k/v2", nil, nil); err != nil {
		t.Fatal(err)
	}
	if !vs["a"].deleted["k/v1"] || !vs["b"].deleted["k/v1"] {
		t.Fatal("predecessor not deleted on every vault")
	}
	// Retried: already gone counts as done.
	if err := RetirePredecessor(context.Background(), zap.NewNop(), c, c, "k/v1", "k/v2", nil, nil); err != nil {
		t.Fatalf("retry: %v", err)
	}
}

func TestRetireSkipsWhenAVaultLacksTheSuccessor(t *testing.T) {
	vs, c := inPlace(t)
	vs["b"].drop("k/v2") // b does not confirm it
	if err := RetirePredecessor(context.Background(), zap.NewNop(), c, c, "k/v1", "k/v2", nil, nil); !errors.Is(err, ErrNotRetired) || !noneDeleted(vs) {
		t.Fatalf("err = %v", err)
	}
}

func TestRetireRefusesASuccessorWithAnotherValue(t *testing.T) {
	vs, c := inPlace(t)
	seed(t, "k/v2", bytes.Repeat([]byte{7}, dekSize), vs["a"], vs["b"])
	if err := RetirePredecessor(context.Background(), zap.NewNop(), c, c, "k/v1", "k/v2", nil, nil); !errors.Is(err, ErrNotRetired) || !noneDeleted(vs) {
		t.Fatalf("err = %v", err)
	}
}

func TestRetireReportsAPartialDelete(t *testing.T) {
	vs, c := inPlace(t)
	vs["b"].deleteErr = errors.New("timeout")
	if err := RetirePredecessor(context.Background(), zap.NewNop(), c, c, "k/v1", "k/v2", nil, nil); !errors.Is(err, ErrNotRetired) {
		t.Fatalf("err = %v", err)
	}
}

// formats §9.1: after a move the old generation is never retired by the app.
func TestRetireNeverRunsAfterAMove(t *testing.T) {
	vs := map[string]*fakeVault{"a": source("m1"), "b": source("m2"), "x": {member: "n1", billing: "b1"}, "y": {member: "n2", billing: "b1"}}
	fleet(t, vs)
	seed(t, "k/v1", material, vs["a"], vs["b"])
	seed(t, "k/v2", material, vs["x"], vs["y"])
	err := RetirePredecessor(context.Background(), zap.NewNop(), cfgOf("a", "b"), cfgOf("x", "y"), "k/v1", "k/v2", nil, nil)
	if !errors.Is(err, ErrNotRetired) || !strings.Contains(err.Error(), "moved") || !noneDeleted(vs) {
		t.Fatalf("err = %v", err)
	}
}

func TestRetireLeavesAV1ConstellationAlone(t *testing.T) {
	vs := map[string]*fakeVault{"a": v1Source(), "b": v1Source()}
	fleet(t, vs)
	seed(t, "k/v1", material, vs["a"], vs["b"])
	seed(t, "k/v2", material, vs["a"], vs["b"])
	c := cfgOf("a", "b")
	if err := RetirePredecessor(context.Background(), zap.NewNop(), c, c, "k/v1", "k/v2", nil, nil); !errors.Is(err, ErrNotRetired) || !noneDeleted(vs) {
		t.Fatalf("err = %v", err)
	}
}

// Security review: k agreeing answers are not enough when another source vault
// does not answer; it could hold the owner's newer policy.
func TestMoveRefusesWhenAnySourceVaultDoesNotAnswer(t *testing.T) {
	down := source("m3")
	down.policyErr = errors.New("timeout")
	vs := map[string]*fakeVault{"a": source("m1"), "b": source("m2"), "c": down, "x": {member: "n1", billing: "b1"}, "y": {member: "n2", billing: "b1"}}
	fleet(t, vs)
	if _, _, _, err := Renew(context.Background(), zap.NewNop(), cfgOf("a", "b", "c"), cfgOf("x", "y"), "k/v1", "k/v2", "g", material, nil, nil, false); err == nil {
		t.Fatal("carried a policy with one source vault silent")
	}
	if len(vs["x"].created) != 0 {
		t.Fatal("created on the target")
	}
}

// Security review: a retire never creates anything, even when the successor
// is absent everywhere.
func TestRetireNeverCreates(t *testing.T) {
	vs := map[string]*fakeVault{"a": source("m1"), "b": source("m2")}
	fleet(t, vs)
	seed(t, "k/v1", material, vs["a"], vs["b"])
	vs["a"].created["k/v2"], vs["b"].created["k/v2"] = &vault.Renewal{}, &vault.Renewal{} // GetKeyInfo answers, but no shares
	c := cfgOf("a", "b")
	if err := RetirePredecessor(context.Background(), zap.NewNop(), c, c, "k/v1", "k/v2", nil, nil); !errors.Is(err, ErrNotRetired) || !noneDeleted(vs) {
		t.Fatalf("err = %v", err)
	}
	if _, ok := vs["a"].shares["k/v2"]; ok {
		t.Fatal("retire created a share")
	}
}

func TestRetireTreatsAPredecessorGoneEverywhereAsDone(t *testing.T) {
	vs, c := inPlace(t)
	delete(vs["a"].shares, "k/v1")
	delete(vs["b"].shares, "k/v1")
	if err := RetirePredecessor(context.Background(), zap.NewNop(), c, c, "k/v1", "k/v2", nil, nil); err != nil {
		t.Fatal(err)
	}
}

// A vault with tombstones answers "key deleted" for a retired predecessor: a
// repeated retire still counts it as done, also beside a vault that forgot it.
func TestRetireRepeatedOnTombstonesIsDone(t *testing.T) {
	vs, c := inPlace(t)
	vs["a"].tombstones, vs["b"].tombstones = true, true
	ctx := context.Background()
	if err := RetirePredecessor(ctx, zap.NewNop(), c, c, "k/v1", "k/v2", nil, nil); err != nil {
		t.Fatal(err)
	}
	if err := RetirePredecessor(ctx, zap.NewNop(), c, c, "k/v1", "k/v2", nil, nil); err != nil {
		t.Fatalf("retry on tombstones: %v", err)
	}
	vs["b"].tombstones = false // "key not found" here, "key deleted" there
	if err := RetirePredecessor(ctx, zap.NewNop(), c, c, "k/v1", "k/v2", nil, nil); err != nil {
		t.Fatalf("retry on mixed answers: %v", err)
	}
}

// A deleted handle is never absent for a create: it stays reserved until its
// expiry, even when every other vault has forgotten it.
func TestATombstoneIsNeverRecreated(t *testing.T) {
	vs := map[string]*fakeVault{"a": source("m1"), "b": source("m2")}
	fleet(t, vs)
	vs["a"].tombstones = true
	vs["a"].deleted = map[string]bool{"k/v3": true}
	_, _, _, err := ResolveOrProvision(context.Background(), zap.NewNop(), cfgOf("a", "b"), "k/v3", "grant", nil, nil)
	if err == nil || !strings.Contains(err.Error(), "cannot be created again") {
		t.Fatalf("err = %v", err)
	}
	for _, v := range vs {
		if _, ok := v.created["k/v3"]; ok {
			t.Fatal("a deleted handle was created again")
		}
	}
}

// The next vault build keeps a carried key's shape: the runtime names it,
// read from every source vault.
func TestMoveCarriesTheSourceKeyShape(t *testing.T) {
	vs := map[string]*fakeVault{"a": source("m1"), "b": source("m2"), "x": {member: "n1", billing: "b1"}, "y": {member: "n2", billing: "b1"}}
	fleet(t, vs)
	if _, _, _, err := Renew(context.Background(), zap.NewNop(), cfgOf("a", "b"), cfgOf("x", "y"), "k/v1", "k/v2", "g", material, nil, nil, false); err != nil {
		t.Fatal(err)
	}
	r := vs["x"].created["k/v2"]
	if r == nil || r.CarriedKeyType != vault.RawShare || r.CarriedExportable == nil || !*r.CarriedExportable {
		t.Fatalf("carried shape = %+v", r)
	}
}

func TestMoveRefusesSourcesDisagreeingOnTheShape(t *testing.T) {
	odd := source("m2")
	odd.keyType = vault.Aes256GcmKey
	vs := map[string]*fakeVault{"a": source("m1"), "b": odd, "x": {member: "n1", billing: "b1"}, "y": {member: "n2", billing: "b1"}}
	fleet(t, vs)
	if _, _, _, err := Renew(context.Background(), zap.NewNop(), cfgOf("a", "b"), cfgOf("x", "y"), "k/v1", "k/v2", "g", material, nil, nil, false); err == nil || len(vs["x"].created) != 0 {
		t.Fatalf("err = %v", err)
	}
}

// Export reads an owner's secret (plain shares, no generation prefix) through
// the same collection as a DEK: the secret comes back whole, a deleted
// credential is named as deleted, an absent one as absent.
func TestExportUsesTheSharedCollection(t *testing.T) {
	secret := []byte("registry-credential-for-tests")
	vs := map[string]*fakeVault{"a": source("m1"), "b": source("m2"), "c": source("m3")}
	fleet(t, vs)
	shares, err := vault.ShamirSplit(secret, 2, 3)
	if err != nil {
		t.Fatal(err)
	}
	for i, ep := range []string{"a", "b", "c"} {
		vs[ep].shares["cred"] = vault.ShareToBytes(shares[i])
	}
	c := cfgOf("a", "b", "c")
	got, err := Export(context.Background(), zap.NewNop(), c, "cred", nil, nil)
	if err != nil || !bytes.Equal(got, secret) {
		t.Fatalf("export: %q %v", got, err)
	}

	for _, v := range vs {
		v.tombstones = true
		v.deleted = map[string]bool{"cred": true}
	}
	if _, err := Export(context.Background(), zap.NewNop(), c, "cred", nil, nil); err == nil || !strings.Contains(err.Error(), "was deleted") {
		t.Fatalf("a deleted credential: %v", err)
	}
	if _, err := Export(context.Background(), zap.NewNop(), c, "none", nil, nil); err == nil || !strings.Contains(err.Error(), "does not exist") {
		t.Fatalf("an absent credential: %v", err)
	}
}
