package vaultkey

import (
	"context"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"strings"
	"testing"

	"github.com/Privasys/enclave-os-virtual/internal/tdx"
	vault "github.com/Privasys/enclave-vaults-client/go/vault"
	"go.uber.org/zap"
)

var (
	narrowDigest = []byte{0xAB, 0xCD}
	narrowApp    = []byte{0x01, 0x23}
	me           = tdx.Measurement{MRTD: strings.Repeat("aa", 48), RTMR1: strings.Repeat("bb", 48), RTMR2: strings.Repeat("cc", 48)}
)

// narrowPolicy is a grant policy: rule 0 (when keep) and a TEE for the given
// measurement, image digest and app id.
func narrowPolicy(keepRule0 bool, m tdx.Measurement, digest, app []byte) json.RawMessage {
	rule0 := ""
	if keepRule0 {
		rule0 = `{"ops":["ExportKey"],"principals":["AnyTee"]},`
	}
	return json.RawMessage(`{"version":1,"principals":{"owner":{"Oidc":{"issuer":"i","sub":"o"}},"tees":[{"Tee":{"name":"p",` +
		`"measurements":[{"Tdx":{"mrtd":"` + m.MRTD + `","rtmr1":"` + m.RTMR1 + `","rtmr2":"` + m.RTMR2 + `"}}],"attestation_servers":[],` +
		`"required_oids":[{"oid":"1.3.6.1.4.1.65230.4.2","value":"` + hex.EncodeToString(digest) + `"},{"oid":"1.3.6.1.4.1.65230.4.1","value":"` + hex.EncodeToString(app) + `"}],` +
		`"acceptable_tcb_statuses":null}}]},"operations":[` + rule0 + `{"ops":["UpdatePolicy"],"principals":["Owner"]}]}`)
}

func grantWith(p json.RawMessage) string {
	payload, _ := json.Marshal(map[string]any{"policy": p})
	return "e30." + base64.RawURLEncoding.EncodeToString(payload) + ".sig"
}

func withOwnMeasurement(t *testing.T, m tdx.Measurement) {
	t.Helper()
	prev := ownMeasurement
	ownMeasurement = func() (tdx.Measurement, error) { return m, nil }
	t.Cleanup(func() { ownMeasurement = prev })
}

// narrowFleet is a source group a, b, c (holding k/v1) and a target group
// x, y, z with the given capabilities: a renewal there is a move.
func narrowFleet(t *testing.T, caps ...[]string) map[string]*fakeVault {
	t.Helper()
	vs := map[string]*fakeVault{}
	for i, ep := range []string{"a", "b", "c"} {
		vs[ep] = source([]string{"m1", "m2", "m3"}[i])
	}
	for i, ep := range []string{"x", "y", "z"} {
		v := &fakeVault{member: []string{"n1", "n2", "n3"}[i], billing: "b1"}
		if i < len(caps) {
			v.caps = caps[i]
		}
		vs[ep] = v
	}
	fleet(t, vs)
	return vs
}

var src, dst = cfgOf("a", "b", "c"), cfgOf("x", "y", "z")
var targets = []string{"x", "y", "z"}

var canNarrow = []string{vault.CapabilityCarryNarrow}

// Every member able to narrow, and a grant that keeps this enclave: the new
// generation is created carried, named after its predecessor, with narrow.
func TestRenewNarrowsWhenEveryMemberCanAndTheAppKeepsItsKey(t *testing.T) {
	withOwnMeasurement(t, me)
	vs := narrowFleet(t, canNarrow, canNarrow, canNarrow)
	_, _, res, err := Renew(context.Background(), zap.NewNop(), src, dst, "k/v1", "k/v2", grantWith(narrowPolicy(true, me, narrowDigest, narrowApp)), material, narrowDigest, narrowApp, true)
	if err != nil || !res.Narrowed {
		t.Fatalf("result %+v, %v", res, err)
	}
	for _, ep := range targets {
		v := vs[ep]
		r := v.created["k/v2"]
		if r == nil || !r.Narrow || r.Predecessor != "k/v1" || string(r.Policy) != policy {
			t.Fatalf("%s: create = %+v", ep, r)
		}
	}
}

// One member without carry-narrow-v1: no narrowing anywhere, the renewal goes
// on as before, and it says so.
func TestRenewDoesNotNarrowAMixedGroup(t *testing.T) {
	withOwnMeasurement(t, me)
	vs := narrowFleet(t, canNarrow, nil, canNarrow)
	_, _, res, err := Renew(context.Background(), zap.NewNop(), src, dst, "k/v1", "k/v2", grantWith(narrowPolicy(true, me, narrowDigest, narrowApp)), material, narrowDigest, narrowApp, true)
	if err != nil || res.Narrowed || res.Reason == "" {
		t.Fatalf("result %+v, %v", res, err)
	}
	for _, ep := range targets {
		v := vs[ep]
		if r := v.created["k/v2"]; r == nil || r.Narrow {
			t.Fatalf("%s: create = %+v", ep, r)
		}
	}
}

// A grant policy that would lock the app out of its own key is not taken: the
// renewal goes on carried, never narrowed, and never fails for it.
func TestRenewCarriesWhenTheNarrowingWouldLockTheAppOut(t *testing.T) {
	other := tdx.Measurement{MRTD: strings.Repeat("dd", 48), RTMR1: me.RTMR1, RTMR2: me.RTMR2}
	for name, p := range map[string]json.RawMessage{
		"rule 0 dropped":       narrowPolicy(false, me, narrowDigest, narrowApp),
		"another measurement":  narrowPolicy(true, other, narrowDigest, narrowApp),
		"another image digest": narrowPolicy(true, me, []byte{0x99}, narrowApp),
		"another app id":       narrowPolicy(true, me, narrowDigest, []byte{0x77}),
	} {
		t.Run(name, func(t *testing.T) {
			withOwnMeasurement(t, me)
			vs := narrowFleet(t, canNarrow, canNarrow, canNarrow)
			_, _, res, err := Renew(context.Background(), zap.NewNop(), src, dst, "k/v1", "k/v2", grantWith(p), material, narrowDigest, narrowApp, true)
			if err != nil || res.Narrowed || res.Reason == "" {
				t.Fatalf("result %+v, %v", res, err)
			}
			for _, ep := range targets {
				v := vs[ep]
				if r := v.created["k/v2"]; r == nil || r.Narrow {
					t.Fatalf("%s: create = %+v", ep, r)
				}
			}
		})
	}
}

// The vaults refusing the narrowed create (the template differs from the old
// key in some way they do not count as narrower): the renewal is done carried,
// answers not narrowed, and does not fail.
func TestRenewFallsBackWhenTheVaultsRefuseTheNarrowing(t *testing.T) {
	withOwnMeasurement(t, me)
	vs := narrowFleet(t, canNarrow, canNarrow, canNarrow)
	for _, ep := range targets {
		vs[ep].refuseNarrow = true
	}
	_, _, res, err := Renew(context.Background(), zap.NewNop(), src, dst, "k/v1", "k/v2", grantWith(narrowPolicy(true, me, narrowDigest, narrowApp)), material, narrowDigest, narrowApp, true)
	if err != nil || res.Narrowed || res.Reason == "" {
		t.Fatalf("result %+v, %v", res, err)
	}
	for _, ep := range targets {
		v := vs[ep]
		if r := v.created["k/v2"]; r == nil || r.Narrow || r.Predecessor != "k/v1" {
			t.Fatalf("%s: create = %+v", ep, r)
		}
	}
}

// A renewal on the same group is never narrowed: the narrowed generation could
// not retire the old one there. It renews as before and says why.
func TestRenewOnTheSameGroupIsNotNarrowed(t *testing.T) {
	withOwnMeasurement(t, me)
	vs := map[string]*fakeVault{"a": source("m1"), "b": source("m2"), "c": source("m3")}
	for _, v := range vs {
		v.caps = canNarrow
	}
	fleet(t, vs)
	_, _, res, err := Renew(context.Background(), zap.NewNop(), src, src, "k/v1", "k/v2", grantWith(narrowPolicy(true, me, narrowDigest, narrowApp)), material, narrowDigest, narrowApp, true)
	if err != nil || res.Narrowed || res.Reason != "same group: narrowing needs a move" {
		t.Fatalf("result %+v, %v", res, err)
	}
	for ep, v := range vs {
		if r := v.created["k/v2"]; r == nil || r.Narrow || r.Policy != nil {
			t.Fatalf("%s: create = %+v", ep, r)
		}
	}
}

// Measurements are compared without regard to case, as the stored keys may
// write hex either way.
func TestNarrowPolicyComparesMeasurementsInAnyCase(t *testing.T) {
	upper := tdx.Measurement{MRTD: strings.ToUpper(me.MRTD), RTMR1: strings.ToUpper(me.RTMR1), RTMR2: strings.ToUpper(me.RTMR2)}
	p, err := grantPolicy(grantWith(narrowPolicy(true, upper, narrowDigest, narrowApp)))
	if err != nil {
		t.Fatal(err)
	}
	if err := checkNarrowPolicy(p, me, narrowDigest, narrowApp, ""); err != nil {
		t.Fatal(err)
	}
}

func TestGrantPolicyNeedsAPolicyClaim(t *testing.T) {
	for _, g := range []string{"not-a-jwt", "e30.e30.sig", "e30.!!!.sig"} {
		if _, err := grantPolicy(g); err == nil {
			t.Fatalf("%q gave a policy", g)
		}
	}
}

// A narrowed profile that requires a network confinement (OID 5.3) admits
// this enclave only when the vault leg carries that very fact; any OID the
// vault leg does not carry refuses the narrowing, since the narrowed key
// could not be opened again.
func TestNarrowPolicyRequiresOnlyWhatTheVaultLegCarries(t *testing.T) {
	const fact = "proxy-only sha256:41a939a9"
	with := func(oid, value string) vault.KeyPolicy {
		t.Helper()
		raw := strings.Replace(string(narrowPolicy(true, me, narrowDigest, narrowApp)), `],"acceptable_tcb_statuses"`,
			`,{"oid":"`+oid+`","value":"`+value+`"}],"acceptable_tcb_statuses"`, 1)
		p, err := grantPolicy(grantWith(json.RawMessage(raw)))
		if err != nil {
			t.Fatal(err)
		}
		return p
	}
	egressHex := hex.EncodeToString([]byte(fact))
	if err := checkNarrowPolicy(with(oidWorkloadNetworkEgress, egressHex), me, narrowDigest, narrowApp, fact); err != nil {
		t.Fatalf("5.3 as hex, carried: %v", err)
	}
	if err := checkNarrowPolicy(with(oidWorkloadNetworkEgress, fact), me, narrowDigest, narrowApp, fact); err != nil {
		t.Fatalf("5.3 as text, carried: %v", err)
	}
	if err := checkNarrowPolicy(with(oidWorkloadNetworkEgress, egressHex), me, narrowDigest, narrowApp, ""); err == nil {
		t.Fatal("5.3 required, none carried: admitted")
	}
	if err := checkNarrowPolicy(with(oidWorkloadNetworkEgress, egressHex), me, narrowDigest, narrowApp, "proxy-only sha256:00"); err == nil {
		t.Fatal("5.3 required, another carried: admitted")
	}
	if err := checkNarrowPolicy(with("1.3.6.1.4.1.65230.3.3", "00"), me, narrowDigest, narrowApp, fact); err == nil {
		t.Fatal("an OID the vault leg never carries: admitted")
	}
}
