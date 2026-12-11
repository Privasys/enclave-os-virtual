package vaultkey

import (
	"context"
	"encoding/json"
	"testing"

	vault "github.com/Privasys/enclave-vaults-client/go/vault"
)

const (
	exportHandle = "apps.privasys.org/0123/storage-kek/v3"
	thisApp      = "0123456789abcdef0123456789abcdef"
	otherApp     = "fedcba9876543210fedcba9876543210"
)

// tee is a TEE principal; appID empty gives a profile with no app id.
func tee(appID string) string {
	oids := "[]"
	if appID != "" {
		oids = `[{"oid":"1.3.6.1.4.1.65230.4.1","value":"` + appID + `"}]`
	}
	return `{"Tee":{"name":"p","measurements":[],"attestation_servers":[],"required_oids":` + oids + `,"acceptable_tcb_statuses":null}}`
}

// policyWith is a key policy whose TEEs are tees and whose ExportKey rule
// names exporters (wire forms: "Owner", "AnyTee", {"Manager":0}, {"Tee":0}).
func policyWith(tees []string, exporters ...string) json.RawMessage {
	ts := "[]"
	if len(tees) > 0 {
		ts = "[" + tees[0]
		for _, t := range tees[1:] {
			ts += "," + t
		}
		ts += "]"
	}
	ps := "[]"
	if len(exporters) > 0 {
		ps = "[" + exporters[0]
		for _, e := range exporters[1:] {
			ps += "," + e
		}
		ps += "]"
	}
	return json.RawMessage(`{"version":1,"principals":{"owner":{"Oidc":{"issuer":"https://privasys.id","sub":"o"}},"tees":` + ts + `},` +
		`"operations":[{"ops":["ExportKey"],"principals":` + ps + `},{"ops":["UpdatePolicy"],"principals":["Owner"]}]}`)
}

func policyJSON(exporters ...string) json.RawMessage {
	return policyWith([]string{tee(thisApp)}, exporters...)
}

func exportFleet(t *testing.T, p json.RawMessage, n int) []string {
	t.Helper()
	vs := map[string]*fakeVault{}
	var eps []string
	for i := 0; i < n; i++ {
		ep := []string{"a:1", "b:1", "c:1", "d:1"}[i]
		vs[ep] = &fakeVault{policies: map[string]json.RawMessage{exportHandle: p}, versions: map[string]uint32{exportHandle: 1}}
		eps = append(eps, ep)
	}
	fleet(t, vs)
	return eps
}

func read(t *testing.T, eps []string) (bool, error) {
	t.Helper()
	return keyExportable(context.Background(), nil, cfgOf(eps...), vault.DialOptions{}, exportHandle, thisApp)
}

func TestKeyExportableReadsThePersonRules(t *testing.T) {
	cases := []struct {
		name      string
		exporters []string
		want      bool
	}{
		{"only the app's enclave", []string{`"AnyTee"`}, false},
		{"the app's TEE profile", []string{`{"Tee":0}`}, false},
		{"the owner", []string{`"AnyTee"`, `"Owner"`}, true},
		{"a member with the export role", []string{`"AnyTee"`, `{"Manager":0}`}, true},
		{"an auditor", []string{`{"Auditor":0}`}, true},
		{"nobody", nil, false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			got, err := read(t, exportFleet(t, policyJSON(c.exporters...), 3))
			if err != nil || got != c.want {
				t.Fatalf("got %v, %v; want %v", got, err, c.want)
			}
		})
	}
}

// A TEE that is not this app's may never stand behind "not exportable": a
// foreign app's profile or one with no app id makes the read an error.
func TestKeyExportableRefusesAForeignTEE(t *testing.T) {
	for name, p := range map[string]json.RawMessage{
		"another app's TEE named":       policyWith([]string{tee(otherApp)}, `{"Tee":0}`),
		"a TEE with no app id named":    policyWith([]string{tee("")}, `{"Tee":0}`),
		"AnyTee beside a foreign TEE":   policyWith([]string{tee(thisApp), tee(otherApp)}, `"AnyTee"`),
		"AnyTee beside an unpinned TEE": policyWith([]string{tee(thisApp), tee("")}, `"AnyTee"`),
		"a TEE index out of range":      policyWith([]string{tee(thisApp)}, `{"Tee":3}`),
	} {
		t.Run(name, func(t *testing.T) {
			if v, err := read(t, exportFleet(t, p, 3)); err == nil {
				t.Fatalf("answered %v", v)
			}
		})
	}
}

// Fewer answers than the threshold, vaults that disagree on the policy or on
// the key's exportable attribute, or a failed read, give an error: the caller
// then publishes no 6.2 at all.
func TestKeyExportableNeverGuesses(t *testing.T) {
	eps := exportFleet(t, policyJSON(`"Owner"`), 1)
	if _, err := read(t, append(eps, "gone:1", "gone:2")); err == nil {
		t.Fatal("one answer of three (threshold 2) was taken")
	}

	one := func(p json.RawMessage, notExportable bool) *fakeVault {
		return &fakeVault{policies: map[string]json.RawMessage{exportHandle: p}, versions: map[string]uint32{exportHandle: 1}, notExportable: notExportable}
	}
	fleet(t, map[string]*fakeVault{"a:1": one(policyJSON(`"Owner"`), false), "b:1": one(policyJSON(`"AnyTee"`), false)})
	if _, err := read(t, []string{"a:1", "b:1"}); err == nil {
		t.Fatal("two different policies gave an answer")
	}

	fleet(t, map[string]*fakeVault{"a:1": one(policyJSON(`"Owner"`), false), "b:1": one(policyJSON(`"Owner"`), true)})
	if _, err := read(t, []string{"a:1", "b:1"}); err == nil {
		t.Fatal("vaults disagreeing on the exportable attribute gave an answer")
	}

	fleet(t, map[string]*fakeVault{"a:1": one(policyJSON(`"Owner"`), true), "b:1": one(policyJSON(`"Owner"`), true)})
	if v, err := read(t, []string{"a:1", "b:1"}); err != nil || v {
		t.Fatalf("a key the vaults hold as not exportable: %v, %v", v, err)
	}

	fleet(t, map[string]*fakeVault{"a:1": {policyErr: errNotRead}, "b:1": {policyErr: errNotRead}})
	if _, err := read(t, []string{"a:1", "b:1"}); err == nil {
		t.Fatal("a failed read gave an answer")
	}
}

var errNotRead = &notRead{}

type notRead struct{}

func (*notRead) Error() string { return "policy not readable" }
