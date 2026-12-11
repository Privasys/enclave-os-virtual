package vaultkey

import (
	"context"
	"encoding/json"
	"testing"

	vault "github.com/Privasys/enclave-vaults-client/go/vault"
)

const exportHandle = "apps.privasys.org/0123/storage-kek/v3"

// policyJSON is a minimal key policy with the given ExportKey principals
// (wire forms: "Owner", "AnyTee", {"Manager":0}, {"Tee":0}).
func policyJSON(t *testing.T, exporters ...string) json.RawMessage {
	t.Helper()
	ps := "[]"
	if len(exporters) > 0 {
		ps = "[" + exporters[0]
		for _, e := range exporters[1:] {
			ps += "," + e
		}
		ps += "]"
	}
	return json.RawMessage(`{"version":1,"principals":{"owner":{"Oidc":{"issuer":"https://privasys.id","sub":"o"}}},` +
		`"operations":[{"ops":["ExportKey"],"principals":` + ps + `},{"ops":["UpdatePolicy"],"principals":["Owner"]}]}`)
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

func TestKeyExportableReadsThePersonRules(t *testing.T) {
	cases := []struct {
		name      string
		exporters []string
		want      bool
	}{
		{"only the app's enclave", []string{`"AnyTee"`}, false},
		{"a TEE profile", []string{`{"Tee":0}`}, false},
		{"the owner", []string{`"AnyTee"`, `"Owner"`}, true},
		{"a member with the export role", []string{`"AnyTee"`, `{"Manager":0}`}, true},
		{"an auditor", []string{`{"Auditor":0}`}, true},
		{"nobody", nil, false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			eps := exportFleet(t, policyJSON(t, c.exporters...), 3)
			got, err := keyExportable(context.Background(), nil, cfgOf(eps...), vault.DialOptions{}, exportHandle)
			if err != nil || got != c.want {
				t.Fatalf("got %v, %v; want %v", got, err, c.want)
			}
		})
	}
}

// Fewer answers than the threshold, or vaults that disagree, give an error:
// the caller then publishes no 6.2 at all.
func TestKeyExportableNeverGuesses(t *testing.T) {
	eps := exportFleet(t, policyJSON(t, `"Owner"`), 1)
	if _, err := keyExportable(context.Background(), nil, cfgOf(append(eps, "gone:1", "gone:2")...), vault.DialOptions{}, exportHandle); err == nil {
		t.Fatal("one answer of three (threshold 2) was taken")
	}

	vs := map[string]*fakeVault{
		"a:1": {policies: map[string]json.RawMessage{exportHandle: policyJSON(t, `"Owner"`)}, versions: map[string]uint32{exportHandle: 1}},
		"b:1": {policies: map[string]json.RawMessage{exportHandle: policyJSON(t, `"AnyTee"`)}, versions: map[string]uint32{exportHandle: 1}},
	}
	fleet(t, vs)
	if _, err := keyExportable(context.Background(), nil, cfgOf("a:1", "b:1"), vault.DialOptions{}, exportHandle); err == nil {
		t.Fatal("two different policies gave an answer")
	}

	vs = map[string]*fakeVault{
		"a:1": {policyErr: errNotRead},
		"b:1": {policyErr: errNotRead},
	}
	fleet(t, vs)
	if _, err := keyExportable(context.Background(), nil, cfgOf("a:1", "b:1"), vault.DialOptions{}, exportHandle); err == nil {
		t.Fatal("a failed read gave an answer")
	}
}

var errNotRead = &notRead{}

type notRead struct{}

func (*notRead) Error() string { return "policy not readable" }
