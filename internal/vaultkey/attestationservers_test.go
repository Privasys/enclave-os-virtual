package vaultkey

import (
	"errors"
	"fmt"
	"slices"
	"testing"

	ratls "enclave-os-mini/clients/go/ratls"
)

const testMreHex = "015ff920efbe97be7593a657169d10fb9f7ab285805c7b02d81a807431c427ae"

// The pinned servers always verify a vault, first; a server the request names
// is added, once, never in their place; with no pinned server, or an empty
// one, nothing is asked.
func TestAttestationServersArePinnedPlusRequest(t *testing.T) {
	cfg := Config{PinnedAttestationServers: []string{"https://p1/verify", "https://p2/verify", "https://p1/verify"}, AttestationServerURL: "https://req/verify"}
	got, err := cfg.attestationServers()
	if err != nil || !slices.Equal(got, []string{"https://p1/verify", "https://p2/verify", "https://req/verify"}) {
		t.Fatalf("pinned plus request: %v, %v", got, err)
	}
	cfg.AttestationServerURL = "https://p2/verify"
	if got, _ = cfg.attestationServers(); !slices.Equal(got, []string{"https://p1/verify", "https://p2/verify"}) {
		t.Fatalf("request naming a pinned server: %v", got)
	}
	if _, err := (Config{AttestationServerURL: "https://req/verify"}).attestationServers(); !errors.Is(err, errNoPinnedServer) {
		t.Fatalf("no pinned server: %v", err)
	}
	if _, err := (Config{PinnedAttestationServers: []string{""}, AttestationServerURL: "https://req/verify"}).attestationServers(); err == nil {
		t.Fatal("an empty pinned server was accepted")
	}
}

// dialOptions refuses a Config with no pinned server, has the vault client
// verify the first pinned one and the Connect hook every other. The hook is
// set even when the request names a pinned server: it is where the
// connection requires the hybrid key exchange.
func TestDialOptionsUsesEveryServer(t *testing.T) {
	cfg := Config{MrenclaveHex: testMreHex, PinnedAttestationServers: []string{"https://pinned/verify"}, AttestationServerURL: "https://req/verify"}
	opts, err := dialOptions(cfg, nil, nil, "tok")
	if err != nil {
		t.Fatal(err)
	}
	if q := opts.VaultPolicy.QuoteVerification.Base; len(q) != 1 || q[0].URL != "https://pinned/verify" || q[0].Token != ratls.StaticToken("tok") {
		t.Fatalf("the vault client's own check: %+v", q)
	}
	if opts.Connect == nil {
		t.Fatal("the request's server is not asked")
	}

	cfg.AttestationServerURL = "https://pinned/verify"
	if opts, err = dialOptions(cfg, nil, nil, "tok"); err != nil || opts.Connect == nil {
		t.Fatalf("only the pinned server: the hook must still dial post-quantum: hook %v, %v", opts.Connect != nil, err)
	}

	cfg.PinnedAttestationServers = nil
	cfg.AttestationServerURL = "https://req/verify"
	if _, err := dialOptions(cfg, nil, nil, "tok"); !errors.Is(err, errNoPinnedServer) {
		t.Fatalf("no pinned server: %v", err)
	}
	cfg.Endpoints = []string{"a:8443", "b:8443"}
	cfg.AttestationToken = "tok"
	if err := cfg.validate(); !errors.Is(err, errNoPinnedServer) {
		t.Fatalf("validate with no pinned server: %v", err)
	}
}

// fakeVerifier records the attestation server each verification names and
// refuses those in refuse.
type fakeVerifier struct {
	asked  []string
	refuse map[string]bool
}

func (f *fakeVerifier) VerifyCertificate(p *ratls.VerificationPolicy) (ratls.CertInfo, error) {
	f.asked = append(f.asked, p.QuoteVerification.Base[0].URL)
	if f.refuse[p.QuoteVerification.Base[0].URL] {
		return ratls.CertInfo{}, fmt.Errorf("refused")
	}
	return ratls.CertInfo{}, nil
}

// Every server is asked on the connection, and any one refusing refuses it.
func TestVerifiedByEveryServer(t *testing.T) {
	policy := &ratls.VerificationPolicy{TEE: ratls.TeeTypeSGX}
	checks := []ratls.QuoteVerification{oneServer(ratls.AttestationServer{URL: "https://a/verify"}), oneServer(ratls.AttestationServer{URL: "https://b/verify"})}
	f := &fakeVerifier{}
	if err := verifiedBy(f, policy, checks); err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(f.asked, []string{"https://a/verify", "https://b/verify"}) {
		t.Fatalf("asked %v", f.asked)
	}
	if len(policy.QuoteVerification.Base) != 0 {
		t.Fatal("the shared policy was changed")
	}
	for _, refused := range []string{"https://a/verify", "https://b/verify"} {
		if err := verifiedBy(&fakeVerifier{refuse: map[string]bool{refused: true}}, policy, checks); err == nil {
			t.Fatalf("%s refused, the connection was accepted", refused)
		}
	}
}
