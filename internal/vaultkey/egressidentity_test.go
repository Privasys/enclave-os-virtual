package vaultkey

import (
	"crypto/x509"
	"testing"

	"github.com/Privasys/enclave-os-virtual/internal/oids"
)

func egressExtension(t *testing.T, cert []byte) (string, bool) {
	t.Helper()
	c, err := x509.ParseCertificate(cert)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range c.Extensions {
		if e.Id.Equal(oids.WorkloadNetworkEgress) {
			return string(e.Value), true
		}
	}
	return "", false
}

// The vault-leg identity carries OID 5.3 exactly when the app has a planned
// confinement, and the cache never hands one app's identity to the other
// kind: a key whose profile requires 5.3 can be met, and an app without one
// never presents it.
func TestVaultIdentityCarriesThePlannedEgress(t *testing.T) {
	digest, app := make([]byte, 32), make([]byte, 16)
	const fact = "proxy-only sha256:c1b65e70"

	with, err := MintIdentity(digest, app, fact)
	if err != nil {
		t.Fatal(err)
	}
	if v, ok := egressExtension(t, with.Cert.Certificate[0]); !ok || v != fact {
		t.Fatalf("with a plan: %q %v", v, ok)
	}
	without, err := MintIdentity(digest, app, "")
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := egressExtension(t, without.Cert.Certificate[0]); ok {
		t.Fatal("no plan, yet 5.3 is carried")
	}

	a, err := clientCertificateFn(digest, app, fact)(nil)
	if err != nil {
		t.Fatal(err)
	}
	b, err := clientCertificateFn(digest, app, "")(nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := egressExtension(t, b.Certificate[0]); ok {
		t.Fatal("the cache gave the confined app's identity to an open one")
	}
	if v, _ := egressExtension(t, a.Certificate[0]); v != fact {
		t.Fatalf("cached identity: %q", v)
	}
	if identityCacheKey(digest, app, fact) == identityCacheKey(digest, app, "") {
		t.Fatal("the cache key ignores the egress fact")
	}
}
