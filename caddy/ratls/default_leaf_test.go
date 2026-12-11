package ratls

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/asn1"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"testing"
)

const (
	testDefaultName = "m6-mgr.apps.example.org"
	testAppName     = "app.example"
)

// The platform extension the manager writes under its own name, and an app's.
var (
	oidTestPlatform = asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 65230, 2, 8}
	oidTestApp      = asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 65230, 3, 2}
)

// localConn is a connection that reached this host at local.
type localConn struct {
	net.Conn
	local, remote string
}

func (c localConn) LocalAddr() net.Addr {
	a, _ := net.ResolveTCPAddr("tcp", c.local)
	return a
}

func (c localConn) RemoteAddr() net.Addr {
	a, _ := net.ResolveTCPAddr("tcp", c.remote)
	return a
}

// defaultGetter is a getter whose default name and one app carry extensions,
// as the manager writes them.
func defaultGetter(t *testing.T) *RATLSCertGetter {
	t.Helper()
	g := leafGetter(t, testAppName)
	g.DefaultName = testDefaultName
	write := func(name, oid, value string) {
		body := fmt.Sprintf(`{"extensions":[{"oid":%q,"value":%q}]}`, oid, value)
		if err := os.WriteFile(filepath.Join(g.ExtensionsDir, name+".json"), []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	write(testDefaultName, oidTestPlatform.String(), "cHJvZHVjdGlvbg==")
	write(testAppName, oidTestApp.String(), "YXBw")
	return g
}

func leafFor(t *testing.T, g *RATLSCertGetter, hello *tls.ClientHelloInfo) *x509.Certificate {
	t.Helper()
	cert, err := g.GetCertificate(context.Background(), hello)
	if err != nil {
		t.Fatalf("GetCertificate(%q): %v", hello.ServerName, err)
	}
	leaf, err := x509.ParseCertificate(cert.Certificate[0])
	if err != nil {
		t.Fatal(err)
	}
	return leaf
}

func hasExtension(leaf *x509.Certificate, oid asn1.ObjectIdentifier) bool {
	for _, ext := range leaf.Extensions {
		if ext.Id.Equal(oid) {
			return true
		}
	}
	return false
}

// assertDefaultLeaf checks leaf is the manager's own: its name, its platform
// extensions, its key.
func assertDefaultLeaf(t *testing.T, leaf, want *x509.Certificate, sent string) {
	t.Helper()
	if string(leaf.RawSubjectPublicKeyInfo) != string(want.RawSubjectPublicKeyInfo) {
		t.Fatalf("SNI %q: not the default leaf's key", sent)
	}
	if leaf.Subject.CommonName != testDefaultName || len(leaf.DNSNames) != 1 || leaf.DNSNames[0] != testDefaultName {
		t.Fatalf("SNI %q: leaf names %q / %v, want the default name", sent, leaf.Subject.CommonName, leaf.DNSNames)
	}
	if !hasExtension(leaf, oidTestPlatform) || hasExtension(leaf, oidTestApp) {
		t.Fatalf("SNI %q: the default leaf does not carry exactly the platform extensions", sent)
	}
	if sent != "" && net.ParseIP(sent) == nil {
		if err := leaf.VerifyHostname(sent); err == nil {
			t.Fatalf("SNI %q: the leaf names the client-supplied host", sent)
		}
	}
}

// The live finding: a name this host does not serve got a leaf for that name,
// signed by the enclave's CA. It now gets the manager's own leaf.
func TestUnknownNameGetsTheDefaultLeaf(t *testing.T) {
	g := defaultGetter(t)
	want := leafFor(t, g, &tls.ClientHelloInfo{ServerName: testDefaultName})
	for _, sni := range []string{"m6-dev-mgr.apps.privasys.org", "evil.example", "other.apps.example.org"} {
		leaf := leafFor(t, g, &tls.ClientHelloInfo{ServerName: sni})
		assertDefaultLeaf(t, leaf, want, sni)
	}
}

// No SNI (a client dialling https://IP:port) and an IP literal as SNI get
// the default leaf; the only address on it is the one the connection reached,
// never the one the client sent.
func TestEmptyAndIPServerNamesGetTheDefaultLeaf(t *testing.T) {
	g := defaultGetter(t)
	conn := localConn{local: "10.0.0.5:443", remote: "198.51.100.9:50000"}
	want := leafFor(t, g, &tls.ClientHelloInfo{ServerName: testDefaultName, Conn: conn})
	for _, sni := range []string{"", "203.0.113.9", "2001:db8::1"} {
		leaf := leafFor(t, g, &tls.ClientHelloInfo{ServerName: sni, Conn: conn})
		assertDefaultLeaf(t, leaf, want, sni)
		for _, ip := range leaf.IPAddresses {
			if !ip.Equal(net.ParseIP("10.0.0.5")) {
				t.Fatalf("SNI %q: the leaf carries the address %s", sni, ip)
			}
		}
	}
}

// The names this host serves keep their own leaf: the default name, an app
// the manager published extensions for (any of the manager's own names is
// one of those), and a direct name asked for over RA-TLS.
func TestServedNamesGetTheirOwnLeaf(t *testing.T) {
	g := defaultGetter(t)
	g.DirectStorage = t.TempDir()
	g.DirectIssuerKey = testIssuerKey
	writeDirectName(t, g.DirectStorage, "shop.example.com")

	def := leafFor(t, g, &tls.ClientHelloInfo{ServerName: testDefaultName})
	if err := def.VerifyHostname(testDefaultName); err != nil || !hasExtension(def, oidTestPlatform) {
		t.Fatalf("the default name's leaf: %v", err)
	}

	app := leafFor(t, g, &tls.ClientHelloInfo{ServerName: testAppName})
	if err := app.VerifyHostname(testAppName); err != nil {
		t.Fatal(err)
	}
	if !hasExtension(app, oidTestApp) || hasExtension(app, oidTestPlatform) {
		t.Fatal("the app's leaf does not carry the app's extensions")
	}
	if string(app.RawSubjectPublicKeyInfo) == string(def.RawSubjectPublicKeyInfo) {
		t.Fatal("the app shares the default leaf's key")
	}

	dir := leafFor(t, g, &tls.ClientHelloInfo{
		ServerName:      "shop.example.com",
		SupportedProtos: []string{RATLSALPN},
		Conn:            localConn{local: "10.0.0.5:443", remote: "198.51.100.7:40003"},
	})
	if err := dir.VerifyHostname("shop.example.com"); err != nil {
		t.Fatalf("the direct name's RA-TLS leaf: %v", err)
	}
	if string(dir.RawSubjectPublicKeyInfo) == string(def.RawSubjectPublicKeyInfo) {
		t.Fatal("the direct name shares the default leaf's key")
	}
}

// However a client cases the default name, it is one key and one leaf.
func TestDefaultNameIsOneLeafWhateverItsCase(t *testing.T) {
	g := defaultGetter(t)
	want := leafFor(t, g, &tls.ClientHelloInfo{ServerName: testDefaultName})
	leaf := leafFor(t, g, &tls.ClientHelloInfo{ServerName: "M6-MGR.apps.Example.org"})
	assertDefaultLeaf(t, leaf, want, "")
}

// Unknown names share the default name's key and grow no table.
func TestUnknownNamesGrowNoTableWithADefaultName(t *testing.T) {
	g := defaultGetter(t)
	for i := 0; i < 500; i++ {
		leafFor(t, g, &tls.ClientHelloInfo{ServerName: fmt.Sprintf("unknown-%d.example", i)})
	}
	leafFor(t, g, &tls.ClientHelloInfo{ServerName: ""})
	if n := len(leaves.bySNI); n != 1 {
		t.Fatalf("%d keys by SNI, want the default name's", n)
	}
	if _, ok := leaves.bySNI[testDefaultName]; !ok {
		t.Fatal("the key held is not the default name's")
	}
	if n := len(g.cache); n != 1 {
		t.Fatalf("%d cached leaves, want the default name's", n)
	}
}

// Evidence for the default leaf is found by its key, as for any served
// name: a client that dialled by IP can still ask for a deterministic or a
// challenge (nonce-bound) quote on the same connection.
func TestDefaultLeafKeyIsAnswerable(t *testing.T) {
	g := defaultGetter(t)
	for _, sni := range []string{"", "203.0.113.9", "unknown.example", testDefaultName, testAppName} {
		leaf := leafFor(t, g, &tls.ClientHelloInfo{ServerName: sni})
		lk := leafBySPKI(sha256.Sum256(leaf.RawSubjectPublicKeyInfo))
		if lk == nil {
			t.Fatalf("SNI %q: the served leaf's key is not answerable", sni)
		}
		want := testDefaultName
		if sni == testAppName {
			want = testAppName
		}
		if lk.sni != want {
			t.Fatalf("SNI %q: the key belongs to %q, want %q", sni, lk.sni, want)
		}
	}
}
