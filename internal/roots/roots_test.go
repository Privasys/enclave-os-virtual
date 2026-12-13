package roots

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"
)

type ca struct {
	cert *x509.Certificate
	key  *ecdsa.PrivateKey
	pem  []byte
}

func newCA(t *testing.T, name string) ca {
	t.Helper()
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: name},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	c, _ := x509.ParseCertificate(der)
	return ca{cert: c, key: key, pem: pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})}
}

func (c ca) leaf(t *testing.T, host string) tls.Certificate {
	t.Helper()
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(2),
		Subject:      pkix.Name{CommonName: host},
		DNSNames:     []string{host},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, c.cert, &key.PublicKey, c.key)
	if err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
}

// useBundle points the package at a bundle holding only good, for one test.
func useBundle(t *testing.T, good ca) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "ca-certificates.crt")
	if err := os.WriteFile(path, good.pem, 0o644); err != nil {
		t.Fatal(err)
	}
	old := bundlePath
	bundlePath = path
	once, pool, loadErr = sync.Once{}, nil, nil
	saved := http.DefaultTransport.(*http.Transport).TLSClientConfig
	t.Cleanup(func() {
		bundlePath = old
		once, pool, loadErr = sync.Once{}, nil, nil
		http.DefaultTransport.(*http.Transport).TLSClientConfig = saved
	})
}

// get asks for https://privasys.id/ from srv through the default transport.
func get(srv *httptest.Server) error {
	t := http.DefaultTransport.(*http.Transport).Clone()
	t.DialContext = func(ctx context.Context, network, _ string) (net.Conn, error) {
		var d net.Dialer
		return d.DialContext(ctx, network, srv.Listener.Addr().String())
	}
	resp, err := (&http.Client{Transport: t, Timeout: 10 * time.Second}).Get("https://privasys.id/")
	if err == nil {
		resp.Body.Close()
	}
	return err
}

func serve(t *testing.T, cert tls.Certificate) *httptest.Server {
	t.Helper()
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	srv.TLS = &tls.Config{Certificates: []tls.Certificate{cert}}
	srv.StartTLS()
	t.Cleanup(srv.Close)
	return srv
}

// SSL_CERT_FILE and SSL_CERT_DIR naming a hostile CA change nothing: a
// privasys.id certificate from that CA is refused, one from the image's
// bundle is accepted.
func TestHostileRootEnvironmentIsIgnored(t *testing.T) {
	good, hostile := newCA(t, "image root"), newCA(t, "hostile root")
	useBundle(t, good)

	dir := t.TempDir()
	hostileFile := filepath.Join(dir, "hostile.pem")
	if err := os.WriteFile(hostileFile, hostile.pem, 0o644); err != nil {
		t.Fatal(err)
	}
	t.Setenv("SSL_CERT_FILE", hostileFile)
	t.Setenv("SSL_CERT_DIR", dir)

	if err := Harden(); err != nil {
		t.Fatal(err)
	}
	for _, k := range rootEnv {
		if _, set := os.LookupEnv(k); set {
			t.Errorf("%s still set after Harden", k)
		}
	}

	if err := get(serve(t, hostile.leaf(t, "privasys.id"))); err == nil {
		t.Fatal("a privasys.id certificate from the hostile CA was accepted")
	}
	if err := get(serve(t, good.leaf(t, "privasys.id"))); err != nil {
		t.Fatalf("a privasys.id certificate from the image's bundle was refused: %v", err)
	}

	// The explicit pool used by the runtime's own clients agrees.
	p, err := Pool()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := hostile.cert.Verify(x509.VerifyOptions{Roots: p}); err == nil {
		t.Fatal("the hostile CA verifies against Pool")
	}
}

func TestMissingBundleFailsClosed(t *testing.T) {
	old := bundlePath
	bundlePath = filepath.Join(t.TempDir(), "absent.crt")
	once, pool, loadErr = sync.Once{}, nil, nil
	t.Cleanup(func() { bundlePath = old; once, pool, loadErr = sync.Once{}, nil, nil })
	if _, err := Pool(); err == nil {
		t.Fatal("Pool without a bundle gave no error")
	}
	if err := Harden(); err == nil {
		t.Fatal("Harden without a bundle gave no error")
	}
}
