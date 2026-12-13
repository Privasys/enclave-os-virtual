// Package roots is the one set of web PKI roots every outbound TLS client of
// an Enclave OS binary trusts: the CA bundle on the image's dm-verity root,
// which the image measurement covers.
//
// Go's default roots follow SSL_CERT_FILE and SSL_CERT_DIR. Nothing outside
// the measurement may choose them, so Harden drops both before any TLS client
// runs, and Pool loads the bundle from its fixed path whatever the
// environment says.
package roots

import (
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"net/http"
	"os"
	"sync"
)

// BundlePath is the image's CA bundle (Debian's ca-certificates), on the
// dm-verity root.
const BundlePath = "/etc/ssl/certs/ca-certificates.crt"

// bundlePath is BundlePath; tests replace it.
var bundlePath = BundlePath

var (
	once    sync.Once
	pool    *x509.CertPool
	loadErr error
)

// Pool returns the image's roots. It never reads the environment. An image
// without its bundle is broken, and every TLS client then fails closed.
func Pool() (*x509.CertPool, error) {
	once.Do(func() {
		raw, err := os.ReadFile(bundlePath)
		if err != nil {
			loadErr = fmt.Errorf("roots: read the image CA bundle: %w", err)
			return
		}
		p := x509.NewCertPool()
		if !p.AppendCertsFromPEM(raw) {
			loadErr = fmt.Errorf("roots: no certificate in %s", bundlePath)
			return
		}
		pool = p
	})
	return pool, loadErr
}

// MustPool is Pool for callers with no error path. It returns an empty pool
// when the bundle cannot be read, which verifies nothing: failing closed.
func MustPool() *x509.CertPool {
	p, err := Pool()
	if err != nil {
		return x509.NewCertPool()
	}
	return p
}

// rootEnv names the variables through which Go would load other roots.
var rootEnv = []string{"SSL_CERT_FILE", "SSL_CERT_DIR"}

// Harden runs first in every Enclave OS binary's main. It drops the
// variables that would replace Go's roots, so a library that builds its own
// TLS client still gets the image's bundle, and it makes the default HTTP
// transport trust Pool only.
func Harden() error {
	for _, k := range rootEnv {
		if err := os.Unsetenv(k); err != nil {
			return err
		}
	}
	p, err := Pool()
	if err != nil {
		return err
	}
	if t, ok := http.DefaultTransport.(*http.Transport); ok {
		cfg := t.TLSClientConfig
		if cfg == nil {
			cfg = &tls.Config{}
		} else {
			cfg = cfg.Clone()
		}
		cfg.RootCAs = p
		t.TLSClientConfig = cfg
	}
	return nil
}
