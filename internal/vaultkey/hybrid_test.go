// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0.

package vaultkey

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"math/big"
	"net"
	"testing"
	"time"

	"enclave-os-mini/clients/go/ratls"
)

// A vault that cannot do the hybrid post-quantum key exchange is refused at
// the handshake, before anything is sent: the hook offers only
// X25519MLKEM768, whatever options the vault client passes.
func TestVaultHookRequiresHybrid(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "vault.test"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), DNSNames: []string{"vault.test"}}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	ln, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{
		MinVersion:       tls.VersionTLS13,
		CurvePreferences: []tls.CurveID{tls.X25519, tls.CurveP256},
		NextProtos:       []string{"http/1.1"},
		Certificates:     []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			_ = c.(*tls.Conn).Handshake()
			c.Close()
		}
	}()
	port := ln.Addr().(*net.TCPAddr).Port
	connect := verifiedConnect(&ratls.VerificationPolicy{}, nil)
	o := &ratls.Options{ServerName: "vault.test", Timeout: 5 * time.Second}
	if _, err := connect("127.0.0.1", port, o); !errors.Is(err, ratls.ErrClassicalKeyExchange) {
		t.Fatalf("a classical-only vault: %v, want ErrClassicalKeyExchange", err)
	}
	if o.KeyExchange != ratls.KeyExchangePrefer {
		t.Fatal("the hook changed the vault client's own options")
	}
}
