package bootstrap

import (
	"crypto/hpke"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"net"
	"net/http"
	"testing"
)

// sealHPKEFor seals plain the way the control plane does (Portal, C1):
// HPKE base mode, X-Wing, HKDF-SHA256, AES-256-GCM, info = label,
// associated data = the enclave's name.
func sealHPKEFor(t *testing.T, pub hpke.PublicKey, label, name string, plain []byte) *sealedHPKE {
	t.Helper()
	enc, s, err := hpke.NewSender(pub, hpke.HKDFSHA256(), hpke.AES256GCM(), []byte(label))
	if err != nil {
		t.Fatal(err)
	}
	ct, err := s.Seal([]byte(name), plain)
	if err != nil {
		t.Fatal(err)
	}
	return &sealedHPKE{Enc: base64.StdEncoding.EncodeToString(enc), Ct: base64.StdEncoding.EncodeToString(ct)}
}

func TestHPKEKeyIsXWing(t *testing.T) {
	key, pub, err := newHPKEKey()
	if err != nil {
		t.Fatal(err)
	}
	if len(pub) != 1216 {
		t.Fatalf("public key is %d bytes, want 1216 (ML-KEM-768 + X25519)", len(pub))
	}
	if key.KEM().ID() != hpke.MLKEM768X25519().ID() {
		t.Fatalf("KEM %#x, want X-Wing", key.KEM().ID())
	}
}

// The label and the name both bind the payload: a payload sealed for the
// other flow, or for another enclave name, does not open.
func TestASealedPayloadOpensOnlyForItsLabelAndName(t *testing.T) {
	key, _, _ := newHPKEKey()
	sealed := sealHPKEFor(t, key.PublicKey(), registrationHPKELabel, "m1", []byte("payload"))
	if got, err := openHPKE(key, registrationHPKELabel, "m1", sealed); err != nil || string(got) != "payload" {
		t.Fatalf("open: %q %v", got, err)
	}
	if _, err := openHPKE(key, preapprovalHPKELabel, "m1", sealed); err == nil {
		t.Fatal("a registration payload opened as a redeem payload")
	}
	if _, err := openHPKE(key, registrationHPKELabel, "m2", sealed); err == nil {
		t.Fatal("a payload for m1 opened for m2")
	}
	if _, err := openHPKE(key, registrationHPKELabel, "m1", nil); err == nil {
		t.Fatal("no payload accepted")
	}
}

// The report data the control plane recomputes: SHA-512(hpke_pub ||
// SHA-256(callback SPKI) || label) for registration, SHA-512(hpke_pub ||
// label) for redeem.
func TestBindingsAreTheAgreedForms(t *testing.T) {
	pub := make([]byte, 1216)
	spki := []byte("spki")
	spkiSum := sha256.Sum256(spki)
	want := sha512.Sum512(append(append(append([]byte{}, pub...), spkiSum[:]...), "privasys-registration-hpke-v1"...))
	if registrationBinding(pub, spki) != want {
		t.Fatal("registration binding")
	}
	if preapprovalBinding(pub) != sha512.Sum512(append(append([]byte{}, pub...), "privasys-preapproval-hpke-v1"...)) {
		t.Fatal("redeem binding")
	}
	if registrationBinding(pub, []byte("other")) == want {
		t.Fatal("the callback key does not change the binding")
	}
}

// The callback listener serves TLS 1.3 only, with the certificate whose key
// is in the quote: the control plane pins exactly that SPKI.
func TestTheCallbackListenerIsTLS13WithThePinnedKey(t *testing.T) {
	cert, spki, err := newCallbackCert("m1")
	if err != nil {
		t.Fatal(err)
	}
	leaf, _ := x509.ParseCertificate(cert.Certificate[0])
	got, _ := x509.MarshalPKIXPublicKey(leaf.PublicKey)
	if string(got) != string(spki) {
		t.Fatal("the certificate's key is not the SPKI bound in the quote")
	}
	tcp, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ln := tls.NewListener(tcp, &tls.Config{MinVersion: tls.VersionTLS13, Certificates: []tls.Certificate{cert}})
	srv := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(204) })}
	go srv.Serve(ln)
	defer srv.Close()

	// A TLS 1.2 client is refused.
	if c, err := tls.Dial("tcp", tcp.Addr().String(), &tls.Config{InsecureSkipVerify: true, MaxVersion: tls.VersionTLS12}); err == nil {
		c.Close()
		t.Fatal("a TLS 1.2 client was accepted")
	}
	// A client that pins the SPKI (as the control plane does) connects.
	c, err := tls.Dial("tcp", tcp.Addr().String(), &tls.Config{
		InsecureSkipVerify: true,
		VerifyPeerCertificate: func(raw [][]byte, _ [][]*x509.Certificate) error {
			l, err := x509.ParseCertificate(raw[0])
			if err != nil {
				return err
			}
			p, _ := x509.MarshalPKIXPublicKey(l.PublicKey)
			if string(p) != string(spki) {
				t.Error("pinned key mismatch")
			}
			return nil
		},
	})
	if err != nil {
		t.Fatalf("pinned TLS 1.3 dial: %v", err)
	}
	if c.ConnectionState().Version != tls.VersionTLS13 {
		t.Fatal("not TLS 1.3")
	}
	c.Close()
}
