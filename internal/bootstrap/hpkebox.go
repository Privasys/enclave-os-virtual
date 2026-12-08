package bootstrap

// The payloads the control plane seals to an enclave at registration and at
// pre-approval redeem: HPKE (RFC 9180) base mode with the hybrid
// post-quantum KEM ML-KEM-768 + X25519 (X-Wing), HKDF-SHA256 and
// AES-256-GCM, all from Go's crypto/hpke. The platform chose that suite on
// 2026-12-08, and the wire was agreed with the control plane (Portal):
//
//   - the enclave makes one key pair per boot and sends its public key as
//     "hpke_pub" (never beside the old "epk": there is nothing to downgrade
//     to);
//   - the TDX quote binds it, under a label that names the scheme, so a quote
//     over the old X25519 box key can never stand for an HPKE key:
//     registration binds SHA-512(hpke_pub || SHA-256(callback SPKI) ||
//     "privasys-registration-hpke-v1"), redeem binds SHA-512(hpke_pub ||
//     "privasys-preapproval-hpke-v1");
//   - HPKE info is the label, the associated data the enclave's name as it
//     sent it, and the answer is "sealed_hpke": {"enc", "ct"}, base64.
//
// The registration callback is HTTPS, TLS 1.3 only, with a certificate made
// for this boot whose SubjectPublicKeyInfo is in the quote: the control plane
// pins exactly that key (no CA), so the callback reaches this enclave and no
// one else.

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/hpke"
	"crypto/rand"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"errors"
	"fmt"
	"math/big"
	"time"
)

const (
	registrationHPKELabel = "privasys-registration-hpke-v1"
	preapprovalHPKELabel  = "privasys-preapproval-hpke-v1"
)

// sealedHPKE is a payload sealed to the enclave's HPKE key.
type sealedHPKE struct {
	Enc string `json:"enc"`
	Ct  string `json:"ct"`
}

// newHPKEKey makes this boot's HPKE key pair and returns its serialised
// public key (1216 bytes for X-Wing).
func newHPKEKey() (hpke.PrivateKey, []byte, error) {
	priv, err := hpke.MLKEM768X25519().GenerateKey()
	if err != nil {
		return nil, nil, err
	}
	return priv, priv.PublicKey().Bytes(), nil
}

// registrationBinding is the report data of a registration quote.
func registrationBinding(hpkePub, callbackSPKI []byte) [64]byte {
	spkiSum := sha256.Sum256(callbackSPKI)
	in := append(append(append([]byte{}, hpkePub...), spkiSum[:]...), registrationHPKELabel...)
	return sha512.Sum512(in)
}

// preapprovalBinding is the report data of a redeem quote.
func preapprovalBinding(hpkePub []byte) [64]byte {
	return sha512.Sum512(append(append([]byte{}, hpkePub...), preapprovalHPKELabel...))
}

// openHPKE opens a payload sealed to priv under label, with the enclave's
// name as the associated data.
func openHPKE(priv hpke.PrivateKey, label, name string, s *sealedHPKE) ([]byte, error) {
	if s == nil || s.Enc == "" || s.Ct == "" {
		return nil, errors.New("no sealed_hpke payload")
	}
	enc, err := base64.StdEncoding.DecodeString(s.Enc)
	if err != nil {
		return nil, fmt.Errorf("sealed_hpke.enc is not base64: %w", err)
	}
	ct, err := base64.StdEncoding.DecodeString(s.Ct)
	if err != nil {
		return nil, fmt.Errorf("sealed_hpke.ct is not base64: %w", err)
	}
	r, err := hpke.NewRecipient(enc, priv, hpke.HKDFSHA256(), hpke.AES256GCM(), []byte(label))
	if err != nil {
		return nil, fmt.Errorf("sealed_hpke: %w", err)
	}
	plain, err := r.Open([]byte(name), ct)
	if err != nil {
		return nil, errors.New("sealed_hpke does not open with this boot's key")
	}
	return plain, nil
}

// newCallbackCert makes the certificate of this boot's registration callback
// listener and returns it with its SubjectPublicKeyInfo (DER). Self-signed:
// the control plane pins the key from the quote, not a CA.
func newCallbackCert(name string) (tls.Certificate, []byte, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return tls.Certificate{}, nil, err
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 127))
	if err != nil {
		return tls.Certificate{}, nil, err
	}
	now := time.Now()
	tmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject:      pkix.Name{CommonName: name + " registration callback"},
		NotBefore:    now.Add(-time.Hour),
		NotAfter:     now.Add(365 * 24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		return tls.Certificate{}, nil, err
	}
	spki, err := x509.MarshalPKIXPublicKey(&key.PublicKey)
	if err != nil {
		return tls.Certificate{}, nil, err
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}, spki, nil
}
