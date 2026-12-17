// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0.

package sessionrelay

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/fxamacker/cbor/v2"
)

// EncAuthEnvelope is the on-wire JSON form of a wallet-issued
// silent-rebind voucher. Mirrors the shape stored in the IdP's
// `sessions.encauth_blob` column.
type EncAuthEnvelope struct {
	V       uint8  `json:"v"`
	Payload string `json:"payload"` // base64url(canonical CBOR)
	HwSig   string `json:"hw_sig"`  // base64url(64 B R||S)
	IdpSig  string `json:"idp_sig"` // base64url(64 B R||S)
	// Bind is privasys.id's encauth-bind statement for this use of the
	// voucher (bind.go): checked when present, and the only source of the
	// session's client and page origin.
	Bind string `json:"bind,omitempty"`
}

// EncAuthPayload is the decoded payload. Field tags match the
// canonical CBOR encoding emitted by the wallet and the IdP (integer
// keys 1..10 in ascending order).
type EncAuthPayload struct {
	V   uint64 `cbor:"1,keyasint"`
	Sub string `cbor:"2,keyasint"`
	SID string `cbor:"3,keyasint"`
	// WorkloadDigest is CBOR key 4, named `app_id` in the wire format
	// (crypto-contract §8.1) and `workloadDigestHash` in the wallet. It is NOT the
	// static OID 3.6 app-id; it is SHA-256 over the workload measurement
	// OIDs (3.1/3.2/3.3/3.4), so it moves with the OID 3.2 code hash.
	WorkloadDigest []byte `cbor:"4,keyasint"`
	EncMeas        []byte `cbor:"5,keyasint"`
	EncPub         []byte `cbor:"6,keyasint"`
	QuoteHash      []byte `cbor:"7,keyasint"`
	NotBefore      uint64 `cbor:"8,keyasint"`
	NotAfter       uint64 `cbor:"9,keyasint"`
	HwPub          []byte `cbor:"10,keyasint"`

	// ClientID and Origin come from the verified encauth-bind statement,
	// never from the voucher's CBOR: the client that opened the session
	// and the page origin privasys.id checked. Empty without a statement.
	ClientID string `cbor:"-"`
	Origin   string `cbor:"-"`
}

// VerifyContext carries the per-bootstrap inputs the verifier checks a
// voucher against, so a new binding (the app id) needs no new parameter.
type VerifyContext struct {
	// EncStaticPub is the SEC1 uncompressed bytes of the enclave's
	// identity key; payload.EncPub must equal it byte for byte. This is
	// the instance pin and (with a stable, vault-backed key) the
	// platform-measurement rotation signal — see enc-pub-plan.md.
	EncStaticPub []byte

	// QuoteDigest + HasQuoteDigest control the optional quote_hash
	// binding: when armed, the voucher's quote_hash must byte-equal the
	// wallet attestation digest (crypto-contract §4.1 — SHA-256 over the
	// canonical attestation field list, NOT a hash of the RA-TLS leaf).
	QuoteDigest    [32]byte
	HasQuoteDigest bool

	// ExpectedWorkloadDigests arms the per-app workload-measurement binding
	// (Sc 1) when it is not empty: the voucher's field 4 must byte-equal one
	// of them (WorkloadDigests) for the app this bootstrap is routed to.
	//
	// NOTE ON NAMING: the wire field is unfortunately named `app_id`
	// (crypto-contract §8.1; wallet `workloadDigestHash`), but it is NOT the
	// static OID 3.6 app-id (`apps.id`, which never changes on an
	// upgrade). It is SHA-256 over the *workload measurement* OIDs —
	// 3.1 config-merkle, 3.2 code hash, 3.3 image-ref, 3.4 key-source —
	// so it moves when the code (OID 3.2) or config changes. That move
	// is exactly the wake we want: a mismatch means the app code/config
	// changed since the voucher was issued, so the manager rejects the
	// voucher, the SDK falls back to a fresh ceremony, and the user
	// re-approves. The check is performed by the trusted, attested
	// manager — never by the app container — so the gated app cannot
	// subvert it.
	ExpectedWorkloadDigests [][32]byte

	// SDKPub is the raw session key the bootstrap carries (the statement's
	// spk is its SHA-256).
	SDKPub []byte

	// Now is the reference time for the not_before/not_after window.
	Now time.Time
}

// EncAuthVerifier validates a voucher and decides whether to accept
// the silent rebind. Implementations are responsible for fetching and
// caching the IdP JWKS.
type EncAuthVerifier interface {
	// Verify returns the decoded payload if the envelope is valid for
	// this enclave under vc.
	Verify(env *EncAuthEnvelope, vc VerifyContext) (*EncAuthPayload, error)
}

// Sentinel rejection causes with a distinct client-facing meaning. Wrapped
// (errors.Is) so RejectReason can classify without string matching.
var (
	// ErrEncPubMismatch: the voucher pins a different identity key — the
	// platform measurement rotated (enc_pub is vault-backed and stable
	// across same-measurement restarts, crypto-contract §8.7).
	ErrEncPubMismatch = errors.New("encauth: enc_pub does not match this enclave")
	// ErrWorkloadDigestMismatch: the routed app's code/config changed
	// (workload OIDs 3.1–3.4 moved) since the voucher was issued.
	ErrWorkloadDigestMismatch = errors.New("encauth: workload digest does not match this app (code/config changed)")
	// ErrQuoteDigestMismatch: the enclave's own attestation digest moved.
	ErrQuoteDigestMismatch = errors.New("encauth: quote_hash does not match expected attestation digest")
	// ErrNotYetValid / ErrExpired: outside the voucher validity window.
	ErrNotYetValid = errors.New("encauth: not yet valid")
	ErrExpired     = errors.New("encauth: expired")
)

// Stable, machine-readable rejection reasons for the `X-Privasys-Reason`
// header and the bootstrap response's `encauth_reject` field. The browser
// SDK branches on these (values are wire contract — crypto-contract §8.4):
//
//   - enc-changed:      platform identity/measurement changed → wallet must
//     re-verify the enclave.
//   - workload-changed: the app's code or configuration changed → wallet
//     must re-verify the app.
//   - voucher-expired:  validity window elapsed → fresh ceremony, nothing
//     changed on the enclave side.
//   - voucher-invalid:  malformed or bad signature (also the catch-all).
const (
	RejectEncChanged      = "enc-changed"
	RejectWorkloadChanged = "workload-changed"
	RejectVoucherExpired  = "voucher-expired"
	RejectVoucherInvalid  = "voucher-invalid"
)

// RejectReason maps a Verify error to its stable client-facing reason.
func RejectReason(err error) string {
	switch {
	case errors.Is(err, ErrEncPubMismatch), errors.Is(err, ErrQuoteDigestMismatch):
		return RejectEncChanged
	case errors.Is(err, ErrWorkloadDigestMismatch):
		return RejectWorkloadChanged
	case errors.Is(err, ErrNotYetValid), errors.Is(err, ErrExpired), errors.Is(err, ErrBindExpired):
		return RejectVoucherExpired
	default:
		return RejectVoucherInvalid
	}
}

// JWKSResolver fetches the IdP's signing key by kid. Implementations
// SHOULD cache results.
type JWKSResolver interface {
	// PublicKey returns the P-256 public key matching kid. When kid
	// is empty, may return any current signing key.
	PublicKey(ctx context.Context, kid string) (*ecdsa.PublicKey, error)
}

// DefaultEncAuthVerifier is the canonical EncAuth verifier. It reads
// the IdP signing key from the supplied resolver (kid is currently
// not embedded in the envelope; callers should expose at least one
// signing key per IdP issuer).
type DefaultEncAuthVerifier struct {
	Resolver JWKSResolver
	// Issuer is privasys.id's issuer URL as this runtime is configured with
	// it: a statement's iss must equal it. Without it, a statement is
	// refused.
	Issuer string
}

// Verify implements EncAuthVerifier.
func (v *DefaultEncAuthVerifier) Verify(env *EncAuthEnvelope, vc VerifyContext) (*EncAuthPayload, error) {
	if env == nil {
		return nil, errors.New("encauth: nil envelope")
	}
	if env.V != 1 {
		return nil, fmt.Errorf("encauth: unsupported version %d", env.V)
	}
	payloadBytes, err := base64.RawURLEncoding.DecodeString(env.Payload)
	if err != nil {
		return nil, fmt.Errorf("encauth: payload b64: %w", err)
	}
	hwSig, err := base64.RawURLEncoding.DecodeString(env.HwSig)
	if err != nil {
		return nil, fmt.Errorf("encauth: hw_sig b64: %w", err)
	}
	idpSig, err := base64.RawURLEncoding.DecodeString(env.IdpSig)
	if err != nil {
		return nil, fmt.Errorf("encauth: idp_sig b64: %w", err)
	}

	var payload EncAuthPayload
	if err := cbor.Unmarshal(payloadBytes, &payload); err != nil {
		return nil, fmt.Errorf("encauth: payload cbor: %w", err)
	}

	// idp_sig must verify against the IdP's signing key, computed
	// over (payload || hw_sig). This MUST be checked before any
	// payload-derived value is trusted.
	if v.Resolver == nil {
		return nil, errors.New("encauth: no JWKS resolver configured")
	}
	idpPub, err := v.Resolver.PublicKey(context.Background(), "")
	if err != nil {
		return nil, fmt.Errorf("encauth: jwks: %w", err)
	}
	idpInput := make([]byte, 0, len(payloadBytes)+len(hwSig))
	idpInput = append(idpInput, payloadBytes...)
	idpInput = append(idpInput, hwSig...)
	if err := verifyES256Raw(idpPub, idpSig, idpInput); err != nil {
		return nil, fmt.Errorf("encauth: idp_sig: %w", err)
	}

	// hw_sig must verify against the hardware key embedded in the
	// payload. This proves the wallet co-signed the same payload the
	// IdP attested to.
	if len(payload.HwPub) != 65 || payload.HwPub[0] != 0x04 {
		return nil, errors.New("encauth: hw_pub must be P-256 SEC1 uncompressed")
	}
	hwPub, err := sec1ToP256(payload.HwPub)
	if err != nil {
		return nil, fmt.Errorf("encauth: hw_pub: %w", err)
	}
	if err := verifyES256Raw(hwPub, hwSig, payloadBytes); err != nil {
		return nil, fmt.Errorf("encauth: hw_sig: %w", err)
	}

	// enc_pub must match this enclave's identity key byte-for-byte.
	if !bytes.Equal(payload.EncPub, vc.EncStaticPub) {
		return nil, ErrEncPubMismatch
	}

	// Optional per-app workload-measurement binding (Sc 1,
	// enc-pub-plan.md). When armed, the voucher's field 4 (the workload
	// digest — see VerifyContext, NOT the static OID 3.6 app-id) must
	// match the app this bootstrap is routed to; a mismatch means the app
	// code/config changed (OID 3.2 moved) and the user must re-approve.
	if len(vc.ExpectedWorkloadDigests) > 0 && !slices.ContainsFunc(vc.ExpectedWorkloadDigests,
		func(d [32]byte) bool { return bytes.Equal(payload.WorkloadDigest, d[:]) }) {
		return nil, ErrWorkloadDigestMismatch
	}

	// Optional attestation-digest binding (crypto-contract §4.1).
	if vc.HasQuoteDigest && !bytes.Equal(payload.QuoteHash, vc.QuoteDigest[:]) {
		return nil, ErrQuoteDigestMismatch
	}

	// Time window.
	nowSec := uint64(vc.Now.Unix())
	if nowSec+30 < payload.NotBefore { // 30s skew
		return nil, ErrNotYetValid
	}
	if nowSec >= payload.NotAfter {
		return nil, ErrExpired
	}
	if payload.SID == "" {
		return nil, errors.New("encauth: empty sid")
	}
	// The statement, when present, must hold for this voucher and this
	// bootstrap's key; one that fails refuses the voucher.
	if env.Bind != "" {
		site, err := verifyBind(v.Resolver, v.Issuer, env.Bind, payloadBytes, payload.SID, vc.SDKPub, vc.Now)
		if err != nil {
			return nil, err
		}
		payload.ClientID, payload.Origin = site.ClientID, site.Origin
	}
	return &payload, nil
}

// HTTPJWKSResolver is a simple OIDC discovery + JWKS fetcher with a
// time-based cache. Suitable for the enclave's outbound IdP fetches.
type HTTPJWKSResolver struct {
	Issuer string        // e.g. "https://privasys.id"
	TTL    time.Duration // cache TTL; default 5 min
	Client *http.Client  // optional; uses http.DefaultClient when nil

	mu        sync.Mutex
	keys      map[string]*ecdsa.PublicKey // kid -> key
	any       *ecdsa.PublicKey            // fallback when caller passes empty kid
	fetchedAt time.Time
}

// PublicKey implements JWKSResolver.
func (r *HTTPJWKSResolver) PublicKey(ctx context.Context, kid string) (*ecdsa.PublicKey, error) {
	r.mu.Lock()
	ttl := r.TTL
	if ttl == 0 {
		ttl = 5 * time.Minute
	}
	if r.fetchedAt.IsZero() || time.Since(r.fetchedAt) > ttl {
		if err := r.refreshLocked(ctx); err != nil {
			r.mu.Unlock()
			return nil, err
		}
	}
	if kid == "" {
		k := r.any
		r.mu.Unlock()
		if k == nil {
			return nil, errors.New("jwks: no signing key")
		}
		return k, nil
	}
	k, ok := r.keys[kid]
	r.mu.Unlock()
	if !ok {
		return nil, fmt.Errorf("jwks: kid %q not found", kid)
	}
	return k, nil
}

func (r *HTTPJWKSResolver) refreshLocked(ctx context.Context) error {
	client := r.Client
	if client == nil {
		client = http.DefaultClient
	}
	disc := strings.TrimRight(r.Issuer, "/") + "/.well-known/openid-configuration"
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, disc, nil)
	if err != nil {
		return err
	}
	resp, err := client.Do(req)
	if err != nil {
		return fmt.Errorf("jwks discovery: %w", err)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	resp.Body.Close()
	if err != nil {
		return err
	}
	var d struct {
		JwksURI string `json:"jwks_uri"`
	}
	if err := json.Unmarshal(body, &d); err != nil {
		return fmt.Errorf("jwks discovery parse: %w", err)
	}
	if d.JwksURI == "" {
		return errors.New("jwks discovery: no jwks_uri")
	}

	req2, err := http.NewRequestWithContext(ctx, http.MethodGet, d.JwksURI, nil)
	if err != nil {
		return err
	}
	resp2, err := client.Do(req2)
	if err != nil {
		return fmt.Errorf("jwks fetch: %w", err)
	}
	body2, err := io.ReadAll(io.LimitReader(resp2.Body, 1<<20))
	resp2.Body.Close()
	if err != nil {
		return err
	}
	var jwks struct {
		Keys []struct {
			Kty, Crv, X, Y, Kid string
		} `json:"keys"`
	}
	if err := json.Unmarshal(body2, &jwks); err != nil {
		return fmt.Errorf("jwks parse: %w", err)
	}
	keys := make(map[string]*ecdsa.PublicKey, len(jwks.Keys))
	var anyKey *ecdsa.PublicKey
	for _, k := range jwks.Keys {
		if k.Kty != "EC" || k.Crv != "P-256" {
			continue
		}
		xb, err := base64.RawURLEncoding.DecodeString(k.X)
		if err != nil {
			continue
		}
		yb, err := base64.RawURLEncoding.DecodeString(k.Y)
		if err != nil {
			continue
		}
		pub := &ecdsa.PublicKey{
			Curve: elliptic.P256(),
			X:     new(big.Int).SetBytes(xb),
			Y:     new(big.Int).SetBytes(yb),
		}
		if !pub.Curve.IsOnCurve(pub.X, pub.Y) {
			continue
		}
		keys[k.Kid] = pub
		if anyKey == nil {
			anyKey = pub
		}
	}
	r.keys = keys
	r.any = anyKey
	r.fetchedAt = time.Now()
	return nil
}

// encAuthSID extracts the sid from an envelope with a cheap decode and
// NO signature verification. Only safe for non-authoritative uses such
// as rate-limit bucketing — never trust the result for authorisation.
func encAuthSID(env *EncAuthEnvelope) string {
	if env == nil {
		return ""
	}
	payloadBytes, err := base64.RawURLEncoding.DecodeString(env.Payload)
	if err != nil {
		return ""
	}
	var payload EncAuthPayload
	if err := cbor.Unmarshal(payloadBytes, &payload); err != nil {
		return ""
	}
	return payload.SID
}

// --- helpers ---------------------------------------------------------

func sec1ToP256(sec1 []byte) (*ecdsa.PublicKey, error) {
	if len(sec1) != 65 || sec1[0] != 0x04 {
		return nil, errors.New("sec1: must be 65 bytes uncompressed")
	}
	x := new(big.Int).SetBytes(sec1[1:33])
	y := new(big.Int).SetBytes(sec1[33:65])
	curve := elliptic.P256()
	if !curve.IsOnCurve(x, y) {
		return nil, errors.New("sec1: point not on curve")
	}
	return &ecdsa.PublicKey{Curve: curve, X: x, Y: y}, nil
}

func verifyES256Raw(pub *ecdsa.PublicKey, sig, msg []byte) error {
	if len(sig) != 64 {
		return errors.New("sig must be 64 bytes (R||S)")
	}
	r := new(big.Int).SetBytes(sig[:32])
	s := new(big.Int).SetBytes(sig[32:])
	digest := sha256.Sum256(msg)
	if !ecdsa.Verify(pub, digest[:], r, s) {
		return errors.New("verify failed")
	}
	return nil
}
