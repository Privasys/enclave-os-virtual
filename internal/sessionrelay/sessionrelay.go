// Package sessionrelay provides a middleware that lets browser-based SDKs
// reach this enclave through the gateway's terminate-mode path while
// preserving end-to-end confidentiality.
//
// The gateway terminates the public Let's Encrypt TLS leg and reverse-proxies
// plain HTTP into the enclave. This middleware then handles two flows:
//
//  1. Session init: POST /privasys/session/init carrying the SDK's ephemeral
//     P-256 public key. The enclave generates its own ephemeral P-256 key,
//     derives a 256-bit AES-GCM key via HKDF-SHA256 (salt = session_id,
//     info = "privasys-session/v1"), stores the session, and returns
//     {session_id, enc_pub, expires_at}.
//
//  2. Sealed traffic: any other request whose Content-Type is
//     application/privasys-sealed+cbor and which carries
//     Authorization: PrivasysSession <session_id>. The middleware looks up
//     the session, decrypts the body with AAD = method:path:session_id and
//     a deterministic nonce, calls the wrapped handler with the decrypted
//     body, then encrypts the response with the s2c counter.
//
// Sessions are kept in memory; suitable for stateless enclave apps because
// all session state is short-lived (~1h) and reconstructable by the SDK.
package sessionrelay

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/Privasys/enclave-os-virtual/internal/edge"
	"github.com/Privasys/enclave-os-virtual/internal/trustedtime"
)

const (
	sealedContentType       = "application/privasys-sealed+cbor"
	sealedStreamContentType = "application/privasys-sealed-stream+cbor"
	authScheme              = "PrivasysSession"
	// TransportHeader tells the app which leg a request arrived on; only the
	// runtime sets it, and every inbound value is stripped. This middleware
	// stamps "sealed" on the inner request it unsealed; the manager stamps
	// the other legs (manager/surfaces.go).
	TransportHeader = "X-Privasys-Transport"
	TransportSealed = "sealed"
	// sealedEnvelopeHeader carries the sealed request envelope
	// (base64url, no padding) for methods that cannot have a request body
	// in browser fetch (GET/HEAD). The AAD is unchanged (outer
	// method:URI:session), so the envelope stays bound to the real method.
	sealedEnvelopeHeader = "X-Privasys-Sealed"
	hkdfInfo             = "privasys-session/v1"
	dirInfoC2S           = "privasys-dir/c2s"
	dirInfoS2C           = "privasys-dir/s2c"
	// Sealed WebSocket streams share the session AEAD key but derive
	// PER-STREAM per-direction nonce prefixes: the stream's hex id is
	// folded into these labels ("privasys-dir/ws-c2s/<streamHex>", see
	// Session.wsStreamPrefixes), so many concurrent streams on one session
	// never collide with each other or with the HTTP request/response
	// nonces (AES-GCM nonce reuse is fatal). Must match the SDK's DIR_WS_*
	// HKDF labels (auth/sdk enclave-session.ts).
	dirInfoWSC2S = "privasys-dir/ws-c2s"
	dirInfoWSS2C = "privasys-dir/ws-s2c"
	// sealedWSSubprotocol marks a sealed session-relay WebSocket. A browser
	// WebSocket cannot set an Authorization header, so the SDK advertises
	// [sealedWSSubprotocol, <sessionId>, <streamHex>] in
	// Sec-WebSocket-Protocol. The GATEWAY terminates such sockets and
	// relays their frames over the privasys-mux/1 leg (mux.go); one that
	// reaches the enclave directly is refused. Must match the SDK's
	// SEALED_WS_SUBPROTOCOL and the gateway's wsmux.
	sealedWSSubprotocol = "privasys.sealed.v1"
	// sealedWSMaxMessage bounds a single sealed WebSocket message, matching
	// the 16 MiB sealed-HTTP body cap.
	sealedWSMaxMessage = 16 * 1024 * 1024
	// defaultTTL is a sliding inactivity window: every successfully
	// authenticated sealed request extends the session by this much.
	// Aligned with the IdP's 15-minute access-token cadence; idle
	// sessions are GC'd and silently re-bootstrapped via EncAuth.
	defaultTTL = 15 * time.Minute
	initPath   = "/__privasys/session-bootstrap"

	// defaultMaxSessions caps live sessions per manager; gcInterval is how
	// often expired ones are swept. See Manager.admit.
	defaultMaxSessions = 50_000
	gcInterval         = 30 * time.Second

	// EncAuth rebind rate limit: at most rebindRateLimit voucher-backed
	// bootstrap attempts (accepted or rejected) per sid per window. A
	// misbehaving iframe re-bootstrapping in a tight loop burns CPU on
	// signature checks and could churn legitimate sessions; legitimate
	// silent rebinds happen at most a few times per hour.
	rebindRateLimit  = 6
	rebindRateWindow = time.Minute

	// The sid is read before the voucher's signatures are checked, so the
	// table is bounded in entries and in the size of each key. A real sid is
	// 43 characters. maxRebindEntries is swept at most every rebindSweepEvery.
	maxRebindSIDLen  = 128
	maxRebindEntries = 10_000
	rebindSweepEvery = time.Second
)

// Manager owns active sessions. Safe for concurrent use.
type Manager struct {
	mu       sync.RWMutex
	sessions map[string]*Session
	ttl      time.Duration
	now      func() time.Time

	// maxSessions caps the live session table; lastGC is the last sweep of
	// expired sessions. See admit.
	maxSessions int
	lastGC      time.Time

	// Per-app session-relay identity keys (enc_pub), keyed by hostKey(Host).
	// Each app fronted by the manager gets its OWN enc_pub — vault-backed
	// (installed via SetEncStaticKeyForHost from the app's non-promotable,
	// measurement-pinned vault key) or, for a host with no vault key yet,
	// a lazily generated ephemeral key. Per-app (not one shared key) so
	// enc_pub is deterministic and stable per app across restarts and is
	// unaffected by other apps churning on the same enclave
	// (enc-pub-plan.md, Sc 2).
	encKeys map[string]*ecdh.PrivateKey

	// knownHost reports whether a Host is served by this manager. The Host
	// is client-supplied and bootstrap needs no credential, so a key is only
	// generated for a known one: encKeys stays bounded by the apps loaded
	// here. Set via SetKnownHost; nil accepts every Host.
	knownHost func(host string) bool

	// Optional EncAuth verifier. When non-nil, handleInit accepts an
	// `encauth` field in the request body and uses it to short-circuit
	// the FIDO2 ceremony (silent rebind). Returns the canonical
	// payload on success, or an error to fall through to FIDO2.
	encAuthVerifier EncAuthVerifier

	// Optional expected quote digest used to bind EncAuth vouchers to
	// this enclave's attestation. This is the WALLET attestation digest
	// (crypto-contract §4.1: SHA-256 over the canonical attestation
	// field list) — NOT a hash of the RA-TLS leaf certificate. Set by
	// the host via SetExpectedQuoteDigest, computed over the host's own
	// attestation OID values. When zero, the voucher's quote_hash field
	// is not enforced and instance pinning rests on enc_pub equality
	// (sound: the identity key is regenerated on every restart).
	expectedQuoteDigest    [32]byte
	hasExpectedQuoteDigest bool

	// Per-app expected workload digest (Sc 1, enc-pub-plan.md), keyed by
	// the container Host the bootstrap is routed to. When an entry exists
	// for the request Host, the EncAuth voucher's field 4 (the workload
	// digest — named `app_id` in the wire format but NOT the static OID
	// 3.6 app-id; see EncAuthPayload.WorkloadDigest) must match it, so an
	// app code/config change (OID 3.2 moves) wakes the user. Hosts with no
	// entry are not workload-checked (back-compat: instance pinning still
	// rests on enc_pub equality).
	expectedWorkloadDigest map[string][][32]byte

	// Fixed-window EncAuth rebind counters keyed by voucher sid. rebindSwept
	// is the last sweep of expired windows.
	rebinds     map[string]*rebindWindow
	rebindSwept time.Time

	// Optional predicate: when it returns true for a non-sealed request,
	// the middleware refuses it with 403 sealed-transport-required
	// instead of passing it through. Used to enforce "no plaintext app
	// bodies on an intermediary-terminated leg" (the gateway marks that
	// leg with X-Privasys-Edge: terminate). Set via SetRequireSealed.
	requireSealed func(*http.Request) bool

	// wsUpstream resolves a request Host to the plaintext app-container
	// endpoint ("host:port") sealed WebSocket streams are relayed to. Set
	// via SetWSUpstream; nil disables the mux (501).
	wsUpstream func(host string) (string, bool)
	// muxConns counts live mux connections; maxMuxConns caps them (0 means
	// defaultMaxMuxConns). Guarded by mu.
	muxConns    int
	maxMuxConns int

	// ended holds what expired sessions accepted, for a resend that names one
	// (resend.go). Guarded by mu.
	ended endedSessions

	// inner reaches the middleware's inner handler for sealed WebSockets.
	// Set by Middleware.
	inner *innerServer
}

type rebindWindow struct {
	start time.Time
	count int
}

// Session holds derived keys and counters for a single SDK ↔ enclave pairing.
type Session struct {
	ID        string
	Aead      cipher.AEAD
	C2SPrefix [4]byte
	S2CPrefix [4]byte
	// IKM/Salt are the HKDF inputs (ECDH shared secret, session-id bytes)
	// retained so WebSocket streams can derive PER-STREAM nonce prefixes on
	// demand (wsStreamPrefixes): a session runs many concurrent streams and
	// each needs an independent keystream, so the prefixes cannot be
	// derived up front.
	IKM    []byte
	Salt   []byte
	S2CCtr uint64
	// window is the request counters accepted so far, allocated with the
	// first. Guarded by Manager.mu.
	window    *counterWindow
	ExpiresAt time.Time
	// created is when the session was made (resend.go).
	created time.Time
	// Sub is the wallet-authenticated subject when the session was
	// bootstrapped from an EncAuth voucher (silent rebind / cold resume).
	// Empty for FIDO2-ceremony bootstraps (the enclave never learns the
	// sub on that path). Forwarded to the inner handler as the
	// X-Privasys-Sub header so apps behind the relay can attribute
	// requests without a bearer ever crossing the gateway leg.
	Sub string
	// ClientID and Origin are the client and the page origin that opened the
	// session, from a verified encauth-bind statement only (bind.go). Sent
	// to the app as X-Privasys-Client and X-Privasys-Origin on every leg;
	// empty, and the headers absent, for a session without a statement.
	ClientID string
	Origin   string
	// Host is the app host (hostKey) the session was bootstrapped on, with
	// that host's identity key. Every use (a sealed request, a mux stream
	// OPEN, a rebind) must name the same host: the gateway carries the
	// routing host outside the seal, and without this check it could hand a
	// user's sealed traffic for one app, with that user's Sub, to another
	// app on the same enclave.
	Host string
	// v2 is set when the session can speak wire version 2 (servev2.go).
	v2 *v2Session
	// wire is the version of the first envelope the session opened; the other
	// one is refused from then on. Guarded by Manager.mu.
	wire uint64
	// liveStreams counts the session's open mux streams
	// (muxMaxStreamsPerSession). Guarded by Manager.mu.
	liveStreams int
	// usedStreams holds every stream id the session has ever opened: an id is
	// used once, because a stream's keys and nonces depend on it and its
	// counters start at 0. Bounded by muxMaxStreamsPerSessionLifetime. Guarded
	// by Manager.mu.
	usedStreams map[uint64]struct{}
}

// sameHost reports whether host is the session's bootstrap host.
func (s *Session) sameHost(host string) bool {
	return s.Host != "" && s.Host == hostKey(host)
}

// NewManager creates a session manager. The enclave identity key is
// generated lazily on the first bootstrap (or via
// EnsureEncStaticKey() at startup) so existing tests that don't drive
// the bootstrap path keep working without ECDH setup.
func NewManager() *Manager {
	return &Manager{
		sessions:               make(map[string]*Session),
		rebinds:                make(map[string]*rebindWindow),
		expectedWorkloadDigest: make(map[string][][32]byte),
		encKeys:                make(map[string]*ecdh.PrivateKey),
		ttl:                    defaultTTL,
		now:                    time.Now,
		maxSessions:            defaultMaxSessions,
	}
}

// errUnknownHost refuses a bootstrap for a Host this manager does not serve.
var errUnknownHost = errors.New("sessionrelay: unknown host")

// SetKnownHost installs the predicate deciding which Hosts may be given a
// lazily generated identity key. host is normalised (see hostKey).
func (m *Manager) SetKnownHost(f func(host string) bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.knownHost = f
}

// encKeyForHost returns the session-relay identity key for a Host,
// lazily generating an ephemeral one if no vault-backed key has been
// installed for it yet (SetEncStaticKeyForHost replaces it later). Each
// app's Host gets its own key. A Host with no key that knownHost does not
// recognise gets errUnknownHost and leaves no entry behind.
func (m *Manager) encKeyForHost(host string) (*ecdh.PrivateKey, []byte, error) {
	h := hostKey(host)
	m.mu.Lock()
	defer m.mu.Unlock()
	if k := m.encKeys[h]; k != nil {
		return k, k.PublicKey().Bytes(), nil
	}
	if m.knownHost != nil && !m.knownHost(h) {
		return nil, nil, errUnknownHost
	}
	k, err := ecdh.P256().GenerateKey(rand.Reader)
	if err != nil {
		return nil, nil, fmt.Errorf("ecdh keygen: %w", err)
	}
	m.encKeys[h] = k
	return k, k.PublicKey().Bytes(), nil
}

// EncStaticPubForHost returns the SEC1 uncompressed bytes of a Host's
// session-relay identity key, or nil if none has been generated/installed
// yet. The wallet binds these into EncAuth vouchers so silent rebinds for
// that app can pin the same key.
func (m *Manager) EncStaticPubForHost(host string) []byte {
	m.mu.RLock()
	defer m.mu.RUnlock()
	if k := m.encKeys[hostKey(host)]; k != nil {
		return append([]byte(nil), k.PublicKey().Bytes()...)
	}
	return nil
}

// SetEncAuthVerifier installs an EncAuth verifier. Pass nil to
// disable EncAuth (the enclave then always falls back to FIDO2).
func (m *Manager) SetEncAuthVerifier(v EncAuthVerifier) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.encAuthVerifier = v
}

// SetExpectedQuoteDigest arms the optional voucher quote_hash check.
// The digest MUST be the wallet attestation digest from
// crypto-contract §4.1 — SHA-256 over the canonical attestation field
// list, computed by the host from its own attestation OID values. It
// is NOT a hash of the RA-TLS leaf certificate; arming this with a
// leaf hash would reject every legitimate voucher.
func (m *Manager) SetExpectedQuoteDigest(h [32]byte) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.expectedQuoteDigest = h
	m.hasExpectedQuoteDigest = true
}

// SetExpectedWorkloadDigest arms the per-app workload-measurement
// binding (Sc 1, enc-pub-plan.md) for a container Host. The digest MUST
// equal the wallet's field-4 value (auth/wallet .../encauth.ts::workloadDigestHash
// — SHA-256 over the workload OID set: 3.1 config-merkle, 3.2 code hash,
// 3.3 image-ref, 3.4 key-source), computed by the manager from the OID
// values it stamps into the container leaf. This is NOT the static OID
// 3.6 app-id. When set, an EncAuth voucher for this Host whose workload
// digest differs is rejected, so an app code/config change wakes the
// user. A voucher may hold any of digests (WorkloadDigests). host is matched
// case-insensitively without a port (see hostKey).
func (m *Manager) SetExpectedWorkloadDigest(host string, digests ...[32]byte) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.expectedWorkloadDigest[hostKey(host)] = digests
}

// ClearExpectedWorkloadDigest disarms the per-app binding for a Host
// (e.g. when a container is unloaded).
func (m *Manager) ClearExpectedWorkloadDigest(host string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	delete(m.expectedWorkloadDigest, hostKey(host))
}

// SetEncStaticKeyForHost installs an externally-resolved identity key for
// an app's Host (Sc 2, enc-pub-plan.md): the Load path hands the manager
// the P-256 key it reconstructed from THAT app's non-promotable,
// measurement-pinned vault key, so the app's enc_pub is stable across
// same-measurement restarts and rotates only when the platform measurement
// changes. Replaces any lazily-generated ephemeral key for the Host.
func (m *Manager) SetEncStaticKeyForHost(host string, k *ecdh.PrivateKey) error {
	if k == nil {
		return errors.New("sessionrelay: nil identity key")
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	m.encKeys[hostKey(host)] = k
	return nil
}

// ClearEncStaticKeyForHost forgets a Host's identity key, vault-installed or
// ephemeral, when the app behind it goes (unload, or a load that failed after
// installing it). The next app on that Host gets its own key, never this one:
// sessions are sealed to it.
func (m *Manager) ClearEncStaticKeyForHost(host string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	delete(m.encKeys, hostKey(host))
}

// EncStaticKeyFromSeed deterministically rebuilds the P-256 identity key
// from 32 bytes of vault material (the private scalar stored at first
// boot), so the same vault secret yields the same enc_pub across
// restarts. seed must be a valid P-256 scalar (NewPrivateKey rejects
// out-of-range values).
func EncStaticKeyFromSeed(seed []byte) (*ecdh.PrivateKey, error) {
	if len(seed) != 32 {
		return nil, fmt.Errorf("sessionrelay: identity seed must be 32 bytes, got %d", len(seed))
	}
	return ecdh.P256().NewPrivateKey(seed)
}

// hostKey normalises a request Host for app_id lookup: lower-cased and
// without any :port suffix.
func hostKey(host string) string {
	h := strings.ToLower(strings.TrimSpace(host))
	if i := strings.LastIndexByte(h, ':'); i >= 0 {
		// Only strip when the tail is a port (no ']' after, i.e. not an
		// unbracketed IPv6 — Host headers bracket IPv6 literals).
		if !strings.Contains(h[i:], "]") {
			h = h[:i]
		}
	}
	return h
}

// SetTTL overrides the default session lifetime.
func (m *Manager) SetTTL(d time.Duration) { m.ttl = d }

// SetRequireSealed installs the predicate deciding which non-sealed
// requests must be refused (403) rather than passed through. The
// session-bootstrap endpoint is always exempt (it is JSON by design —
// silent rebind posts it from the browser through the gateway).
func (m *Manager) SetRequireSealed(f func(*http.Request) bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.requireSealed = f
}

// Middleware wraps next so that:
//   - POST /privasys/session/init handles handshake itself and never reaches next.
//   - sealed requests are decrypted before being passed to next, and the
//     response is re-encrypted before being written to the client.
//   - all other requests pass through unchanged (so the enclave's existing
//     splice-mode RA-TLS clients keep working).
func (m *Manager) Middleware(next http.Handler) http.Handler {
	m.inner = &innerServer{handler: next}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// X-Privasys-Sub is a relay-asserted identity: only this middleware
		// may set it (from an EncAuth-authenticated session). Strip any
		// inbound value on EVERY path — passthrough (RA-TLS direct clients
		// could otherwise spoof it) and sealed alike.
		edge.StripAsserted(r.Header)
		r.Header.Del(TransportHeader)
		if r.URL.Path == initPath && r.Method == http.MethodPost {
			m.handleInit(w, r)
			return
		}
		// Gateway-side mux leg (mux.go): a mux-capable gateway terminates
		// browser WebSockets itself and carries them as framed streams over
		// a few long-lived connections, so the enclave's transport footprint
		// stays bounded by the gateway pool instead of the client count.
		if isMuxUpgrade(r) {
			// The gateway dials the mux leg itself over RA-TLS, so a mux
			// upgrade on the terminate or direct leg is a client.
			if edge.Says(r.Header, "terminate", "direct") {
				http.Error(w, "mux upgrade not accepted on this leg", http.StatusForbidden)
				return
			}
			m.handleMux(w, r)
			return
		}
		// A sealed WebSocket (advertising the sealedWSSubprotocol) never
		// terminates at the enclave: the gateway owns the browser socket and
		// relays its frames over the mux above. One arriving here directly
		// (an old gateway, or a client bypassing the gateway) is refused —
		// there is no 1:1 path. A plain WS with no marker follows the normal
		// flow: refused on the terminate leg by requireSealed, passed
		// through to next (the app proxy) for RA-TLS-direct clients whose
		// TLS ends at the enclave.
		if isWebSocketUpgrade(r) && hasSealedWSSubprotocol(r) {
			http.Error(w, "sealed websockets are carried over the gateway mux", http.StatusUpgradeRequired)
			return
		}
		ct := r.Header.Get("Content-Type")
		if !strings.HasPrefix(ct, sealedContentType) {
			m.mu.RLock()
			requireSealed := m.requireSealed
			m.mu.RUnlock()
			if requireSealed != nil && requireSealed(r) {
				// Intermediary-terminated leg (gateway sets
				// X-Privasys-Edge: terminate) carrying a plaintext app
				// request. Refusing it keeps the "the gateway can never
				// see app data" invariant enforceable server-side; the
				// SDK reacts by (re)establishing a sealed session.
				// RA-TLS clients never hit this: their TLS terminates at
				// the enclave itself and carries no marker.
				http.Error(w, "sealed-transport-required", http.StatusForbidden)
				return
			}
			next.ServeHTTP(w, r)
			return
		}
		m.handleSealed(w, r, next)
	})
}

// initRequest is the body the SDK sends to /privasys/session/init.
type initRequest struct {
	SDKPub  string           `json:"sdk_pub"`           // base64url, SEC1 uncompressed P-256
	EncAuth *EncAuthEnvelope `json:"encauth,omitempty"` // optional silent-rebind voucher
}

// initResponse is what the enclave returns.
type initResponse struct {
	SessionID string `json:"session_id"`
	EncPub    string `json:"enc_pub"`
	ExpiresAt int64  `json:"expires_at"` // epoch seconds (crypto-contract §3)
	// Subject identifier when the session was bootstrapped from an
	// EncAuth voucher (silent rebind). Empty for FIDO2-bootstrapped
	// sessions.
	Sub string `json:"sub,omitempty"`
	// EncAuthReject is the stable reason a supplied EncAuth voucher was
	// refused (RejectReason: enc-changed / workload-changed /
	// voucher-expired / voucher-invalid); the bootstrap then fell through
	// to the anonymous bootstrap. In the body (not only the
	// X-Privasys-Reason header) because the gateway-terminate leg's CORS
	// does not expose custom headers to the browser SDK.
	EncAuthReject string `json:"encauth_reject,omitempty"`
	// Wire lists the wire versions the session can speak, sent only when it
	// can speak more than version 1, so only with an accepted voucher.
	Wire []int `json:"wire,omitempty"`
}

func (m *Manager) handleInit(w http.ResponseWriter, r *http.Request) {
	var req initRequest
	if err := json.NewDecoder(io.LimitReader(r.Body, 16*1024)).Decode(&req); err != nil {
		http.Error(w, "invalid init body", http.StatusBadRequest)
		return
	}
	sdkPubRaw, err := base64.RawURLEncoding.DecodeString(req.SDKPub)
	if err != nil || len(sdkPubRaw) != 65 || sdkPubRaw[0] != 0x04 {
		http.Error(w, "invalid sdk_pub", http.StatusBadRequest)
		return
	}

	curve := ecdh.P256()
	sdkPub, err := curve.NewPublicKey(sdkPubRaw)
	if err != nil {
		http.Error(w, "invalid sdk_pub: "+err.Error(), http.StatusBadRequest)
		return
	}

	// Per-app identity key: the bootstrap arrives at the app's Host, so the
	// enc_pub it derives K against (and that the voucher pins) is THIS app's
	// key — vault-backed once the app's Load installed it, else ephemeral.
	encPriv, encPubBytes, err := m.encKeyForHost(r.Host)
	if errors.Is(err, errUnknownHost) {
		http.Error(w, "unknown host", http.StatusNotFound)
		return
	}
	if err != nil {
		http.Error(w, "ecdh keygen: "+err.Error(), http.StatusInternalServerError)
		return
	}
	m.mu.RLock()
	verifier := m.encAuthVerifier
	hasQuoteDigest := m.hasExpectedQuoteDigest
	quoteDigest := m.expectedQuoteDigest
	expectedWorkloadDigests := m.expectedWorkloadDigest[hostKey(r.Host)]
	m.mu.RUnlock()

	shared, err := encPriv.ECDH(sdkPub)
	if err != nil {
		http.Error(w, "ecdh derive", http.StatusInternalServerError)
		return
	}

	var sub, rejectReason string
	var clientID, origin string // from a verified statement only
	var voucherPayload []byte // of the voucher that was accepted

	if req.EncAuth != nil && verifier != nil {
		// Rate-limit voucher-backed bootstraps per sid BEFORE the
		// signature checks: failed attempts are the abuse vector and
		// the sid is readable with a cheap decode (a forged sid only
		// rate-limits the forger's own bucket; signature verification
		// still gates acceptance).
		if sid := encAuthSID(req.EncAuth); sid != "" && !m.allowRebind(sid) {
			w.Header().Set("X-Privasys-EncAuth-Reject", "rate-limited")
			http.Error(w, "encauth rate-limited", http.StatusTooManyRequests)
			return
		}
		// The voucher's validity window is judged by trusted time, never the
		// host clock; without trusted time the voucher is refused and the
		// bootstrap falls through to the anonymous one like any other refusal.
		var payload *EncAuthPayload
		verifyAt, vErr := trustedtime.Now()
		if vErr == nil {
			payload, vErr = verifier.Verify(req.EncAuth, VerifyContext{
				EncStaticPub:            encPubBytes,
				QuoteDigest:             quoteDigest,
				HasQuoteDigest:          hasQuoteDigest,
				ExpectedWorkloadDigests: expectedWorkloadDigests,
				SDKPub:                  sdkPubRaw,
				Now:                     verifyAt,
			})
		}
		if vErr != nil {
			// Fall through to the anonymous bootstrap so the SDK can
			// retry with a fresh FIDO2 ceremony. Surface the raw error
			// via a diagnostics header, and the STABLE reason both as
			// X-Privasys-Reason and in the response body
			// (encauth_reject): the gateway-terminate leg owns CORS and
			// does not expose custom headers to the browser, so the
			// body field is what the SDK actually branches on.
			rejectReason = RejectReason(vErr)
			w.Header().Set("X-Privasys-EncAuth-Reject", vErr.Error())
			w.Header().Set("X-Privasys-Reason", rejectReason)
		} else {
			sub = payload.Sub
			clientID, origin = payload.ClientID, payload.Origin
			voucherPayload, _ = base64.RawURLEncoding.DecodeString(req.EncAuth.Payload) // Verify decoded it
			// Note: the enclave session_id stays random even when an
			// EncAuth voucher authenticates the bootstrap — it's a
			// transport handle, not an identity. The persistent
			// per-(user, app, device) `sid` lives in the IdP and the
			// JWT, and the SDK keeps using it to fetch fresh vouchers.
		}
	}

	// The session id is random on every bootstrap, voucher or not: a
	// transport handle, never reused.
	sessionIDRaw := make([]byte, 16)
	_, _ = rand.Read(sessionIDRaw) // never fails: crypto/rand panics instead
	sessionID := base64.RawURLEncoding.EncodeToString(sessionIDRaw)
	sess, err := buildSession(sessionID, sessionIDRaw, shared, m.ttl, m.now)
	if err != nil {
		http.Error(w, "session derive: "+err.Error(), http.StatusInternalServerError)
		return
	}
	sess.Sub = sub
	sess.ClientID, sess.Origin = clientID, origin
	sess.Host = hostKey(r.Host)
	if len(voucherPayload) > 0 {
		if err := sess.enableV2(sessionIDRaw, shared, voucherPayload); err != nil {
			http.Error(w, "session derive: "+err.Error(), http.StatusInternalServerError)
			return
		}
	}

	if !m.admit(sessionID, sess) {
		w.Header().Set("Retry-After", "30")
		http.Error(w, "too many sessions", http.StatusServiceUnavailable)
		return
	}

	resp := initResponse{
		SessionID:     sessionID,
		EncPub:        base64.RawURLEncoding.EncodeToString(encPubBytes),
		ExpiresAt:     sess.ExpiresAt.Unix(),
		Sub:           sub,
		EncAuthReject: rejectReason,
	}
	if sess.v2 != nil {
		resp.Wire = []int{1, wireV2}
	}
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	_ = json.NewEncoder(w).Encode(resp)
}

func buildSession(id string, salt, shared []byte, ttl time.Duration, now func() time.Time) (*Session, error) {
	aeadKey := hkdf(shared, salt, []byte(hkdfInfo), 32)
	c2s := hkdf(shared, salt, []byte(dirInfoC2S), 4)
	s2c := hkdf(shared, salt, []byte(dirInfoS2C), 4)
	block, err := aes.NewCipher(aeadKey)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	s := &Session{
		ID:        id,
		Aead:      gcm,
		IKM:       append([]byte(nil), shared...),
		Salt:      append([]byte(nil), salt...),
		ExpiresAt: now().Add(ttl),
		created:   now(),
	}
	copy(s.C2SPrefix[:], c2s)
	copy(s.S2CPrefix[:], s2c)
	return s, nil
}

// wsStreamPrefixes derives the per-stream WebSocket nonce prefixes for a
// mux stream. Folding the stream id into the HKDF info gives every stream
// its own keystream, so many streams can run concurrently on one session
// without nonce reuse (the v1 session-wide prefixes allow only one). The
// labels must match the SDK's v2 derivation (enclave-session.ts):
// "privasys-dir/ws-c2s/<streamHex>" and "privasys-dir/ws-s2c/<streamHex>".
func (s *Session) wsStreamPrefixes(streamHex string) (c2s, s2c [4]byte) {
	copy(c2s[:], hkdf(s.IKM, s.Salt, []byte(dirInfoWSC2S+"/"+streamHex), 4))
	copy(s2c[:], hkdf(s.IKM, s.Salt, []byte(dirInfoWSS2C+"/"+streamHex), 4))
	return c2s, s2c
}

func (m *Manager) handleSealed(w http.ResponseWriter, r *http.Request, next http.Handler) {
	sess, ok := m.lookup(r)
	// A session is bound to the host it was bootstrapped on: a request the
	// gateway routes to another host is refused before anything is
	// decrypted, with the same answer as an unknown session (no oracle).
	if !ok || !sess.sameHost(r.Host) {
		http.Error(w, "unknown or expired session", http.StatusUnauthorized)
		return
	}

	body, err := io.ReadAll(io.LimitReader(r.Body, 16*1024*1024))
	if err != nil {
		http.Error(w, "read sealed body", http.StatusBadRequest)
		return
	}
	// Browser fetch cannot attach a body to GET/HEAD, so for those methods
	// the SDK carries the (tiny — empty-plaintext) envelope in the
	// X-Privasys-Sealed header instead. The AAD below still binds the real
	// outer method and URI, so the envelope cannot be replayed onto a
	// different route or verb.
	if len(body) == 0 {
		if h := r.Header.Get(sealedEnvelopeHeader); h != "" {
			if body, err = base64.RawURLEncoding.DecodeString(h); err != nil {
				http.Error(w, "decode sealed header", http.StatusBadRequest)
				return
			}
		}
	}
	env, err := decodeSealed(body)
	if err != nil {
		http.Error(w, "decode sealed: "+err.Error(), http.StatusBadRequest)
		return
	}
	if env.V == wireV2 {
		m.serveV2(w, r, next, sess, body)
		return
	}
	ad := []byte(strings.ToUpper(r.Method) + ":" + r.URL.RequestURI() + ":" + sess.ID)
	nonce := makeNonce(sess.C2SPrefix[:], env.Ctr)
	pt, err := sess.Aead.Open(nil, nonce, env.Ct, ad)
	if err != nil {
		http.Error(w, "aead open", http.StatusUnauthorized)
		return
	}
	switch m.acceptRequest(sess, 1, env.Ctr, nil) {
	case requestAccepted:
	case requestNoSession:
		http.Error(w, "unknown or expired session", http.StatusUnauthorized)
		return
	case requestWrongWire:
		http.Error(w, "the session uses another wire version", http.StatusBadRequest)
		return
	default:
		// Never a 401: the SDK would send the request again, and the relay
		// cannot tell whether the first copy ran.
		http.Error(w, "replay", http.StatusConflict)
		return
	}

	// Replace request body with plaintext and call inner handler with a
	// streaming sealed writer. The writer decides at first Write/Flush
	// whether to use single-envelope or stream framing.
	r2 := r.Clone(r.Context())
	r2.Body = io.NopCloser(bytes.NewReader(pt))
	r2.ContentLength = int64(len(pt))
	r2.Header.Del("Content-Type")
	r2.Header.Del(sealedEnvelopeHeader)
	if len(pt) > 0 {
		// Default the inner content-type so JSON handlers don't have to
		// guess. The plaintext is already what the handler expects.
		r2.Header.Set("Content-Type", "application/json")
	}
	// Assert the wallet-authenticated identity toward the app. Only
	// EncAuth-vouched sessions carry a Sub (a FIDO2-ceremony bootstrap
	// leaves it empty — the enclave never learns the sub on that path);
	// the Middleware entry already stripped any spoofed inbound value.
	sess.assert(r2.Header)
	r2.Header.Set(TransportHeader, TransportSealed)

	sw := newSealedRespWriter(w, sess, ad, m)
	next.ServeHTTP(sw, r2)
	sw.finalize()
}

func (m *Manager) lookup(r *http.Request) (*Session, bool) {
	auth := r.Header.Get("Authorization")
	if !strings.HasPrefix(auth, authScheme+" ") {
		return nil, false
	}
	return m.lookupByID(strings.TrimSpace(strings.TrimPrefix(auth, authScheme+" ")))
}

// lookupByID resolves a live session by its id (evicting it if expired). The
// sealed-WebSocket path uses this because a browser WebSocket carries the id
// in Sec-WebSocket-Protocol, not the Authorization header.
func (m *Manager) lookupByID(id string) (*Session, bool) {
	if id == "" {
		return nil, false
	}
	now := m.now()
	m.mu.RLock()
	sess, ok := m.sessions[id]
	expired := ok && now.After(sess.ExpiresAt)
	m.mu.RUnlock()
	if !ok {
		return nil, false
	}
	if expired {
		m.mu.Lock()
		// A request served meanwhile may have extended it.
		if now.After(sess.ExpiresAt) {
			m.evictLocked(id)
		}
		m.mu.Unlock()
		return nil, false
	}
	return sess, true
}

// evictLocked removes a session. What bounds and orders its use lives on the
// Session, so a stream opened while the session is evicted still meets it.
// It leaves a record of what the session accepted, under the same lock, so no
// request finds neither. Caller holds m.mu.
func (m *Manager) evictLocked(id string) {
	if s := m.sessions[id]; s != nil && s.window != nil && s.Sub != "" {
		m.ended.add(id, s, m.now(), m.maxSessions)
	}
	delete(m.sessions, id)
}

// admit stores a new session unless the table is full.
//
// Bootstrap is unauthenticated by design (a session is a transport handle;
// identity comes later), so the number of live sessions is whatever rate a
// client sends times the TTL, and the table is swept under the global lock
// that every sealed request also takes: unbounded, or swept on every
// bootstrap, the cost of each new session would grow with the sessions a
// client had already created.
//
// So the table holds at most maxSessions; past that a bootstrap is
// refused and existing sessions carry on. Expired sessions are swept every
// gcInterval, or at most once a second while the table is full, not on
// every insert. Lookups check expiry themselves, so a later sweep never
// extends a session.
func (m *Manager) admit(id string, sess *Session) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	now := m.now()
	full := len(m.sessions) >= m.maxSessions
	since := now.Sub(m.lastGC)
	if since >= gcInterval || (full && since >= time.Second) {
		m.gcLocked()
		m.lastGC = now
		full = len(m.sessions) >= m.maxSessions
	}
	if full {
		return false
	}
	m.sessions[id] = sess
	return true
}

func (m *Manager) gcLocked() {
	now := m.now()
	for id, s := range m.sessions {
		if now.After(s.ExpiresAt) {
			m.evictLocked(id)
		}
	}
}

// allowRebind records one EncAuth-backed bootstrap attempt for sid and
// reports whether it is within the fixed per-window budget. A sid too long
// to be real is refused. A new sid arriving while the table is full is
// allowed without being counted, so forged sids cannot use up the budget of
// real ones: the voucher's signatures still decide.
func (m *Manager) allowRebind(sid string) bool {
	if len(sid) > maxRebindSIDLen {
		return false
	}
	now := m.now()
	m.mu.Lock()
	defer m.mu.Unlock()
	w, ok := m.rebinds[sid]
	if !ok || now.Sub(w.start) > rebindRateWindow {
		if !ok && len(m.rebinds) >= maxRebindEntries {
			if now.Sub(m.rebindSwept) >= rebindSweepEvery {
				m.rebindSwept = now
				for k, w := range m.rebinds {
					if now.Sub(w.start) > rebindRateWindow {
						delete(m.rebinds, k)
					}
				}
			}
			if len(m.rebinds) >= maxRebindEntries {
				return true
			}
		}
		m.rebinds[sid] = &rebindWindow{start: now, count: 1}
		return true
	}
	w.count++
	return w.count <= rebindRateLimit
}

// -----------------------------------------------------------------------------
// HKDF-SHA256 (RFC 5869)
// -----------------------------------------------------------------------------

func hkdf(ikm, salt, info []byte, length int) []byte {
	if len(salt) == 0 {
		salt = make([]byte, sha256.Size)
	}
	mac := hmac.New(sha256.New, salt)
	mac.Write(ikm)
	prk := mac.Sum(nil)
	out := make([]byte, 0, length)
	var t []byte
	var counter byte = 1
	for len(out) < length {
		mac = hmac.New(sha256.New, prk)
		mac.Write(t)
		mac.Write(info)
		mac.Write([]byte{counter})
		t = mac.Sum(nil)
		out = append(out, t...)
		counter++
	}
	return out[:length]
}

// -----------------------------------------------------------------------------
// nonces
// -----------------------------------------------------------------------------

func makeNonce(prefix []byte, ctr uint64) []byte {
	n := make([]byte, 12)
	copy(n[:4], prefix[:4])
	binary.BigEndian.PutUint64(n[4:], ctr)
	return n
}

// -----------------------------------------------------------------------------
// CBOR (3-key sealed envelope only)
// -----------------------------------------------------------------------------

type sealedEnvelope struct {
	V   uint64
	Ctr uint64
	Ct  []byte
}

func encodeSealed(env sealedEnvelope) []byte {
	var buf bytes.Buffer
	buf.WriteByte(0xa3) // map(3)
	writeCborText(&buf, "v")
	writeCborUint(&buf, env.V)
	writeCborText(&buf, "ctr")
	writeCborUint(&buf, env.Ctr)
	writeCborText(&buf, "ct")
	writeCborBytes(&buf, env.Ct)
	return buf.Bytes()
}

func decodeSealed(in []byte) (sealedEnvelope, error) {
	var env sealedEnvelope
	if len(in) == 0 || in[0] != 0xa3 {
		return env, errors.New("expected map(3)")
	}
	off := 1
	for i := 0; i < 3; i++ {
		key, n, err := readCborText(in, off)
		if err != nil {
			return env, err
		}
		off = n
		switch key {
		case "v":
			v, n, err := readCborUint(in, off)
			if err != nil {
				return env, err
			}
			env.V = v
			off = n
		case "ctr":
			v, n, err := readCborUint(in, off)
			if err != nil {
				return env, err
			}
			env.Ctr = v
			off = n
		case "ct":
			b, n, err := readCborBytes(in, off)
			if err != nil {
				return env, err
			}
			env.Ct = b
			off = n
		default:
			return env, fmt.Errorf("unexpected cbor key %q", key)
		}
	}
	return env, nil
}

func writeCborUint(buf *bytes.Buffer, n uint64) {
	switch {
	case n < 24:
		buf.WriteByte(byte(n))
	case n < 1<<8:
		buf.WriteByte(0x18)
		buf.WriteByte(byte(n))
	case n < 1<<16:
		buf.WriteByte(0x19)
		var b [2]byte
		binary.BigEndian.PutUint16(b[:], uint16(n))
		buf.Write(b[:])
	case n < 1<<32:
		buf.WriteByte(0x1a)
		var b [4]byte
		binary.BigEndian.PutUint32(b[:], uint32(n))
		buf.Write(b[:])
	default:
		buf.WriteByte(0x1b)
		var b [8]byte
		binary.BigEndian.PutUint64(b[:], n)
		buf.Write(b[:])
	}
}

func writeCborHeader(buf *bytes.Buffer, major byte, n uint64) {
	pos := buf.Len()
	writeCborUint(buf, n)
	// Patch the major type into the first byte we just wrote.
	out := buf.Bytes()
	out[pos] = (major << 5) | (out[pos] & 0x1f)
}

func writeCborText(buf *bytes.Buffer, s string) {
	writeCborHeader(buf, 3, uint64(len(s)))
	buf.WriteString(s)
}

func writeCborBytes(buf *bytes.Buffer, b []byte) {
	writeCborHeader(buf, 2, uint64(len(b)))
	buf.Write(b)
}

func readCborUint(in []byte, off int) (uint64, int, error) {
	if off >= len(in) {
		return 0, 0, errors.New("cbor: short uint")
	}
	if in[off]>>5 != 0 {
		return 0, 0, fmt.Errorf("cbor: expected uint, got major %d", in[off]>>5)
	}
	return readCborArgument(in, off)
}

func readCborText(in []byte, off int) (string, int, error) {
	if off >= len(in) {
		return "", 0, errors.New("cbor: short text")
	}
	if in[off]>>5 != 3 {
		return "", 0, fmt.Errorf("cbor: expected text, got major %d", in[off]>>5)
	}
	n, end, err := readCborArgument(in, off)
	if err != nil {
		return "", 0, err
	}
	l, err := cborLen(in, end, n)
	if err != nil {
		return "", 0, errors.New("cbor: text overrun")
	}
	return string(in[end : end+l]), end + l, nil
}

func readCborBytes(in []byte, off int) ([]byte, int, error) {
	if off >= len(in) {
		return nil, 0, errors.New("cbor: short bytes")
	}
	if in[off]>>5 != 2 {
		return nil, 0, fmt.Errorf("cbor: expected bytes, got major %d", in[off]>>5)
	}
	n, end, err := readCborArgument(in, off)
	if err != nil {
		return nil, 0, err
	}
	l, err := cborLen(in, end, n)
	if err != nil {
		return nil, 0, errors.New("cbor: bytes overrun")
	}
	out := make([]byte, l)
	copy(out, in[end:end+l])
	return out, end + l, nil
}

// cborLen bounds a length argument by what remains after end, comparing as
// uint64 before any conversion: int(n) wraps negative for n >= 2^63 and
// would pass an `end+int(n) > len(in)` check.
func cborLen(in []byte, end int, n uint64) (int, error) {
	if end > len(in) || n > uint64(len(in)-end) {
		return 0, errors.New("cbor: length overrun")
	}
	return int(n), nil
}

func readCborArgument(in []byte, off int) (uint64, int, error) {
	ai := in[off] & 0x1f
	switch {
	case ai < 24:
		return uint64(ai), off + 1, nil
	case ai == 24:
		if off+2 > len(in) {
			return 0, 0, errors.New("cbor: short u8")
		}
		return uint64(in[off+1]), off + 2, nil
	case ai == 25:
		if off+3 > len(in) {
			return 0, 0, errors.New("cbor: short u16")
		}
		return uint64(binary.BigEndian.Uint16(in[off+1 : off+3])), off + 3, nil
	case ai == 26:
		if off+5 > len(in) {
			return 0, 0, errors.New("cbor: short u32")
		}
		return uint64(binary.BigEndian.Uint32(in[off+1 : off+5])), off + 5, nil
	case ai == 27:
		if off+9 > len(in) {
			return 0, 0, errors.New("cbor: short u64")
		}
		return binary.BigEndian.Uint64(in[off+1 : off+9]), off + 9, nil
	}
	return 0, 0, fmt.Errorf("cbor: unsupported additional info %d", ai)
}

// -----------------------------------------------------------------------------
// sealed response writer (single-envelope OR stream framing)
// -----------------------------------------------------------------------------

// sealedRespWriter wraps the outer http.ResponseWriter and seals the inner
// handler's output. It defers the format decision until the first Write or
// Flush:
//
//   - If the inner handler sets Content-Type: text/event-stream OR calls
//     Flush() before completion, the response is emitted as a stream of
//     length-prefixed sealed frames (Content-Type:
//     application/privasys-sealed-stream+cbor). Each frame:
//     [u32 BE length][CBOR sealed envelope {v,ctr,ct}]
//     A trailing length=0 frame terminates the stream.
//   - Otherwise the full body is buffered and emitted as a single sealed
//     envelope (Content-Type: application/privasys-sealed+cbor) — backwards
//     compatible with SDK 0.2.0/0.2.1.
type sealedRespWriter struct {
	outer   http.ResponseWriter
	sess    *Session
	ad      []byte
	mgr     *Manager
	header  http.Header
	status  int
	buf     bytes.Buffer
	decided bool
	stream  bool
}

func newSealedRespWriter(outer http.ResponseWriter, sess *Session, ad []byte, mgr *Manager) *sealedRespWriter {
	return &sealedRespWriter{outer: outer, sess: sess, ad: ad, mgr: mgr, header: make(http.Header), status: http.StatusOK}
}

func (w *sealedRespWriter) Header() http.Header { return w.header }

func (w *sealedRespWriter) WriteHeader(code int) { w.status = code }

func (w *sealedRespWriter) Write(p []byte) (int, error) {
	if !w.decided {
		ct := w.header.Get("Content-Type")
		if strings.HasPrefix(ct, "text/event-stream") {
			w.startStream()
		}
	}
	if w.stream {
		return w.writeFrame(p)
	}
	return w.buf.Write(p)
}

// Flush implements http.Flusher. The first Flush forces stream mode (since
// the handler clearly wants chunked delivery).
func (w *sealedRespWriter) Flush() {
	if !w.decided {
		w.startStream()
	}
	if w.stream {
		if f, ok := w.outer.(http.Flusher); ok {
			f.Flush()
		}
	}
}

func (w *sealedRespWriter) startStream() {
	w.decided = true
	w.stream = true
	out := w.outer.Header()
	out.Set("Content-Type", sealedStreamContentType)
	out.Set("Cache-Control", "no-store")
	out.Set("X-Privasys-Inner-Status", fmt.Sprintf("%d", w.status))
	w.outer.WriteHeader(http.StatusOK)
	// If the buffer has bytes (Write happened before SSE header was set, very
	// unlikely), flush them as the first frame.
	if w.buf.Len() > 0 {
		_, _ = w.writeFrame(w.buf.Bytes())
		w.buf.Reset()
	}
}

func (w *sealedRespWriter) writeFrame(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	w.mgr.mu.Lock()
	ctr := w.sess.S2CCtr
	w.sess.S2CCtr++
	w.mgr.mu.Unlock()
	nonce := makeNonce(w.sess.S2CPrefix[:], ctr)
	ct := w.sess.Aead.Seal(nil, nonce, p, w.ad)
	env := encodeSealed(sealedEnvelope{V: 1, Ctr: ctr, Ct: ct})
	var lenHdr [4]byte
	binary.BigEndian.PutUint32(lenHdr[:], uint32(len(env)))
	if _, err := w.outer.Write(lenHdr[:]); err != nil {
		return 0, err
	}
	if _, err := w.outer.Write(env); err != nil {
		return 0, err
	}
	return len(p), nil
}

func (w *sealedRespWriter) finalize() {
	if w.stream {
		// Terminator: zero-length frame.
		var zero [4]byte
		_, _ = w.outer.Write(zero[:])
		if f, ok := w.outer.(http.Flusher); ok {
			f.Flush()
		}
		return
	}
	// Single-envelope path.
	w.decided = true
	w.mgr.mu.Lock()
	ctr := w.sess.S2CCtr
	w.sess.S2CCtr++
	w.mgr.mu.Unlock()
	respNonce := makeNonce(w.sess.S2CPrefix[:], ctr)
	ct := w.sess.Aead.Seal(nil, respNonce, w.buf.Bytes(), w.ad)
	enc := encodeSealed(sealedEnvelope{V: 1, Ctr: ctr, Ct: ct})
	out := w.outer.Header()
	out.Set("Content-Type", sealedContentType)
	out.Set("Cache-Control", "no-store")
	out.Set("X-Privasys-Inner-Status", fmt.Sprintf("%d", w.status))
	w.outer.WriteHeader(http.StatusOK)
	_, _ = w.outer.Write(enc)
}
