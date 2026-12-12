package manager

import (
	"crypto/sha256"
	"crypto/sha512"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"reflect"
	"slices"
	"strings"
	"sync"
	"time"

	ratls "enclave-os-mini/clients/go/ratls"

	"github.com/Privasys/enclave-os-virtual/internal/launcher"
	"github.com/Privasys/enclave-os-virtual/internal/ownerattest"
	"github.com/Privasys/enclave-os-virtual/internal/tdx"
	"github.com/Privasys/enclave-os-virtual/internal/trustedtime"
	"github.com/Privasys/enclave-os-virtual/internal/ttlmap"
	"go.uber.org/zap"
)

// Ingress mutual RA-TLS v2. Caddy's privasys_peer_headers handler sets the
// first two headers (inside the TDX TCB): the TLS-verified caller leaf and the
// connection identifier. The caller's evidence for that leaf arrives through
// Caddy's privasys_attest handler as a "present" message, forwarded here as
// POST /api/v1/peer-evidence together with the connection's client exporter
// value; the verdict is recorded per connection and consulted on every request
// of that connection. The remaining headers are what the manager sets for the
// container after a successful verification. Every X-Privasys-Peer-* header is
// stripped from a request that fails or is not a mutual-auth host, so a caller
// can never inject its own attested identity.
const (
	hdrPeerCertDER = "X-Privasys-Peer-Cert-Der"
	hdrPeerConn    = "X-Privasys-Peer-Conn"

	hdrPeerAppID       = "X-Privasys-Peer-App-Id"
	hdrPeerImageDigest = "X-Privasys-Peer-Image-Digest"
	hdrPeerMeasurement = "X-Privasys-Peer-Measurement"
	hdrPeerVerified    = "X-Privasys-Peer-Verified"

	peerHeaderPrefix = "X-Privasys-Peer-"

	// verdictTTL is how long a verified caller stays verified on one
	// connection. SDK clients re-attest every 5 minutes; a minute of slack.
	verdictTTL = 6 * time.Minute
)

// peerVerdict is the recorded verification of one caller on one connection.
type peerVerdict struct {
	certFP [32]byte
	host   string
	// The verified caller's identity, as the X-Privasys-Peer-* headers carry
	// it. Only these few strings are kept, never the evidence itself (a
	// caller's quote and GPU evidence run to hundreds of KB per entry).
	appID, imageDigest, measurement string
	// at is the trusted time of the verification, mono the local monotonic
	// instant. The window must hold on both: trusted time cannot be rolled
	// back by the host, and the monotonic clock keeps moving while trusted
	// time is frozen.
	at   time.Time
	mono time.Time
}

// current reports whether the verdict is still inside verdictTTL. Without
// trusted time it is not.
func (pv *peerVerdict) current() bool {
	now, err := trustedtime.Now()
	if err != nil {
		return false
	}
	return time.Since(pv.mono) <= verdictTTL && now.Sub(pv.at) <= verdictTTL
}

// ingressVerifier holds the per-host allowed-caller policies and the
// per-connection verdicts.
type ingressVerifier struct {
	log *zap.Logger

	// platformServers resolves the platform's attestation servers (URL and
	// bearer token each) that verify a caller's TDX quote signature (the
	// Intel DCAP check). Every one of them is asked; with none, verification
	// fails closed.
	platformServers func() []launcher.AttestationServer
	// ownerClient sends a caller's quote to an owner's own attestation
	// server (see package ownerattest).
	ownerClient *http.Client

	// allowDebugImages permits callers running a non-production ("dev") image
	// profile. Enabled on dev platforms; false on production.
	allowDebugImages bool

	mu       sync.RWMutex
	policies map[string]*ingressPolicy // lowercase host → allowed callers
	// verdicts holds, per host, each connection id's verdict. A host's table
	// is made with its policy and dropped with it, and remade when the
	// verifier changes, so one app's callers never take another app's room
	// and a verdict never outlives the verifier that gave it. Full of live
	// verdicts, a new connection's evidence is refused: evicting a live
	// verdict would fail a caller that did nothing wrong, while refusing
	// fails only the newcomer, closed. Expired verdicts are swept once the
	// table is large, at most once per verdictSweepInterval.
	verdicts map[string]*ttlmap.Map[string, *peerVerdict]
	// ownerSlots bounds the verifications in flight to owners' attestation
	// servers on this manager, across hosts.
	ownerSlots chan struct{}
	// clock is the host clock the sweep reads (tests replace it).
	clock func() time.Time
}

const (
	// verdictSweepAbove is the table size above which a new verdict sweeps
	// expired ones; verdictSweepInterval bounds how often that happens.
	verdictSweepAbove    = 4096
	verdictSweepInterval = time.Second
	// verdictMax caps a host's table when the platform's servers alone check
	// its callers; ownerVerdictMax when the owner's own server is asked too.
	verdictMax      = 8192
	ownerVerdictMax = 1024
	// ownerHostSlots and ownerSlotsMax bound the verifications in flight to
	// owners' attestation servers, per host and per manager: a server that
	// stalls holds its own host's slots, not the manager's.
	ownerHostSlots = 8
	ownerSlotsMax  = 32
)

// errVerdictTableFull refuses new caller evidence while the table is full.
var errVerdictTableFull = fmt.Errorf("too many attested connections on this host; retry later")

// errPolicyChanged refuses a verdict whose policy was replaced or removed
// while it was being verified.
var errPolicyChanged = fmt.Errorf("the app's allowed callers changed during verification; attest again")

// newVerdictTable is a host's verdict table, holding at most max verdicts.
func (v *ingressVerifier) newVerdictTable(max int) *ttlmap.Map[string, *peerVerdict] {
	sweepAbove := verdictSweepAbove
	if sweepAbove > max/2 {
		sweepAbove = max / 2
	}
	return ttlmap.New[string](ttlmap.Options[*peerVerdict]{
		Max:        max,
		SweepAbove: sweepAbove,
		SweepEvery: verdictSweepInterval,
		Expired:    func(pv *peerVerdict, now time.Time) bool { return now.Sub(pv.mono) > verdictTTL },
		Now:        func() (time.Time, bool) { return v.clock(), true },
	})
}

// recordVerdictLocked stores a connection's verdict in its host's table: its
// own is always replaced, a new one is refused while the table is full.
// Callers hold v.mu.
func (v *ingressVerifier) recordVerdictLocked(conn string, pv *peerVerdict) error {
	t := v.verdicts[strings.ToLower(pv.host)]
	if t == nil {
		return errPolicyChanged
	}
	if !t.Put(conn, pv) {
		return errVerdictTableFull
	}
	return nil
}

// anyCallerAppID is the allowed-caller entry that admits ANY attested caller
// carrying an app id, provided its quote comes from one of the host's
// allowed platforms. It is the owner saying "I charge whoever calls, I do
// not pin them": the caller's identity still reaches the app as verified
// X-Privasys-Peer-* headers, and what the app does with an unknown app id
// (refuse, or bill it) stays the app's decision.
const anyCallerAppID = "*"

// ingressPolicy is one host's allowed-caller set, the platform allow-list
// every caller's quote is checked against, and the owner's own attestation
// server when they named one.
type ingressPolicy struct {
	set       *ratls.DependencySet
	platforms []string
	// attServer is the owner's attestation server, "" when they named none.
	// It is asked in addition to the platform's servers, never instead of
	// them. attServerErr is why the URL the owner named cannot be used: the
	// host's callers are then refused, never verified by the platform's
	// servers alone.
	attServer    string
	attServerErr error
	// slots bounds this host's verifications in flight to the owner's
	// server (nil when the owner named none).
	slots chan struct{}
}

// sameAs reports whether q decides exactly what p does.
func (p *ingressPolicy) sameAs(q *ingressPolicy) bool {
	return p.attServer == q.attServer && slices.Equal(p.platforms, q.platforms) && reflect.DeepEqual(p.set, q.set)
}

// admitsAppID reports whether an entry of the set still admits a caller
// verified with this app id (lowercase hex; "" when its certificate named
// none): an entry for that app id, an entry for any app id, or the wildcard
// for a caller that names one. Measurements are not re-checked here; they
// were when the caller attested.
func (p *ingressPolicy) admitsAppID(appID string) bool {
	for i := range p.set.Entries {
		switch e := p.set.Entries[i].AppID; {
		case e == "":
			return true
		case e == anyCallerAppID:
			if appID != "" {
				return true
			}
		case appID != "" && strings.EqualFold(e, appID):
			return true
		}
	}
	return false
}

// admitsAnyCaller reports whether the set holds the wildcard entry.
func (p *ingressPolicy) admitsAnyCaller() bool {
	for i := range p.set.Entries {
		if p.set.Entries[i].AppID == anyCallerAppID {
			return true
		}
	}
	return false
}

func newIngressVerifier(log *zap.Logger, platformServers func() []launcher.AttestationServer, allowDebugImages bool) *ingressVerifier {
	v := &ingressVerifier{
		log:              log.Named("ingress-verify"),
		platformServers:  platformServers,
		ownerClient:      ownerattest.Client(),
		allowDebugImages: allowDebugImages,
		policies:         make(map[string]*ingressPolicy),
		verdicts:         make(map[string]*ttlmap.Map[string, *peerVerdict]),
		ownerSlots:       make(chan struct{}, ownerSlotsMax),
		clock:            time.Now,
	}
	return v
}

// setPolicy installs (or, with a nil policy, removes) the allowed-caller set for
// a host. Called by the launcher via the manager's RegisterIngressPolicy.
// A wildcard entry without a platform allow-list is dropped here, loudly:
// the host keeps mutual auth for its pinned entries and admits nobody else.
// attServer is the owner's own attestation server, asked in addition to the
// platform's, "" when they named none.
func (v *ingressVerifier) setPolicy(host string, policy *ratls.DependencySet, platforms []string, attServer string) {
	h := strings.ToLower(host)
	v.mu.Lock()
	defer v.mu.Unlock()
	if policy == nil || len(policy.Entries) == 0 {
		v.removePolicyLocked(h)
		return
	}
	p := &ingressPolicy{set: policy, platforms: platforms, attServer: attServer}
	if attServer != "" {
		p.slots = make(chan struct{}, ownerHostSlots)
		if err := ownerattest.Check(attServer); err != nil {
			p.attServerErr = err
			v.log.Warn("the owner's attestation server cannot be used; the host's callers are refused (fail closed)",
				zap.String("host", h), zap.Error(err))
		}
	}
	if p.admitsAnyCaller() && len(platforms) == 0 {
		kept := make([]ratls.DependencyEntry, 0, len(policy.Entries))
		for _, e := range policy.Entries {
			if e.AppID != anyCallerAppID {
				kept = append(kept, e)
			}
		}
		v.log.Warn("allowed-caller wildcard ignored: no platform allow-list (fail closed)",
			zap.String("host", h))
		if len(kept) == 0 {
			v.removePolicyLocked(h)
			return
		}
		p.set = &ratls.DependencySet{Entries: kept}
	}
	// The same policy applied again (a reload, a re-delivery) changes
	// nothing: the verifications in flight and the slots stay with it.
	if prev, ok := v.policies[h]; ok && prev.sameAs(p) {
		return
	}
	// The verdicts stay when only the callers change, as before; a new
	// verifier starts the host's table afresh, so no verdict outlives the
	// server that gave it.
	if prev, ok := v.policies[h]; !ok || prev.attServer != p.attServer || v.verdicts[h] == nil {
		max := verdictMax
		if p.attServer != "" {
			max = ownerVerdictMax
		}
		v.verdicts[h] = v.newVerdictTable(max)
	}
	v.policies[h] = p
}

// removePolicyLocked drops a host's policy and its verdicts. Callers hold v.mu.
func (v *ingressVerifier) removePolicyLocked(h string) {
	delete(v.policies, h)
	delete(v.verdicts, h)
}

// policyFor returns the allowed-caller policy for a host, if it is a mutual-auth host.
func (v *ingressVerifier) policyFor(host string) (*ingressPolicy, bool) {
	v.mu.RLock()
	defer v.mu.RUnlock()
	p, ok := v.policies[strings.ToLower(host)]
	return p, ok
}

// enforce is the ingress gate. For a mutual-auth host it looks up the verdict
// recorded for the connection and rewrites the X-Privasys-Peer-* headers to
// the verified identity; a caller that presented a certificate without a
// current verdict is rejected. For a non-mutual host it strips any peer
// headers and returns nil.
func (v *ingressVerifier) enforce(r *http.Request) error {
	host := hostOnly(r.Host)
	policy, mutual := v.policyFor(host)
	if !mutual {
		stripPeerHeaders(r)
		return nil
	}

	certB64 := r.Header.Get(hdrPeerCertDER)
	conn := r.Header.Get(hdrPeerConn)
	stripPeerHeaders(r)

	if certB64 == "" {
		// No client certificate: an ANONYMOUS caller, not a failed one. The
		// same hostname serves browsers whose connections the gateway
		// terminates and re-dials inward without a client certificate. Nothing
		// is granted: with no X-Privasys-Peer-* headers, anything the app gates
		// on an attested caller still fails closed.
		return nil
	}
	certDER, err := base64.StdEncoding.DecodeString(certB64)
	if err != nil {
		return fmt.Errorf("undecodable peer certificate: %w", err)
	}
	fp := sha256.Sum256(certDER)

	var verdict *peerVerdict
	v.mu.RLock()
	if t := v.verdicts[strings.ToLower(host)]; t != nil {
		verdict, _ = t.Get(conn)
	}
	v.mu.RUnlock()
	if verdict == nil || verdict.certFP != fp || !verdict.current() {
		// A caller that presents a certificate must have proven it on this
		// connection (present), and within the re-attestation window.
		return fmt.Errorf("caller presented a certificate without current evidence on this connection (attest with client evidence first)")
	}
	if !strings.EqualFold(verdict.host, host) {
		return fmt.Errorf("caller evidence was verified for host %q, not %q", verdict.host, host)
	}
	if !policy.admitsAppID(verdict.appID) {
		// The owner removed this caller after it attested: its connection
		// loses the verdict now, not when the verdict expires.
		return fmt.Errorf("the caller is no longer an allowed caller of this app")
	}

	r.Header.Set(hdrPeerVerified, "true")
	if verdict.appID != "" {
		r.Header.Set(hdrPeerAppID, verdict.appID)
	}
	if verdict.imageDigest != "" {
		r.Header.Set(hdrPeerImageDigest, verdict.imageDigest)
	}
	if verdict.measurement != "" {
		r.Header.Set(hdrPeerMeasurement, verdict.measurement)
	}
	return nil
}

// peerEvidenceRequest is what Caddy's attest handler forwards for a present
// message: the caller's leaf, the connection's client context and exporter
// value, and the caller's evidence.
type peerEvidenceRequest struct {
	V           int     `json:"v"`
	Conn        string  `json:"conn"`
	Host        string  `json:"host"`
	SNI         string  `json:"sni"`
	CertDER     string  `json:"cert_der"`
	Context     string  `json:"context"`
	Hctx        string  `json:"hctx"`
	TEE         string  `json:"tee"`
	Quote       string  `json:"quote"`
	GPUEvidence *string `json:"gpu_evidence"`
	QuoteTime   string  `json:"quote_time"`
}

// verifyPeerEvidence verifies a caller's evidence against the host's
// allowed-caller policy and records the verdict for the connection.
func (v *ingressVerifier) verifyPeerEvidence(req *peerEvidenceRequest) error {
	host := hostOnly(req.Host)
	policy, mutual := v.policyFor(host)
	if !mutual {
		return fmt.Errorf("host %q does not accept attested callers", host)
	}
	certDER, err := b64urlDecode(req.CertDER)
	if err != nil {
		return fmt.Errorf("cert_der: %w", err)
	}
	cert, err := x509.ParseCertificate(certDER)
	if err != nil {
		return fmt.Errorf("unparseable peer certificate: %w", err)
	}
	ctx, err := b64urlDecode(req.Context)
	if err != nil || len(ctx) != ratls.ContextLen {
		return fmt.Errorf("context must be %d bytes", ratls.ContextLen)
	}
	hctx, err := b64urlDecode(req.Hctx)
	if err != nil || len(hctx) != ratls.HctxLen {
		return fmt.Errorf("hctx must be %d bytes", ratls.HctxLen)
	}
	quote, err := b64urlDecode(req.Quote)
	if err != nil || len(quote) == 0 {
		return fmt.Errorf("quote must be base64url")
	}
	ev := &ratls.Evidence{
		Mode:         ratls.AttestationChallenge,
		TEE:          req.TEE,
		Quote:        quote,
		QuoteTimeRaw: req.QuoteTime,
		Context:      ctx,
		Hctx:         hctx,
	}
	if req.GPUEvidence != nil && *req.GPUEvidence != "" {
		if ev.GPUEvidence, err = b64urlDecode(*req.GPUEvidence); err != nil {
			return fmt.Errorf("gpu_evidence must be base64url")
		}
	}

	checks, err := v.quoteVerifications(policy)
	if err != nil {
		return err
	}
	// Step 1: quote signature (Intel DCAP, via every attestation server in
	// checks) and the binding of report_data to the caller's leaf key, the
	// client context and this connection's exporter value, with no
	// measurement pinned. The owner's platform allow-list, when set, is
	// enforced here on EVERY caller (each attestation server checks it too):
	// it is what makes a caller's self-asserted app id worth anything on the
	// wildcard path, and an owner who lists platforms lists the ones their
	// pinned callers run on.
	base := &ratls.VerificationPolicy{
		TEE:                ratls.TeeTypeTDX,
		AllowDebugImages:   v.allowDebugImages,
		AllowedPlatformIDs: policy.platforms,
	}
	info, err := v.verifyEvidence(host, policy, cert, ev, base, checks)
	if err != nil {
		return err
	}

	// Step 2: match the (now trusted) evidence and OIDs against an
	// allowed-caller entry whose app-id matches the caller. Pinned entries
	// are tried first; the wildcard admits whoever is left, as long as the
	// caller names an app at all (an anonymous workload has nobody to bill).
	callerAppID := oidFromInfoRaw(info, ratls.OidWorkloadAppID)
	var lastErr error
	matchedEntry := false
	for i := range policy.set.Entries {
		entry := policy.set.Entries[i]
		if entry.AppID == anyCallerAppID {
			continue
		}
		if entry.AppID != "" && !appIDMatches(entry.AppID, callerAppID) {
			continue
		}
		matchedEntry = true
		if err := ratls.MatchDependency(info, ratls.TeeTypeTDX, entry); err == nil {
			lastErr = nil
			break
		} else {
			lastErr = err
		}
	}
	if !matchedEntry && policy.admitsAnyCaller() {
		if len(callerAppID) == 0 {
			return fmt.Errorf("caller carries no app id (OID %s); the wildcard admits attested apps only", ratls.OidWorkloadAppID)
		}
		matchedEntry, lastErr = true, nil
	}
	if !matchedEntry {
		return fmt.Errorf("no allowed-caller entry matches caller app-id %s", hex.EncodeToString(callerAppID))
	}
	if lastErr != nil {
		return fmt.Errorf("caller did not satisfy any allowed-caller entry: %w", lastErr)
	}

	at, err := trustedtime.Now()
	if err != nil {
		return fmt.Errorf("cannot record the caller's verdict: %w", err)
	}
	v.mu.Lock()
	pv := &peerVerdict{certFP: sha256.Sum256(certDER), host: host, at: at, mono: time.Now(),
		appID: oidFromInfo(info, ratls.OidWorkloadAppID), imageDigest: oidFromInfo(info, ratls.OidWorkloadCodeHash)}
	if info.Quote != nil && len(info.Quote.Raw) >= ratls.TDXQuoteMRTDEnd {
		pv.measurement = hex.EncodeToString(info.Quote.Raw[ratls.TDXQuoteMRTDOff:ratls.TDXQuoteMRTDEnd])
	}
	if v.policies[strings.ToLower(host)] != policy {
		// Replaced or removed while the evidence was being verified: the
		// verdict answers a policy that no longer holds.
		err = errPolicyChanged
	} else {
		err = v.recordVerdictLocked(req.Conn, pv)
	}
	v.mu.Unlock()
	if err != nil {
		return err
	}
	v.log.Debug("ingress caller verified",
		zap.String("host", host),
		zap.String("conn", req.Conn),
		zap.String("caller_app_id", hex.EncodeToString(callerAppID)))
	return nil
}

// errOwnerServerBusy refuses a caller while its host's verifications to the
// owner's attestation server, or the manager's, are all in flight.
var errOwnerServerBusy = fmt.Errorf("the app's attestation server is busy; retry later")

// errOwnerServerRefused is what a caller is told when the owner's server did
// not verify it: the detail (a dial error, a certificate name, the server's
// answer) is the server's business, logged here, not handed to whoever
// presented the evidence.
var errOwnerServerRefused = fmt.Errorf("caller evidence was not verified by the app's attestation server")

// verifyEvidenceFn is ratls.VerifyEvidence (tests replace it).
var verifyEvidenceFn = ratls.VerifyEvidence

// verifyEvidence runs ratls.VerifyEvidence for a host once per attestation
// server in checks, and admits the caller only when every one of them
// verifies it: the platform's servers first, then the owner's. When the
// owner's server is among them, one of the host's slots and one of the
// manager's are taken first, without waiting, so a server that stalls holds
// up only its own host's callers and a busy refusal sends nothing anywhere.
func (v *ingressVerifier) verifyEvidence(host string, p *ingressPolicy, cert *x509.Certificate, ev *ratls.Evidence, base *ratls.VerificationPolicy, checks []quoteCheck) (ratls.CertInfo, error) {
	if len(checks) == 0 || checks[0].owner {
		return ratls.CertInfo{}, errNoPlatformServer
	}
	if slices.ContainsFunc(checks, func(c quoteCheck) bool { return c.owner }) {
		select {
		case p.slots <- struct{}{}:
			defer func() { <-p.slots }()
		default:
			return ratls.CertInfo{}, errOwnerServerBusy
		}
		select {
		case v.ownerSlots <- struct{}{}:
			defer func() { <-v.ownerSlots }()
		default:
			return ratls.CertInfo{}, errOwnerServerBusy
		}
	}
	var first ratls.CertInfo
	for i, c := range checks {
		pol := *base
		pol.QuoteVerification = c.cfg
		info, err := verifyEvidenceFn(cert, ev, &pol)
		if err != nil {
			if c.owner {
				v.log.Info("the owner's attestation server did not verify a caller",
					zap.String("host", host), zap.Error(err))
				return ratls.CertInfo{}, errOwnerServerRefused
			}
			return ratls.CertInfo{}, fmt.Errorf("caller evidence verification failed: %w", err)
		}
		if i == 0 {
			first = info
		}
	}
	return first, nil
}

// quoteCheck is one attestation server a caller's quote is sent to. owner
// marks the owner's own server: called with no credential and the
// ownerattest client, and what it says is not handed to the caller.
type quoteCheck struct {
	cfg   ratls.QuoteVerification
	owner bool
}

// errNoPlatformServer refuses a caller when the platform has no attestation
// server: the owner's own server alone never admits anyone.
var errNoPlatformServer = fmt.Errorf("no platform attestation server configured; cannot verify caller quote signature")

// quoteVerifications lists every attestation server a host's callers' quotes
// are verified by: each of the platform's servers with its token, and then
// the owner's own server when they named one (unless it is one of the
// platform's), called with no credential and the ownerattest client. The
// owner's server is added to the platform's, never put in their place. With
// no platform server, or an owner's server that cannot be used, the callers
// are refused.
func (v *ingressVerifier) quoteVerifications(p *ingressPolicy) ([]quoteCheck, error) {
	if p.attServer != "" && p.attServerErr != nil {
		return nil, fmt.Errorf("the app's attestation server cannot be used: %w", p.attServerErr)
	}
	var checks []quoteCheck
	seen := make(map[string]bool)
	if v.platformServers != nil {
		for _, s := range v.platformServers() {
			if s.URL == "" || seen[s.URL] {
				continue
			}
			seen[s.URL] = true
			checks = append(checks, quoteCheck{cfg: oneQuoteServer(ratls.AttestationServer{URL: s.URL, Token: quoteBearer(s.Token)})})
		}
	}
	if len(checks) == 0 {
		return nil, errNoPlatformServer
	}
	if p.attServer != "" && !seen[p.attServer] {
		checks = append(checks, quoteCheck{cfg: oneQuoteServer(ratls.AttestationServer{URL: p.attServer, HTTPClient: v.ownerClient}), owner: true})
	}
	return checks, nil
}

// handlePeerEvidence is POST /api/v1/peer-evidence: Caddy forwards a caller's
// present message here. Reachable from the host only.
func (s *Server) handlePeerEvidence(w http.ResponseWriter, r *http.Request) {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil || !isHostCaller(host) {
		s.jsonError(w, http.StatusForbidden, "this endpoint is reachable only from the host")
		return
	}
	body, err := io.ReadAll(io.LimitReader(r.Body, 256*1024))
	if err != nil {
		s.jsonError(w, http.StatusBadRequest, "unreadable body")
		return
	}
	var req peerEvidenceRequest
	if err := json.Unmarshal(body, &req); err != nil || req.V != ratls.ProtocolVersion {
		s.jsonError(w, http.StatusBadRequest, "malformed peer-evidence body")
		return
	}
	if err := s.ingress.verifyPeerEvidence(&req); err != nil {
		s.log.Warn("ingress caller verification failed",
			zap.String("host", req.Host), zap.String("conn", req.Conn), zap.Error(err))
		s.jsonError(w, http.StatusForbidden, err.Error())
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// stripPeerHeaders removes every X-Privasys-Peer-* header from the request.
func stripPeerHeaders(r *http.Request) {
	for name := range r.Header {
		if strings.HasPrefix(http.CanonicalHeaderKey(name), peerHeaderPrefix) {
			r.Header.Del(name)
		}
	}
}

func oidFromInfoRaw(info ratls.CertInfo, dotted string) []byte {
	for _, e := range info.CustomOids {
		if e.OID == dotted {
			return e.Value
		}
	}
	return nil
}

// oidFromInfo returns a hex-encoded custom OID value from cert info, or "".
func oidFromInfo(info ratls.CertInfo, dotted string) string {
	if b := oidFromInfoRaw(info, dotted); b != nil {
		return hex.EncodeToString(b)
	}
	return ""
}

// appIDMatches reports whether the allowed-caller entry's app-id (lowercase
// hex of the raw app-id bytes, the OID 4.1 value) equals the caller's.
func appIDMatches(entryAppID string, callerAppID []byte) bool {
	if len(callerAppID) == 0 {
		return false
	}
	return strings.EqualFold(entryAppID, hex.EncodeToString(callerAppID))
}

// RegisterIngressPolicy installs the per-host allowed-caller policy for an
// ingress mutual-RA-TLS app, with the owner's platform allow-list. Passing a
// nil policy disables verification for the host.
func (s *Server) RegisterIngressPolicy(hostname string, policy launcher.IngressPolicy) {
	s.ingress.setPolicy(hostname, policy.Callers, policy.Platforms, policy.AttestationServer)
}

// -- container identity and evidence (v2) ------------------------------------

// containerFromRequest authenticates an in-enclave caller by its container
// token and returns the container name.
func (s *Server) containerFromRequest(w http.ResponseWriter, r *http.Request) (string, bool) {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil || !isInEnclaveCaller(host) {
		s.jsonError(w, http.StatusForbidden, "this endpoint is reachable only from inside the enclave")
		return "", false
	}
	token := bearerToken(r.Header.Get("Authorization"))
	if token == "" {
		s.jsonError(w, http.StatusUnauthorized, "expected Bearer PRIVASYS_CONTAINER_TOKEN")
		return "", false
	}
	name := s.launcher.LookupContainerByToken(token)
	if name == "" {
		s.jsonError(w, http.StatusUnauthorized, "invalid container token")
		return "", false
	}
	return name, true
}

// handleMintEgressIdentity mints the calling container's RA-TLS v2 client
// identity for app-to-app and vault calls: leaf key, chain, code digest (OID
// 4.2) and app id (OID 4.1), no evidence. The app never mints its own identity,
// so the measured manager stays the sole minter and the stamped app id is
// trustworthy. The identity is valid for an hour; evidence for it is minted per
// connection by handleEgressEvidence. Serves POST /api/v1/egress-identity and
// POST /api/v1/vault-identity.
func (s *Server) handleMintEgressIdentity(w http.ResponseWriter, r *http.Request) {
	name, ok := s.containerFromRequest(w, r)
	if !ok {
		return
	}
	certPEM, keyPEM, err := s.launcher.MintIdentity(name)
	if err != nil {
		s.log.Warn("mint identity failed", zap.String("container", name), zap.Error(err))
		s.jsonError(w, http.StatusInternalServerError, "failed to mint identity")
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	_ = json.NewEncoder(w).Encode(map[string]string{
		"cert_pem": string(certPEM),
		"key_pem":  string(keyPEM),
	})
}

// handleEgressEvidence mints the calling container's client evidence for one
// connection (POST /api/v1/egress-evidence): a TDX quote whose report_data is
// SHA-512( SHA-256(SPKI) || context || hctx ), where the SPKI must belong to an
// identity this manager minted for the container. Only the container knows its
// connection's exporter value; the manager only quotes keys it issued to it.
func (s *Server) handleEgressEvidence(w http.ResponseWriter, r *http.Request) {
	name, ok := s.containerFromRequest(w, r)
	if !ok {
		return
	}
	var body struct {
		V          int    `json:"v"`
		SPKISHA256 string `json:"spki_sha256"`
		Context    string `json:"context"`
		Hctx       string `json:"hctx"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 16*1024)).Decode(&body); err != nil || body.V != ratls.ProtocolVersion {
		s.jsonError(w, http.StatusBadRequest, "invalid JSON body")
		return
	}
	spkiHash, err := b64urlDecode(body.SPKISHA256)
	if err != nil || len(spkiHash) != 32 {
		s.jsonError(w, http.StatusBadRequest, "spki_sha256 must be 32 bytes, base64url")
		return
	}
	ctx, err := b64urlDecode(body.Context)
	if err != nil || len(ctx) != ratls.ContextLen {
		s.jsonError(w, http.StatusBadRequest, "context must be 32 bytes, base64url")
		return
	}
	hctx, err := b64urlDecode(body.Hctx)
	if err != nil || len(hctx) != ratls.HctxLen {
		s.jsonError(w, http.StatusBadRequest, "hctx must be 32 bytes, base64url")
		return
	}
	var h32 [32]byte
	copy(h32[:], spkiHash)
	if !s.launcher.ContainerOwnsIdentity(name, h32) {
		s.jsonError(w, http.StatusForbidden, "spki_sha256 is not an identity minted for this container")
		return
	}
	preimage := make([]byte, 0, 96)
	preimage = append(preimage, spkiHash...)
	preimage = append(preimage, ctx...)
	preimage = append(preimage, hctx...)
	reportData := sha512.Sum512(preimage)
	quoteAt, err := trustedtime.Now()
	if err != nil {
		s.jsonError(w, http.StatusServiceUnavailable, "no trusted time for the quote: "+err.Error())
		return
	}
	quote, err := tdx.GetQuote(reportData)
	if err != nil {
		s.log.Warn("egress evidence quote failed", zap.String("container", name), zap.Error(err))
		s.jsonError(w, http.StatusServiceUnavailable, "quote provider unavailable")
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	_ = json.NewEncoder(w).Encode(map[string]any{
		"v":            ratls.ProtocolVersion,
		"tee":          "tdx",
		"quote":        base64.RawURLEncoding.EncodeToString(quote),
		"gpu_evidence": nil,
		"quote_time":   quoteAt.UTC().Format(ratls.QuoteTimeLayout),
	})
}

func b64urlDecode(s string) ([]byte, error) {
	return base64.RawURLEncoding.DecodeString(strings.TrimRight(s, "="))
}

// oneQuoteServer is a quote verification by s alone: the verifier asks its
// servers one at a time, so it can tell the owner's refusal from the
// platform's.
func oneQuoteServer(s ratls.AttestationServer) ratls.QuoteVerification {
	return ratls.QuoteVerification{Base: []ratls.AttestationServer{s}}
}

// quoteBearer is tok as a TokenSource, or none when it is empty.
func quoteBearer(tok string) ratls.TokenSource {
	if tok == "" {
		return nil
	}
	return ratls.StaticToken(tok)
}
