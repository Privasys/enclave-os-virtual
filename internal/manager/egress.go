package manager

import (
	"bufio"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	ratls "enclave-os-mini/clients/go/ratls"
	"go.uber.org/zap"

	"github.com/Privasys/enclave-os-virtual/internal/tdx"
	"github.com/Privasys/enclave-os-virtual/internal/trustedtime"
	"github.com/Privasys/enclave-os-virtual/internal/vaultkey"
)

// The keyless container identity. A container never holds the private key
// of its RA-TLS client identity: the manager keeps it (launcher.KeptIdentity)
// and acts for the container.
//
// Why: the evidence the manager quotes binds the identity's key (report_data
// commits to SHA-256(SPKI)), not the certificate's app id (OID 4.1) and code
// hash (OID 4.2). A container holding its key could sign a certificate for
// that key claiming another app's 4.1 and 4.2 and get genuine evidence for
// it; the ingress gate, the vaults and the control plane all trust those two
// OIDs. With the key kept here, only the manager can make a certificate for
// that SPKI, so the same SPKI-bound quote vouches for the OIDs again and no
// verifier changes.
//
// The two uses of the key, and the routes that replace handing it out:
//
//   - header evidence for an out-of-band call (control plane): the
//     certificate and a quote over SPKI, the caller's challenge and
//     HeaderIdentityHctx (POST /api/v1/egress-header-identity). No key needed.
//   - mutual RA-TLS to a vault or another app: the manager makes the
//     connection with the container's identity and its own evidence, and
//     hands the container a plaintext tunnel through it
//     (POST /api/v1/egress-connect, an HTTP upgrade). The container gets the
//     peer's leaf and evidence and verifies them itself, as it does today.
//
// The routes that hand the key out (egress-identity, vault-identity) stay
// until every caller has moved, then go.

const (
	// egressUpgrade is the Upgrade token of an egress tunnel.
	egressUpgrade = "privasys-egress/1"
	// Request headers of an egress tunnel.
	egressTargetHeader      = "X-Privasys-Egress-Target"      // host:port
	egressServerNameHeader  = "X-Privasys-Egress-Server-Name" // SNI, default the host
	egressAttestationHeader = "X-Privasys-Egress-Attestation" // challenge (default) | deterministic
	egressFramingHeader     = "X-Privasys-Egress-Framing"     // http (default) | raw
	// egressPeerHeader carries the peer's leaf and evidence on the 101.
	egressPeerHeader = "X-Privasys-Egress-Peer"
	// maxEgressTunnels bounds the open tunnels of one container.
	maxEgressTunnels = 64
	// egressDialTimeout bounds the connection and its attestation.
	egressDialTimeout = 15 * time.Second
)

// Test seams: the quote provider, the connect function and the target
// check. Production uses the real ones.
var (
	quoteTDX          = tdx.GetQuote
	egressConnect     = ratls.Connect
	egressTargetCheck = parseEgressTarget
)

// egressPeer is the peer a tunnel reached: its leaf (DER) and the evidence
// it presented on this connection. The container verifies it with
// ratls.VerifyEvidence before it sends a byte.
type egressPeer struct {
	V        int             `json:"v"`
	Leaf     []byte          `json:"leaf"`
	Chain    [][]byte        `json:"chain,omitempty"`
	Evidence *ratls.Evidence `json:"evidence"`
}

// keptCertificate presents the container's kept identity in a handshake.
func keptCertificate(id *vaultkey.Identity) func(*tls.CertificateRequestInfo) (*tls.Certificate, error) {
	return func(*tls.CertificateRequestInfo) (*tls.Certificate, error) { return id.Cert, nil }
}

// keptEvidence is the client evidence source of a connection the manager
// makes for a container: a quote over the kept identity's key, the server's
// context and the connection's exporter value. It quotes only for the
// identity it was built for.
func (s *Server) keptEvidence(name string, id *vaultkey.Identity) ratls.ClientEvidenceSource {
	return func(req ratls.ClientEvidenceRequest) (*ratls.ClientEvidence, error) {
		if sha256.Sum256(req.SPKIDER) != id.SPKIHash {
			return nil, errors.New("egress: evidence asked for a key other than the container's identity")
		}
		if len(req.Context) != ratls.ContextLen || len(req.Hctx) != ratls.HctxLen {
			return nil, errors.New("egress: malformed client context")
		}
		// Recomputed here rather than taken from the request.
		rd := ratls.ClientReportData(req.SPKIDER, req.Context, req.Hctx, nil)
		quote, quoteAt, err := s.quoteReportData(rd)
		if err != nil {
			s.log.Warn("egress evidence quote failed", zap.String("container", name), zap.Error(err))
			return nil, err
		}
		return &ratls.ClientEvidence{TEE: "tdx", Quote: quote, QuoteTime: quoteAt.UTC().Format(ratls.QuoteTimeLayout)}, nil
	}
}

// quoteReportData returns a TDX quote over rd (64 bytes) and the trusted
// time it was taken at.
func (s *Server) quoteReportData(rd []byte) ([]byte, time.Time, error) {
	if len(rd) != 64 {
		return nil, time.Time{}, fmt.Errorf("report_data is %d bytes, want 64", len(rd))
	}
	var reportData [64]byte
	copy(reportData[:], rd)
	quoteAt, err := trustedtime.Now()
	if err != nil {
		return nil, time.Time{}, fmt.Errorf("no trusted time for the quote: %w", err)
	}
	quote, err := quoteTDX(reportData)
	if err != nil {
		return nil, time.Time{}, fmt.Errorf("quote provider unavailable: %w", err)
	}
	return quote, quoteAt, nil
}

// handleHeaderIdentity serves POST /api/v1/egress-header-identity: the
// calling container's identity certificate and a quote over its key, the
// caller's 32-byte challenge and HeaderIdentityHctx, for one out-of-band call
// (the control plane's app-identity gate). The private key is not returned.
func (s *Server) handleHeaderIdentity(w http.ResponseWriter, r *http.Request) {
	name, ok := s.containerFromRequest(w, r)
	if !ok {
		return
	}
	var body struct {
		V         int    `json:"v"`
		Challenge string `json:"challenge"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 4096)).Decode(&body); err != nil || body.V != ratls.ProtocolVersion {
		s.jsonError(w, http.StatusBadRequest, "invalid JSON body")
		return
	}
	challenge, err := b64urlDecode(body.Challenge)
	if err != nil || len(challenge) != ratls.ContextLen {
		s.jsonError(w, http.StatusBadRequest, "challenge must be 32 bytes, base64url")
		return
	}
	id, err := s.launcher.KeptIdentity(name)
	if err != nil {
		s.log.Warn("header identity: no identity", zap.String("container", name), zap.Error(err))
		s.jsonError(w, http.StatusServiceUnavailable, "no identity for this container")
		return
	}
	leaf, err := x509.ParseCertificate(id.Cert.Certificate[0])
	if err != nil {
		s.jsonError(w, http.StatusInternalServerError, "identity certificate unreadable")
		return
	}
	rd := ratls.ClientReportData(leaf.RawSubjectPublicKeyInfo, challenge, ratls.HeaderIdentityHctx[:], nil)
	quote, quoteAt, err := s.quoteReportData(rd)
	if err != nil {
		s.log.Warn("header identity quote failed", zap.String("container", name), zap.Error(err))
		s.jsonError(w, http.StatusServiceUnavailable, "quote unavailable")
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	_ = json.NewEncoder(w).Encode(map[string]any{
		"v":          ratls.ProtocolVersion,
		"cert_pem":   string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: id.Cert.Certificate[0]})),
		"tee":        "tdx",
		"quote":      base64.RawURLEncoding.EncodeToString(quote),
		"quote_time": quoteAt.UTC().Format(ratls.QuoteTimeLayout),
	})
}

// egressTunnels counts each container's open tunnels.
type egressTunnels struct {
	mu   sync.Mutex
	open map[string]int
}

func (t *egressTunnels) take(name string) bool {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.open == nil {
		t.open = map[string]int{}
	}
	if t.open[name] >= maxEgressTunnels {
		return false
	}
	t.open[name]++
	return true
}

func (t *egressTunnels) give(name string) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.open[name] <= 1 {
		delete(t.open, name)
		return
	}
	t.open[name]--
}

// parseEgressTarget reads host:port and refuses a target the manager must
// not dial for a container: a loopback, unspecified, link-local or multicast
// address, or a localhost name. A container reaches everything else as
// before; the manager adds only the identity, never its own position.
func parseEgressTarget(v string) (string, int, error) {
	host, portStr, err := net.SplitHostPort(strings.TrimSpace(v))
	if err != nil || host == "" {
		return "", 0, errors.New("target must be host:port")
	}
	port, err := strconv.Atoi(portStr)
	if err != nil || port < 1 || port > 65535 {
		return "", 0, errors.New("target port must be 1-65535")
	}
	lh := strings.TrimSuffix(strings.ToLower(host), ".")
	if lh == "localhost" || strings.HasSuffix(lh, ".localhost") {
		return "", 0, errors.New("target is this machine")
	}
	if ip := net.ParseIP(host); ip != nil {
		if ip.IsLoopback() || ip.IsUnspecified() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() || ip.IsMulticast() || ip.IsInterfaceLocalMulticast() {
			return "", 0, errors.New("target address is not reachable through the egress tunnel")
		}
	}
	return host, port, nil
}

// handleEgressConnect serves POST /api/v1/egress-connect: an HTTP upgrade to
// privasys-egress/1. The manager connects to the target with mutual RA-TLS,
// presenting the container's kept identity and its own evidence, answers 101
// with the peer's leaf and evidence (X-Privasys-Egress-Peer, base64url JSON),
// and then relays plaintext both ways. The container verifies the peer with
// ratls.VerifyEvidence before it sends anything; the manager has checked the
// chain to the Privasys anchors (ratls.Connect) and bound the evidence to
// this connection.
func (s *Server) handleEgressConnect(w http.ResponseWriter, r *http.Request) {
	name, ok := s.containerFromRequest(w, r)
	if !ok {
		return
	}
	if !strings.EqualFold(strings.TrimSpace(r.Header.Get("Upgrade")), egressUpgrade) {
		w.Header().Set("Upgrade", egressUpgrade)
		s.jsonError(w, http.StatusUpgradeRequired, "send Upgrade: "+egressUpgrade)
		return
	}
	host, port, err := egressTargetCheck(r.Header.Get(egressTargetHeader))
	if err != nil {
		s.jsonError(w, http.StatusBadRequest, "egress: "+err.Error())
		return
	}
	serverName := strings.TrimSpace(r.Header.Get(egressServerNameHeader))
	if serverName == "" {
		serverName = host
	}
	opts := &ratls.Options{ServerName: serverName, Timeout: egressDialTimeout}
	switch strings.ToLower(strings.TrimSpace(r.Header.Get(egressAttestationHeader))) {
	case "", "challenge":
		opts.Attestation = ratls.AttestationChallenge
	case "deterministic":
		opts.Attestation = ratls.AttestationDeterministic
	default:
		s.jsonError(w, http.StatusBadRequest, "egress: attestation is challenge or deterministic")
		return
	}
	switch strings.ToLower(strings.TrimSpace(r.Header.Get(egressFramingHeader))) {
	case "", "http":
		opts.Framing = ratls.FramingHTTP
	case "raw":
		opts.Framing = ratls.FramingRaw
	default:
		s.jsonError(w, http.StatusBadRequest, "egress: framing is http or raw")
		return
	}
	if !s.egress.take(name) {
		s.jsonError(w, http.StatusTooManyRequests, fmt.Sprintf("egress: at most %d open tunnels per container", maxEgressTunnels))
		return
	}
	released := false
	release := func() {
		if !released {
			released = true
			s.egress.give(name)
		}
	}
	defer release()

	id, err := s.launcher.KeptIdentity(name)
	if err != nil {
		s.log.Warn("egress: no identity", zap.String("container", name), zap.Error(err))
		s.jsonError(w, http.StatusServiceUnavailable, "no identity for this container")
		return
	}
	opts.GetClientCertificate = keptCertificate(id)
	opts.ClientEvidence = s.keptEvidence(name, id)
	cli, err := egressConnect(host, port, opts)
	if err != nil {
		s.log.Info("egress connect failed", zap.String("container", name), zap.String("target", host), zap.Int("port", port), zap.Error(err))
		s.jsonError(w, http.StatusBadGateway, "egress: "+err.Error())
		return
	}
	chain := cli.PeerCertificatesDER()
	if len(chain) == 0 {
		cli.Close()
		s.jsonError(w, http.StatusBadGateway, "egress: the peer presented no certificate")
		return
	}
	peer, err := json.Marshal(egressPeer{V: 1, Leaf: chain[0], Chain: chain[1:], Evidence: cli.Evidence()})
	if err != nil {
		cli.Close()
		s.jsonError(w, http.StatusInternalServerError, "egress: peer evidence unencodable")
		return
	}

	conn, brw, err := http.NewResponseController(w).Hijack()
	if err != nil {
		cli.Close()
		s.jsonError(w, http.StatusInternalServerError, "egress: the connection cannot be upgraded")
		return
	}
	_ = conn.SetDeadline(time.Time{})
	if _, err := fmt.Fprintf(brw, "HTTP/1.1 101 Switching Protocols\r\nUpgrade: %s\r\nConnection: Upgrade\r\n%s: %s\r\n\r\n",
		egressUpgrade, egressPeerHeader, base64.RawURLEncoding.EncodeToString(peer)); err != nil || brw.Flush() != nil {
		conn.Close()
		cli.Close()
		return
	}
	s.log.Info("egress tunnel open", zap.String("container", name), zap.String("target", host), zap.Int("port", port))
	// The tunnel owns the slot from here; it gives it back when it ends.
	released = true
	go func() {
		defer s.egress.give(name)
		relayEgress(conn, brw.Reader, cli.Conn())
		s.log.Info("egress tunnel closed", zap.String("container", name), zap.String("target", host), zap.Int("port", port))
	}()
}

// relayEgress copies between the container's connection (with whatever it
// sent ahead, buffered in br) and the attested connection, and closes both
// when either side ends.
func relayEgress(local net.Conn, br *bufio.Reader, remote net.Conn) {
	done := make(chan struct{}, 2)
	go func() {
		_, _ = io.Copy(remote, br)
		done <- struct{}{}
	}()
	go func() {
		_, _ = io.Copy(local, remote)
		done <- struct{}{}
	}()
	<-done
	local.Close()
	remote.Close()
	<-done
}
