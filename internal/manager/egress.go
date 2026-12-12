package manager

import (
	"bufio"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/binary"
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
	"sync/atomic"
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
	egressContextHeader     = "X-Privasys-Egress-Context"     // optional 32-byte challenge, base64url
	// maxEgressPeerFrame bounds the peer frame sent after the 101.
	maxEgressPeerFrame = 1 << 20
	// maxEgressTunnels bounds the open tunnels of one container.
	maxEgressTunnels = 64
	// egressDialTimeout bounds the connection and its attestation.
	egressDialTimeout = 15 * time.Second
	// egressHalfCloseIdle bounds how long a half-open tunnel may go without a
	// byte before it is closed: the other side's answer may stream for as
	// long as it keeps flowing.
	egressHalfCloseIdle = 2 * time.Minute
	// maxEgressAddresses bounds the addresses tried for one target, and
	// egressConnectBudget the time all the attempts may take.
	maxEgressAddresses  = 4
	egressConnectBudget = 45 * time.Second
)

// Test seams: the quote provider, the connect function and the target
// check. Production uses the real ones.
var (
	quoteTDX          = tdx.GetQuote
	egressConnect     = ratls.Connect
	egressTargetCheck = resolveEgressTarget
)

// egressPeer is the peer a tunnel reached, sent as the first frame after
// the 101 (u32 big-endian length, then this JSON): its leaf and chain (DER,
// base64url) and the evidence it presented on this connection. The
// container verifies it with ratls.VerifyEvidence before it sends a byte.
// Hctx is this connection's exporter value, computed by the manager's TLS
// stack: the container cannot compute it (it does not hold the connection)
// and trusts the manager for it, as it trusts the manager for everything
// else in its enclave.
type egressPeer struct {
	V        int            `json:"v"`
	Leaf     string         `json:"leaf"`
	Chain    []string       `json:"chain,omitempty"`
	Evidence egressEvidence `json:"evidence"`
}

// egressEvidence is ratls.Evidence on the wire; byte fields base64url.
type egressEvidence struct {
	Mode                   string `json:"mode"`
	TEE                    string `json:"tee"`
	Quote                  string `json:"quote"`
	GPUEvidence            string `json:"gpu_evidence,omitempty"`
	QuoteTime              string `json:"quote_time,omitempty"`
	Context                string `json:"context,omitempty"`
	Hctx                   string `json:"hctx,omitempty"`
	ClientEvidenceRequired bool   `json:"client_evidence_required,omitempty"`
	ClientContext          string `json:"client_context,omitempty"`
}

func encodeEgressPeer(chain [][]byte, ev *ratls.Evidence) ([]byte, error) {
	b := base64.RawURLEncoding.EncodeToString
	p := egressPeer{V: 1, Leaf: b(chain[0])}
	for _, c := range chain[1:] {
		p.Chain = append(p.Chain, b(c))
	}
	if ev == nil {
		return nil, errors.New("the peer presented no evidence")
	}
	p.Evidence = egressEvidence{
		Mode: ev.Mode.String(), TEE: ev.TEE, Quote: b(ev.Quote), QuoteTime: ev.QuoteTimeRaw,
		Context: b(ev.Context), Hctx: b(ev.Hctx),
		ClientEvidenceRequired: ev.ClientEvidenceRequired, ClientContext: b(ev.ClientContext),
	}
	if len(ev.GPUEvidence) > 0 {
		p.Evidence.GPUEvidence = b(ev.GPUEvidence)
	}
	raw, err := json.Marshal(p)
	if err != nil {
		return nil, err
	}
	if len(raw) > maxEgressPeerFrame {
		return nil, fmt.Errorf("peer frame is %d bytes", len(raw))
	}
	frame := make([]byte, 4, 4+len(raw))
	binary.BigEndian.PutUint32(frame, uint32(len(raw)))
	return append(frame, raw...), nil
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

// refusedRanges are refused besides the standard predicates: shared address
// space (RFC 6598), benchmarking (RFC 2544), the reserved class E, and the
// NAT64 well-known prefix (which could map to any IPv4 address).
var refusedRanges = func() []*net.IPNet {
	var out []*net.IPNet
	for _, c := range []string{"100.64.0.0/10", "198.18.0.0/15", "240.0.0.0/4", "64:ff9b::/96"} {
		_, n, _ := net.ParseCIDR(c)
		out = append(out, n)
	}
	return out
}()

// resolveEgressTarget reads host:port, resolves the host here, and refuses
// it when any address it resolves to is one the manager must not dial for a
// container: loopback, unspecified, link-local (cloud metadata), multicast,
// private and shared ranges (the container bridge among them: the manager
// dials from outside the bridge's isolation), and this machine's own
// addresses. It returns the name (the SNI) and the checked addresses, which
// are the ones dialled, so a name cannot resolve differently between the
// check and the connection. A zone (%) is refused. A name that does not
// resolve and one that resolves somewhere refused get the same answer: the
// manager's resolver sees names a container's cannot.
func resolveEgressTarget(ctx context.Context, v string) (string, []net.IP, int, error) {
	host, portStr, err := net.SplitHostPort(strings.TrimSpace(v))
	if err != nil || host == "" {
		return "", nil, 0, errors.New("target must be host:port")
	}
	if strings.ContainsRune(host, '%') {
		return "", nil, 0, errors.New("target must not carry a zone")
	}
	port, err := strconv.Atoi(portStr)
	if err != nil || port < 1 || port > 65535 {
		return "", nil, 0, errors.New("target port must be 1-65535")
	}
	lh := strings.TrimSuffix(strings.ToLower(host), ".")
	if lh == "localhost" || strings.HasSuffix(lh, ".localhost") {
		return "", nil, 0, errors.New("target is this machine")
	}
	var ips []net.IP
	if ip := net.ParseIP(host); ip != nil {
		ips = []net.IP{ip}
	} else {
		rctx, cancel := context.WithTimeout(ctx, 5*time.Second)
		addrs, err := net.DefaultResolver.LookupIPAddr(rctx, host)
		cancel()
		if err != nil || len(addrs) == 0 {
			return "", nil, 0, errEgressUnreachable
		}
		for _, a := range addrs {
			if a.Zone != "" {
				return "", nil, 0, errEgressUnreachable
			}
			ips = append(ips, a.IP)
		}
	}
	for _, ip := range ips {
		if egressAddressRefused(ip) {
			return "", nil, 0, errEgressUnreachable
		}
	}
	return host, ips, port, nil
}

var errEgressUnreachable = errors.New("target is not reachable through the egress tunnel")

// dialHost is ip as ratls.Connect's host argument: an IPv6 address in
// brackets, since the client joins host and port with a colon.
func dialHost(ip net.IP) string {
	if ip.To4() == nil {
		return "[" + ip.String() + "]"
	}
	return ip.String()
}

// egressAddressRefused reports an address the manager never dials for a
// container.
func egressAddressRefused(ip net.IP) bool {
	if v4 := ip.To4(); v4 != nil {
		ip = v4
	}
	if ip.IsLoopback() || ip.IsUnspecified() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() ||
		ip.IsMulticast() || ip.IsInterfaceLocalMulticast() || ip.IsPrivate() ||
		(bridgeSubnet != nil && bridgeSubnet.Contains(ip)) {
		return true
	}
	for _, n := range refusedRanges {
		if n.Contains(ip) {
			return true
		}
	}
	addrs, err := net.InterfaceAddrs()
	if err != nil {
		return true
	}
	for _, a := range addrs {
		if n, ok := a.(*net.IPNet); ok && n.IP.Equal(ip) {
			return true
		}
	}
	return false
}

// handleEgressConnect serves POST /api/v1/egress-connect: an HTTP upgrade to
// privasys-egress/1. The manager connects to the target with mutual RA-TLS,
// presenting the container's kept identity and its own evidence, answers 101,
// sends the peer's leaf and evidence as the first frame (egressPeer), and then
// relays plaintext both ways. The container verifies the peer with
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
	// The upgrade carries no body: anything sent ahead would reach the peer.
	if r.ContentLength > 0 || len(r.TransferEncoding) > 0 {
		s.jsonError(w, http.StatusBadRequest, "egress: the upgrade request carries no body")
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

	host, ips, port, err := egressTargetCheck(r.Context(), r.Header.Get(egressTargetHeader))
	if err != nil {
		s.jsonError(w, http.StatusBadRequest, "egress: "+err.Error())
		return
	}
	serverName := strings.TrimSpace(r.Header.Get(egressServerNameHeader))
	if serverName == "" {
		serverName = host
	}
	// Every target is an attested Privasys enclave, so the manager offers only
	// the hybrid post-quantum key exchange and fails a classical handshake
	// (mutual RA-TLS is post-quantum, decided 2026-12-12). The container trusts
	// the manager to make this connection, so the manager enforces it.
	opts := &ratls.Options{ServerName: serverName, Timeout: egressDialTimeout, KeyExchange: ratls.KeyExchangeRequireHybrid}
	switch strings.ToLower(strings.TrimSpace(r.Header.Get(egressAttestationHeader))) {
	case "", "challenge":
		opts.Attestation = ratls.AttestationChallenge
	case "deterministic":
		opts.Attestation = ratls.AttestationDeterministic
	default:
		s.jsonError(w, http.StatusBadRequest, "egress: attestation is challenge or deterministic")
		return
	}
	if v := strings.TrimSpace(r.Header.Get(egressContextHeader)); v != "" {
		c, err := b64urlDecode(v)
		if err != nil || len(c) != ratls.ContextLen {
			s.jsonError(w, http.StatusBadRequest, "egress: context must be 32 bytes, base64url")
			return
		}
		if opts.Attestation != ratls.AttestationChallenge {
			s.jsonError(w, http.StatusBadRequest, "egress: a context needs challenge attestation")
			return
		}
		opts.Context = c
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

	id, err := s.launcher.KeptIdentity(name)
	if err != nil {
		s.log.Warn("egress: no identity", zap.String("container", name), zap.Error(err))
		s.jsonError(w, http.StatusServiceUnavailable, "no identity for this container")
		return
	}
	opts.GetClientCertificate = keptCertificate(id)
	opts.ClientEvidence = s.keptEvidence(name, id)
	var cli *ratls.Client
	if len(ips) > maxEgressAddresses {
		ips = ips[:maxEgressAddresses]
	}
	deadline := time.Now().Add(egressConnectBudget)
	for _, ip := range ips {
		if time.Now().After(deadline) {
			break
		}
		cli, err = egressConnect(dialHost(ip), port, opts)
		if err == nil {
			break
		}
		// The detail stays in the log: returned, it would tell a container
		// which ports answer where.
		s.log.Info("egress connect failed", zap.String("container", name), zap.String("target", host), zap.String("ip", ip.String()), zap.Int("port", port), zap.Error(err))
	}
	if cli == nil {
		s.jsonError(w, http.StatusBadGateway, "egress: the target could not be reached or did not attest")
		return
	}
	chain := cli.PeerCertificatesDER()
	if len(chain) == 0 {
		cli.Close()
		s.jsonError(w, http.StatusBadGateway, "egress: the peer presented no certificate")
		return
	}
	frame, err := encodeEgressPeer(chain, cli.Evidence())
	if err != nil {
		cli.Close()
		s.log.Info("egress: peer frame", zap.String("container", name), zap.Error(err))
		s.jsonError(w, http.StatusBadGateway, "egress: the target's evidence cannot be handed over")
		return
	}

	conn, brw, err := http.NewResponseController(w).Hijack()
	if err != nil {
		cli.Close()
		s.jsonError(w, http.StatusInternalServerError, "egress: the connection cannot be upgraded")
		return
	}
	_ = conn.SetDeadline(time.Time{})
	if _, err := fmt.Fprintf(brw, "HTTP/1.1 101 Switching Protocols\r\nUpgrade: %s\r\nConnection: Upgrade\r\n\r\n", egressUpgrade); err != nil {
		conn.Close()
		cli.Close()
		return
	}
	if _, err := brw.Write(frame); err != nil || brw.Flush() != nil {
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
// sent ahead, buffered in br) and the attested connection. A side that ends
// cleanly half-closes the other, so a container that shuts down its write
// side still reads the answer, for as long as bytes keep flowing (the tunnel
// closes after egressHalfCloseIdle without one); a side that ends in an error
// closes both at once.
func relayEgress(local net.Conn, br *bufio.Reader, remote net.Conn) {
	var last atomic.Int64
	last.Store(time.Now().UnixNano())
	done := make(chan error, 2)
	go func() {
		_, err := io.Copy(activityWriter{remote, &last}, br)
		if err == nil {
			closeWrite(remote)
		}
		done <- err
	}()
	go func() {
		_, err := io.Copy(activityWriter{local, &last}, remote)
		if err == nil {
			closeWrite(local)
		}
		done <- err
	}()
	if err := <-done; err == nil {
		tick := time.NewTicker(egressHalfCloseIdle / 8)
		defer tick.Stop()
	wait:
		for {
			select {
			case <-done:
				break wait
			case <-tick.C:
				if time.Since(time.Unix(0, last.Load())) > egressHalfCloseIdle {
					break wait
				}
			}
		}
	}
	local.Close()
	remote.Close()
}

// activityWriter records the time of every write through it.
type activityWriter struct {
	w    io.Writer
	last *atomic.Int64
}

func (a activityWriter) Write(p []byte) (int, error) {
	a.last.Store(time.Now().UnixNano())
	return a.w.Write(p)
}

// closeWrite half-closes c when it can, and closes it otherwise.
func closeWrite(c net.Conn) {
	if cw, ok := c.(interface{ CloseWrite() error }); ok && cw.CloseWrite() == nil {
		return
	}
	c.Close()
}
