//go:build testhooks

package manager

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"encoding/pem"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	ratls "enclave-os-mini/clients/go/ratls"
	"go.uber.org/zap"

	"github.com/Privasys/enclave-os-virtual/internal/launcher"
)

const (
	egName  = "app1"
	egToken = "token-app1"
)

var (
	egDigest = bytes.Repeat([]byte{0x42}, 32)
	egAppID  = bytes.Repeat([]byte{0x07}, 16)
)

// fakeQuotes replaces the TDX quote provider: it records each report_data
// and returns a well-formed v4 quote carrying it.
func fakeQuotes(t *testing.T) *[][]byte {
	t.Helper()
	var mu sync.Mutex
	seen := &[][]byte{}
	old := quoteTDX
	quoteTDX = func(rd [64]byte) ([]byte, error) {
		mu.Lock()
		*seen = append(*seen, append([]byte(nil), rd[:]...))
		mu.Unlock()
		raw := make([]byte, ratls.TDXQuoteMinSize)
		raw[0] = 4
		copy(raw[ratls.TDXQuoteReportDataOff:ratls.TDXQuoteReportDataEnd], rd[:])
		return raw, nil
	}
	t.Cleanup(func() { quoteTDX = old })
	return seen
}

func egServer(t *testing.T) (*Server, *launcher.Launcher) {
	t.Helper()
	log := zap.NewNop()
	l := launcher.New(launcher.Config{}, log)
	launcher.RegisterContainerIdentityForTest(l, egName, egToken, egDigest, egAppID)
	return &Server{log: log, launcher: l}, l
}

func inEnclaveReq(method, path string, body io.Reader) *http.Request {
	r := httptest.NewRequest(method, path, body)
	r.RemoteAddr = "127.0.0.1:40000"
	r.Header.Set("Authorization", "Bearer "+egToken)
	return r
}

// The header identity route returns the certificate and a quote over its key,
// the challenge and HeaderIdentityHctx, and never the private key.
func TestHeaderIdentityHandsOutNoKey(t *testing.T) {
	seen := fakeQuotes(t)
	s, _ := egServer(t)
	challenge := bytes.Repeat([]byte{9}, ratls.ContextLen)
	body, _ := json.Marshal(map[string]any{"v": ratls.ProtocolVersion, "challenge": base64.RawURLEncoding.EncodeToString(challenge)})
	rec := httptest.NewRecorder()
	s.handleHeaderIdentity(rec, inEnclaveReq("POST", "/api/v1/egress-header-identity", bytes.NewReader(body)))
	if rec.Code != http.StatusOK {
		t.Fatalf("status %d: %s", rec.Code, rec.Body)
	}
	raw := rec.Body.String()
	if strings.Contains(raw, "PRIVATE KEY") || strings.Contains(raw, "key_pem") {
		t.Fatal("the response carries a private key")
	}
	var out struct {
		CertPEM string `json:"cert_pem"`
		Quote   string `json:"quote"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
		t.Fatal(err)
	}
	blk, _ := pem.Decode([]byte(out.CertPEM))
	if blk == nil {
		t.Fatal("no certificate")
	}
	leaf, err := x509.ParseCertificate(blk.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	want := ratls.ClientReportData(leaf.RawSubjectPublicKeyInfo, challenge, ratls.HeaderIdentityHctx[:], nil)
	if len(*seen) != 1 || !bytes.Equal((*seen)[0], want) {
		t.Fatal("the quote is not over SPKI, challenge and HeaderIdentityHctx")
	}

	// A second call reuses the kept identity.
	rec = httptest.NewRecorder()
	s.handleHeaderIdentity(rec, inEnclaveReq("POST", "/api/v1/egress-header-identity", bytes.NewReader(body)))
	var again struct {
		CertPEM string `json:"cert_pem"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &again)
	if again.CertPEM != out.CertPEM {
		t.Error("a live kept identity was not reused")
	}

	// No container token, or a caller outside the enclave: refused.
	r := httptest.NewRequest("POST", "/api/v1/egress-header-identity", bytes.NewReader(body))
	r.RemoteAddr = "127.0.0.1:40000"
	rec = httptest.NewRecorder()
	s.handleHeaderIdentity(rec, r)
	if rec.Code != http.StatusUnauthorized {
		t.Errorf("no token: %d", rec.Code)
	}
	r = inEnclaveReq("POST", "/api/v1/egress-header-identity", bytes.NewReader(body))
	r.RemoteAddr = "203.0.113.5:40000"
	rec = httptest.NewRecorder()
	s.handleHeaderIdentity(rec, r)
	if rec.Code != http.StatusForbidden {
		t.Errorf("outside caller: %d", rec.Code)
	}
}

// The evidence source quotes only for the identity it was built for, and
// recomputes report_data itself.
func TestKeptEvidenceQuotesOnlyItsOwnKey(t *testing.T) {
	seen := fakeQuotes(t)
	s, l := egServer(t)
	id, err := l.KeptIdentity(egName)
	if err != nil {
		t.Fatal(err)
	}
	leaf, _ := x509.ParseCertificate(id.Cert.Certificate[0])
	src := s.keptEvidence(egName, id)
	ctx := bytes.Repeat([]byte{1}, ratls.ContextLen)
	hctx := bytes.Repeat([]byte{2}, ratls.HctxLen)

	other, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	otherSPKI, _ := x509.MarshalPKIXPublicKey(&other.PublicKey)
	if _, err := src(ratls.ClientEvidenceRequest{SPKIDER: otherSPKI, Context: ctx, Hctx: hctx}); err == nil {
		t.Fatal("evidence was quoted for a key other than the container's")
	}
	if len(*seen) != 0 {
		t.Fatal("a quote was taken for a foreign key")
	}
	if _, err := src(ratls.ClientEvidenceRequest{SPKIDER: leaf.RawSubjectPublicKeyInfo, Context: ctx, Hctx: hctx, ReportData: make([]byte, 64)}); err != nil {
		t.Fatal(err)
	}
	if want := ratls.ClientReportData(leaf.RawSubjectPublicKeyInfo, ctx, hctx, nil); !bytes.Equal((*seen)[0], want) {
		t.Fatal("report_data was taken from the request instead of recomputed")
	}
}

func TestDialHostBracketsIPv6(t *testing.T) {
	if got := dialHost(net.ParseIP("2606:4700:4700::1111")); got != "[2606:4700:4700::1111]" {
		t.Errorf("IPv6: %q", got)
	}
	if got := dialHost(net.ParseIP("1.1.1.1")); got != "1.1.1.1" {
		t.Errorf("IPv4: %q", got)
	}
}

func TestEgressTargets(t *testing.T) {
	ctx := context.Background()
	for _, bad := range []string{"", "host", "1.1.1.1:0", "1.1.1.1:70000", "localhost:443", "a.localhost:443",
		"127.0.0.1:443", "[::1]:443", "[::1%lo]:443", "[::ffff:127.0.0.1]:443", "[::ffff:169.254.169.254]:443",
		"0.0.0.0:443", "169.254.169.254:80", "[fe80::1]:443", "[fe80::1%eth0]:443", "224.0.0.1:443",
		"10.88.0.5:443", "10.88.0.1:443", "192.168.1.1:443", "172.16.0.1:443", "100.64.0.1:443", "[fd00::1]:443",
		"198.18.0.1:443", "240.0.0.1:443", "[64:ff9b::a9fe:a9fe]:443"} {
		if _, _, _, err := resolveEgressTarget(ctx, bad); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
	for _, ok := range []string{"34.155.4.106:443", "1.1.1.1:8443", "[2606:4700:4700::1111]:443"} {
		if _, _, _, err := resolveEgressTarget(ctx, ok); err != nil {
			t.Errorf("%q refused: %v", ok, err)
		}
	}
}

// egPeer is a loopback RA-TLS server that asks for a client certificate and
// records the one presented.
type egPeer struct {
	port     int
	caPath   string
	leafDER  []byte
	mu       sync.Mutex
	clientPK []byte
}

func startEgPeer(t *testing.T) *egPeer {
	t.Helper()
	caKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	caTmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "test anchor"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
	caDER, _ := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, &caKey.PublicKey, caKey)
	ca, _ := x509.ParseCertificate(caDER)
	leafKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	leafTmpl := &x509.Certificate{SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: "peer.test"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	leafDER, _ := x509.CreateCertificate(rand.Reader, leafTmpl, ca, &leafKey.PublicKey, caKey)
	caPath := filepath.Join(t.TempDir(), "anchor.pem")
	if err := os.WriteFile(caPath, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER}), 0o600); err != nil {
		t.Fatal(err)
	}
	p := &egPeer{caPath: caPath, leafDER: leafDER}
	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		if r.TLS != nil && len(r.TLS.PeerCertificates) > 0 {
			p.mu.Lock()
			p.clientPK = r.TLS.PeerCertificates[0].RawSubjectPublicKeyInfo
			p.mu.Unlock()
		}
		w.Header().Set("Content-Type", "application/json")
		if r.URL.Path == ratls.AttestPath {
			raw := make([]byte, ratls.TDXQuoteMinSize)
			raw[0] = 4
			json.NewEncoder(w).Encode(map[string]any{
				"v": ratls.ProtocolVersion, "mode": "deterministic", "tee": "tdx",
				"quote":      base64.RawURLEncoding.EncodeToString(raw),
				"quote_time": time.Now().UTC().Format(ratls.QuoteTimeLayout), "client_evidence": "none",
			})
			return
		}
		w.Write([]byte(`{"hello":"` + r.URL.Path + `"}`))
	})
	ln, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{
		MinVersion:   tls.VersionTLS13,
		NextProtos:   []string{"http/1.1"},
		ClientAuth:   tls.RequestClientCert,
		Certificates: []tls.Certificate{{Certificate: [][]byte{leafDER, caDER}, PrivateKey: leafKey}},
	})
	if err != nil {
		t.Fatal(err)
	}
	srv := &http.Server{Handler: mux}
	go srv.Serve(ln)
	t.Cleanup(func() { srv.Close() })
	p.port = ln.Addr().(*net.TCPAddr).Port
	return p
}

// The tunnel: the manager connects with the container's kept identity, hands
// back the peer's leaf and evidence on the 101, and relays plaintext.
func TestEgressTunnelPresentsTheKeptIdentity(t *testing.T) {
	fakeQuotes(t)
	peer := startEgPeer(t)
	oldConnect, oldCheck := egressConnect, egressTargetCheck
	egressConnect = func(host string, port int, o *ratls.Options) (*ratls.Client, error) {
		o.CACertPath = peer.caPath
		if o.KeyExchange != ratls.KeyExchangeRequireHybrid {
			t.Errorf("the manager dials a peer enclave without requiring the hybrid key exchange")
		}
		return ratls.Connect(host, port, o)
	}
	egressTargetCheck = func(_ context.Context, v string) (string, []net.IP, int, error) {
		h, p, err := net.SplitHostPort(v)
		if err != nil {
			return "", nil, 0, err
		}
		n, _ := strconv.Atoi(p)
		return h, []net.IP{net.ParseIP(h)}, n, nil
	}
	t.Cleanup(func() { egressConnect, egressTargetCheck = oldConnect, oldCheck })

	s, l := egServer(t)
	ts := httptest.NewServer(http.HandlerFunc(s.handleEgressConnect))
	defer ts.Close()

	conn, err := net.Dial("tcp", ts.Listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	req, _ := http.NewRequest("POST", ts.URL+"/api/v1/egress-connect", nil)
	req.Header.Set("Authorization", "Bearer "+egToken)
	req.Header.Set("Connection", "Upgrade")
	req.Header.Set("Upgrade", egressUpgrade)
	req.Header.Set(egressTargetHeader, "127.0.0.1:"+strconv.Itoa(peer.port))
	req.Header.Set(egressServerNameHeader, "peer.test")
	req.Header.Set(egressAttestationHeader, "deterministic")
	if err := req.Write(conn); err != nil {
		t.Fatal(err)
	}
	br := bufio.NewReader(conn)
	resp, err := http.ReadResponse(br, req)
	if err != nil {
		t.Fatal(err)
	}
	if resp.StatusCode != http.StatusSwitchingProtocols {
		b, _ := io.ReadAll(resp.Body)
		t.Fatalf("status %d: %s", resp.StatusCode, b)
	}
	// The peer comes as the first frame after the 101.
	var n [4]byte
	if _, err := io.ReadFull(br, n[:]); err != nil {
		t.Fatal(err)
	}
	rawPeer := make([]byte, binary.BigEndian.Uint32(n[:]))
	if _, err := io.ReadFull(br, rawPeer); err != nil {
		t.Fatal(err)
	}
	var got egressPeer
	if err := json.Unmarshal(rawPeer, &got); err != nil {
		t.Fatal(err)
	}
	leafDER, _ := base64.RawURLEncoding.DecodeString(got.Leaf)
	if !bytes.Equal(leafDER, peer.leafDER) || got.Evidence.TEE != "tdx" || got.Evidence.Mode != "deterministic" || got.Evidence.Quote == "" {
		t.Fatalf("peer frame: leaf match %v, evidence %+v", bytes.Equal(leafDER, peer.leafDER), got.Evidence)
	}

	// Plain HTTP through the tunnel reaches the peer.
	inner, _ := http.NewRequest("GET", "http://peer.test/x", nil)
	if err := inner.Write(conn); err != nil {
		t.Fatal(err)
	}
	ir, err := http.ReadResponse(br, inner)
	if err != nil {
		t.Fatal(err)
	}
	b, _ := io.ReadAll(ir.Body)
	if !strings.Contains(string(b), `"/x"`) {
		t.Fatalf("through the tunnel: %s", b)
	}

	// The peer saw the container's kept identity.
	id, err := l.KeptIdentity(egName)
	if err != nil {
		t.Fatal(err)
	}
	leaf, _ := x509.ParseCertificate(id.Cert.Certificate[0])
	peer.mu.Lock()
	pk := peer.clientPK
	peer.mu.Unlock()
	if sha256.Sum256(pk) != sha256.Sum256(leaf.RawSubjectPublicKeyInfo) {
		t.Fatal("the peer was not shown the container's kept identity")
	}
}

func TestEgressConnectRefusals(t *testing.T) {
	s, _ := egServer(t)
	for name, h := range map[string]map[string]string{
		"no upgrade":  {egressTargetHeader: "1.1.1.1:443"},
		"bad target":  {"Upgrade": egressUpgrade, egressTargetHeader: "127.0.0.1:443"},
		"bad framing": {"Upgrade": egressUpgrade, egressTargetHeader: "1.1.1.1:443", egressFramingHeader: "smoke"},
		"bad attest":  {"Upgrade": egressUpgrade, egressTargetHeader: "1.1.1.1:443", egressAttestationHeader: "none"},
		"bad context": {"Upgrade": egressUpgrade, egressTargetHeader: "1.1.1.1:443", egressContextHeader: "abc"},
		"context, deterministic": {"Upgrade": egressUpgrade, egressTargetHeader: "1.1.1.1:443", egressAttestationHeader: "deterministic",
			egressContextHeader: base64.RawURLEncoding.EncodeToString(make([]byte, 32))},
	} {
		r := inEnclaveReq("POST", "/api/v1/egress-connect", nil)
		for k, v := range h {
			r.Header.Set(k, v)
		}
		rec := httptest.NewRecorder()
		s.handleEgressConnect(rec, r)
		if rec.Code < 400 {
			t.Errorf("%s: %d", name, rec.Code)
		}
	}
	// The tunnel cap.
	for i := 0; i < maxEgressTunnels; i++ {
		if !s.egress.take(egName) {
			t.Fatalf("slot %d refused", i)
		}
	}
	r := inEnclaveReq("POST", "/api/v1/egress-connect", nil)
	r.Header.Set("Upgrade", egressUpgrade)
	r.Header.Set(egressTargetHeader, "1.1.1.1:443")
	rec := httptest.NewRecorder()
	s.handleEgressConnect(rec, r)
	if rec.Code != http.StatusTooManyRequests {
		t.Errorf("past the cap: %d", rec.Code)
	}
	// A body on the upgrade would reach the peer: refused.
	r = inEnclaveReq("POST", "/api/v1/egress-connect", strings.NewReader("x"))
	r.Header.Set("Upgrade", egressUpgrade)
	r.Header.Set(egressTargetHeader, "1.1.1.1:443")
	rec = httptest.NewRecorder()
	s.handleEgressConnect(rec, r)
	if rec.Code != http.StatusBadRequest {
		t.Errorf("a body on the upgrade: %d", rec.Code)
	}
}

// An unloaded container's identities go with it.
func TestUnloadDropsKeptIdentities(t *testing.T) {
	_, l := egServer(t)
	id, err := l.KeptIdentity(egName)
	if err != nil {
		t.Fatal(err)
	}
	if !l.ContainerOwnsIdentity(egName, id.SPKIHash) {
		t.Fatal("the kept identity is not recorded")
	}
	launcher.UnloadIdentitiesForTest(l, egName)
	if l.ContainerOwnsIdentity(egName, id.SPKIHash) {
		t.Fatal("an unloaded container still owns its identity")
	}
	if _, err := l.KeptIdentity(egName); err == nil {
		t.Fatal("an unloaded container got an identity")
	}
}
