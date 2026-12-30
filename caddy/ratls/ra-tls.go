// Package ratls implements the Caddy modules that make an enclave-os-virtual
// VM an RA-TLS v2 server (see ra-tls-clients/docs/ratls-v2.md).
//
// # Certificate
//
// The serving certificate identifies the enclave and carries no attestation
// evidence: an ECDSA P-256 leaf key generated inside the TEE, a chain to the
// Privasys intermediate CA of this environment, and the Privasys OID
// extensions written by the measured manager (per hostname, in ExtensionsDir).
// The leaf key lives for 24 hours and is kept across re-mints that only change
// extension values (a deploy, a configuration change), so a deterministic quote
// minted for the key stays valid across such a re-mint. The
// "tls.get_certificate.ra_tls" module (RATLSCertGetter) mints leaves only for
// names this host serves: every hostname the manager published extensions for
// (its own names and every loaded app), the direct names, and its default
// name, each with its own key. Any other SNI, an IP literal or no SNI at all is
// served the default leaf, never a leaf naming what the client sent.
//
// # Evidence
//
// A client that wants evidence asks for it after the handshake, on the same
// connection, with POST /__privasys/attest, served by the
// "http.handlers.privasys_attest" module (see attest.go). The quote's
// report_data commits to the leaf key and either a minute timestamp
// (deterministic mode, cached for 24 hours per key) or the client's context and
// this connection's RFC 8446 exporter value (challenge mode, Level 3 binding):
//
//	deterministic: SHA-512( SHA-256(SPKI_DER) || quote_time )
//	challenge:     SHA-512( SHA-256(SPKI_DER) || context || hctx )
//	               hctx = TLS-Exporter("EXPORTER-privasys-ratls-attest-v2", context, 32)
//
// with SHA-256(gpu_evidence) appended to the binding on a GPU host (the
// "tdx-gpu" evidence family).
//
// # Time
//
// Leaf validity and quote times come from the manager's clock, never the host
// clock (see clock.go). Issuing is not a verification decision, so it never
// fails over time: without trusted time the manager answers the floor, the
// latest time it can vouch for.
//
// # Build
//
//	xcaddy build --with github.com/Privasys/enclave-os-virtual/caddy/ratls=.
//
// Stock Go: nothing here needs a TLS extension or a fork.
package ratls

import (
	"context"
	"crypto"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/caddyserver/caddy/v2"
	"github.com/caddyserver/caddy/v2/caddyconfig/caddyfile"
	"github.com/caddyserver/certmagic"
	"go.uber.org/zap"
)

func init() {
	caddy.RegisterModule(RATLSCertGetter{})
}

// leafLifetime is the validity of a serving certificate and the lifetime of
// its key.
const leafLifetime = 24 * time.Hour

// leafMargin is how long before its certificate expires a key stops being
// served: a client that connects later, or whose clock is ahead, must never be
// handed a leaf that is about to expire.
const leafMargin = time.Hour

// remintPause is the wait after a leaf could not be replaced, while the one
// before it still serves.
const remintPause = time.Minute

// RATLSCertGetter serves the RA-TLS v2 leaf of every SNI. It is registered
// under "tls.get_certificate" so Caddy calls GetCertificate on every handshake.
type RATLSCertGetter struct {
	// Backend selects the confidential computing hardware backend ("tdx").
	Backend string `json:"backend"`
	// CACertPath is the PEM intermediary CA certificate that signs leaves.
	CACertPath string `json:"ca_cert_path"`
	// CAKeyPath is the PEM private key of the intermediary CA.
	CAKeyPath string `json:"ca_key_path"`
	// ExtensionsDir holds the per-hostname OID extension files
	// (<hostname>.json) written by the workload manager.
	ExtensionsDir string `json:"extensions_dir,omitempty"`
	// GPUEvidenceDir is where the gpu-attest daemon writes the cached NVIDIA
	// GPU CC evidence (gpu-evidence.bin). Empty means /run.
	GPUEvidenceDir string `json:"gpu_evidence_dir,omitempty"`
	// DirectStorage is the Caddy storage root the manager obtains direct
	// certificates into, and DirectIssuerKey the certmagic issuer key of
	// their CA. Both empty disables direct names (see direct.go).
	DirectStorage   string `json:"direct_storage,omitempty"`
	DirectIssuerKey string `json:"direct_issuer_key,omitempty"`
	// DefaultName is the manager's own hostname. Its leaf, with the platform
	// extensions the manager publishes for it, is served to every handshake
	// whose SNI names nothing this host serves: an unknown name, an IP
	// literal, or none. Empty serves instead a leaf that names no host.
	DefaultName string `json:"default_name,omitempty"`

	attester Attester
	caCert   *x509.Certificate
	caKey    crypto.Signer
	logger   *zap.Logger

	mu    *sync.RWMutex
	cache map[string]*cachedCert // by SNI, this module instance only
}

// cachedCert is one minted leaf: it is served while its key is current, it
// has not expired, and its name's extensions file is the one it was minted
// from.
type cachedCert struct {
	cert     *tls.Certificate
	spkiHash [32]byte
	notAfter time.Time
	exts     extStamp
	// retryAt: the leaf of the next key could not be minted, and is not tried
	// again before this time.
	retryAt time.Time
}

// extStamp identifies one version of a name's extensions file. The manager
// replaces the file by rename (internal/extensions.Write), so every write is
// a new file: a leaf minted from an older one is re-minted at the next
// handshake, with no Caddy reload. A reload stops the old server, which
// closes connections that have not sent a request yet (net/http Shutdown),
// so a change to what a leaf attests must never need one.
type extStamp struct {
	fi os.FileInfo // nil: no file
}

// extensionsStamp stats name's extensions file. It is taken before the file
// is read, so a write that lands in between leaves a stamp older than the
// leaf, and the next handshake re-mints: a leaf is never kept past its file.
func (g *RATLSCertGetter) extensionsStamp(name string) extStamp {
	if g.ExtensionsDir == "" || name == "" {
		return extStamp{}
	}
	fi, err := os.Stat(filepath.Join(g.ExtensionsDir, name+".json"))
	if err != nil {
		return extStamp{}
	}
	return extStamp{fi: fi}
}

// same reports whether two stamps name the same version of the file.
func (s extStamp) same(o extStamp) bool {
	if s.fi == nil || o.fi == nil {
		return s.fi == nil && o.fi == nil
	}
	return os.SameFile(s.fi, o.fi) && s.fi.ModTime().Equal(o.fi.ModTime()) && s.fi.Size() == o.fi.Size()
}

// current is the provisioned getter the attest handler uses to reach the
// attester, the GPU evidence and the CA. Caddy re-provisions modules on every
// config load; the handler always sees the latest instance.
var current atomic.Pointer[RATLSCertGetter]

// CaddyModule returns the Caddy module information.
func (RATLSCertGetter) CaddyModule() caddy.ModuleInfo {
	return caddy.ModuleInfo{
		ID:  "tls.get_certificate.ra_tls",
		New: func() caddy.Module { return new(RATLSCertGetter) },
	}
}

// Provision validates configuration, loads the intermediary CA and initialises
// the attestation backend.
func (g *RATLSCertGetter) Provision(ctx caddy.Context) error {
	g.logger = ctx.Logger()
	g.cache = make(map[string]*cachedCert)
	g.mu = new(sync.RWMutex)

	if g.Backend == "" {
		return fmt.Errorf("ra_tls: backend is required")
	}
	if g.CACertPath == "" {
		return fmt.Errorf("ra_tls: ca_cert_path is required")
	}
	if g.CAKeyPath == "" {
		return fmt.Errorf("ra_tls: ca_key_path is required")
	}
	if g.DefaultName != "" && (!validSNI(g.DefaultName) || net.ParseIP(g.DefaultName) != nil) {
		return fmt.Errorf("ra_tls: default_name %q is not a host name", g.DefaultName)
	}

	caCertPEM, err := os.ReadFile(g.CACertPath)
	if err != nil {
		return fmt.Errorf("ra_tls: failed to read CA certificate from %q: %w", g.CACertPath, err)
	}
	caCertBlock, _ := pem.Decode(caCertPEM)
	if caCertBlock == nil {
		return fmt.Errorf("ra_tls: no PEM block found in CA certificate file %q", g.CACertPath)
	}
	g.caCert, err = x509.ParseCertificate(caCertBlock.Bytes)
	if err != nil {
		return fmt.Errorf("ra_tls: failed to parse CA certificate: %w", err)
	}
	if !g.caCert.IsCA {
		return fmt.Errorf("ra_tls: certificate in %q is not a CA certificate", g.CACertPath)
	}

	caKeyPEM, err := os.ReadFile(g.CAKeyPath)
	if err != nil {
		return fmt.Errorf("ra_tls: failed to read CA key from %q: %w", g.CAKeyPath, err)
	}
	caKeyBlock, _ := pem.Decode(caKeyPEM)
	if caKeyBlock == nil {
		return fmt.Errorf("ra_tls: no PEM block found in CA key file %q", g.CAKeyPath)
	}
	caKeyRaw, err := x509.ParsePKCS8PrivateKey(caKeyBlock.Bytes)
	if err != nil {
		caKeyRaw, err = x509.ParseECPrivateKey(caKeyBlock.Bytes)
		if err != nil {
			return fmt.Errorf("ra_tls: failed to parse CA private key (tried PKCS#8 and SEC1): %w", err)
		}
	}
	var ok bool
	g.caKey, ok = caKeyRaw.(crypto.Signer)
	if !ok {
		return fmt.Errorf("ra_tls: CA private key type %T does not implement crypto.Signer", caKeyRaw)
	}

	attester, err := newAttester(g.Backend)
	if err != nil {
		return fmt.Errorf("ra_tls: %w", err)
	}
	if err := attester.Provision(g.logger); err != nil {
		return fmt.Errorf("ra_tls[%s]: %w", g.Backend, err)
	}
	g.attester = attester

	current.Store(g)
	g.logger.Info("RA-TLS v2 certificate getter provisioned",
		zap.String("backend", g.Backend),
		zap.String("ca_subject", g.caCert.Subject.String()))
	return nil
}

// GetCertificate implements certmagic.Manager: the v2 leaf for the SNI, from
// this instance's cache when its key is still current, minted otherwise. A
// config reload (new instance) re-mints with the same key, and so does a new
// version of the name's extensions file (extStamp), so extension changes never
// rotate the key before its time (leafLifetime less leafMargin).
func (g *RATLSCertGetter) GetCertificate(_ context.Context, hello *tls.ClientHelloInfo) (*tls.Certificate, error) {
	sni := hello.ServerName
	if !validSNI(sni) {
		return nil, errors.New("ra_tls: malformed server name")
	}
	// A direct name serves its publicly trusted certificate to every client
	// that did not ask for RA-TLS (direct.go).
	isDirect := g.isDirectName(sni)
	if isDirect {
		if !offersALPN(hello, RATLSALPN) {
			cert, err := g.directCertificate(sni)
			if err != nil {
				return nil, err
			}
			tagConn(hello, legDirect)
			return cert, nil
		}
		tagConn(hello, legRATLS)
	}
	// Validity is stamped from the manager's clock, not the host's. The
	// handshake never waits on or fails over time (see clock.go).
	now := issueTime()
	// The SNI is client-supplied and arrives before any authentication, so a
	// leaf signed by the enclave's CA only ever names a host this enclave
	// serves. Anything else (an unknown name, an IP literal, no SNI: the
	// control plane dialling by IP, probes, scanners) is served the default
	// leaf, and no table grows with the names clients send.
	if !isDirect && !g.serves(sni) {
		if g.DefaultName == "" {
			cert, _, err := g.mint(leafKeyFor(sharedLeafName, now), "", hello, now)
			return cert, err
		}
		sni = g.DefaultName
	}
	// The default name has one key and one leaf, however a client cases it.
	if g.DefaultName != "" && strings.EqualFold(sni, g.DefaultName) {
		sni = g.DefaultName
	}
	lk := leafKeyFor(sni, now)
	stamp := g.extensionsStamp(sni)

	g.mu.RLock()
	c, ok := g.cache[sni]
	g.mu.RUnlock()
	// The key moves on leafMargin before the leaf expires. Until then a leaf
	// whose attested values are current can stand in for one that cannot be
	// minted; one with older values never does.
	usable := ok && now.Before(c.notAfter) && c.exts.same(stamp)
	if usable && (c.spkiHash == lk.spkiHash || now.Before(c.retryAt)) {
		return c.cert, nil
	}

	cert, notAfter, err := g.mint(lk, sni, hello, now)
	if err != nil {
		if !usable {
			return nil, err
		}
		g.logger.Error("RA-TLS v2 certificate not replaced; the current one serves until it expires",
			zap.String("server_name", sni), zap.Time("not_after", c.notAfter), zap.Error(err))
		kept := *c
		kept.retryAt = now.Add(remintPause)
		g.mu.Lock()
		if g.cache[sni] == c {
			g.cache[sni] = &kept
		}
		g.mu.Unlock()
		return c.cert, nil
	}
	g.mu.Lock()
	g.cache[sni] = &cachedCert{cert: cert, spkiHash: lk.spkiHash, notAfter: notAfter, exts: stamp}
	g.mu.Unlock()
	return cert, nil
}

// serves reports whether name is one this host mints a leaf of its own for:
// its default name, or a hostname the manager published extensions for (its
// own names and every loaded app). Direct names are checked by the caller.
func (g *RATLSCertGetter) serves(name string) bool {
	if name == "" || net.ParseIP(name) != nil {
		return false
	}
	if g.DefaultName != "" && strings.EqualFold(name, g.DefaultName) {
		return true
	}
	return g.hasExtensions(name)
}

// mint signs a leaf for lk naming name, a name this host serves ("" for the
// leaf that names no host), carrying that name's OID extensions and no
// evidence. now is the issuing time (see clock.go).
func (g *RATLSCertGetter) mint(lk *leafKey, name string, hello *tls.ClientHelloInfo, now time.Time) (*tls.Certificate, time.Time, error) {
	serialNumber, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	if err != nil {
		return nil, time.Time{}, fmt.Errorf("ra_tls: serial number generation failed: %w", err)
	}
	var hostExts []pkix.Extension
	if name != "" {
		hostExts, err = g.loadHostnameExtensions(name)
		if err != nil {
			return nil, time.Time{}, err
		}
	}

	// The leaf names the host it is minted for, never what the client sent,
	// plus the local address the connection reached (this host's own): a
	// client dialling https://IP:port sends no SNI (RFC 6066 forbids IP
	// literals there) and may check the address against the IP SANs.
	certCN := name
	var dnsNames []string
	var ipSANs []net.IP
	if name != "" {
		dnsNames = []string{name}
	}
	if hello.Conn != nil {
		if local, ok := hello.Conn.LocalAddr().(*net.TCPAddr); ok && local.IP != nil {
			ipSANs = append(ipSANs, local.IP)
			if certCN == "" {
				certCN = local.IP.String()
			}
		}
	}
	if certCN == "" {
		certCN = "enclave-default"
	}

	now = now.UTC().Truncate(time.Minute)
	notAfter := lk.created.Add(leafLifetime)
	template := &x509.Certificate{
		SerialNumber:          serialNumber,
		Subject:               pkix.Name{CommonName: certCN},
		DNSNames:              dnsNames,
		IPAddresses:           ipSANs,
		NotBefore:             now.Add(-time.Minute),
		NotAfter:              notAfter,
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		ExtraExtensions:       hostExts,
	}
	certDER, err := x509.CreateCertificate(rand.Reader, template, g.caCert, &lk.key.PublicKey, g.caKey)
	if err != nil {
		return nil, time.Time{}, fmt.Errorf("ra_tls: CA-signed certificate creation failed: %w", err)
	}
	tlsCert := &tls.Certificate{
		Certificate: [][]byte{certDER, g.caCert.Raw},
		PrivateKey:  lk.key,
	}

	// The shared leaf is minted on every handshake.
	logIssued := g.logger.Info
	if lk.sni == sharedLeafName {
		logIssued = g.logger.Debug
	}
	logIssued("RA-TLS v2 certificate issued",
		zap.String("server_name", hello.ServerName),
		zap.String("leaf", base64.RawURLEncoding.EncodeToString(lk.spkiHash[:])),
		zap.Int("extensions", len(hostExts)),
		zap.Time("not_after", notAfter))
	return tlsCert, notAfter, nil
}

// UnmarshalCaddyfile parses the "ra_tls" get_certificate directive.
func (g *RATLSCertGetter) UnmarshalCaddyfile(d *caddyfile.Dispenser) error {
	d.Next()
	if d.NextArg() {
		return d.ArgErr()
	}
	for d.NextBlock(0) {
		switch d.Val() {
		case "backend":
			if !d.NextArg() {
				return d.ArgErr()
			}
			g.Backend = d.Val()
		case "ca_cert":
			if !d.NextArg() {
				return d.ArgErr()
			}
			g.CACertPath = d.Val()
		case "ca_key":
			if !d.NextArg() {
				return d.ArgErr()
			}
			g.CAKeyPath = d.Val()
		case "extensions_dir":
			if !d.NextArg() {
				return d.ArgErr()
			}
			g.ExtensionsDir = d.Val()
		case "default_name":
			if !d.NextArg() {
				return d.ArgErr()
			}
			g.DefaultName = d.Val()
		case "gpu_evidence_dir":
			if !d.NextArg() {
				return d.ArgErr()
			}
			g.GPUEvidenceDir = d.Val()
		default:
			return d.Errf("unrecognised sub-directive: %s", d.Val())
		}
	}
	return nil
}

// ---------------------------------------------------------------------------
// Per-hostname OID extensions (written by the measured manager)
// ---------------------------------------------------------------------------

// extensionEntry matches the JSON format written by the workload manager.
type extensionEntry struct {
	OID   string `json:"oid"`
	Value string `json:"value"` // base64-encoded DER value
}

// extensionsFile is the object format for per-hostname extension files: the
// manager's static extensions plus an optional upstream URL of the container,
// queried for its self-declared app-defined extensions at issuance.
type extensionsFile struct {
	Extensions []extensionEntry `json:"extensions"`
	Upstream   string           `json:"upstream,omitempty"`
}

// maxSNILen is the longest server name accepted: <name>.json must still fit a
// file name.
const maxSNILen = 250

// validSNI reports whether name can be a host name or IP literal. The SNI is
// client-supplied and becomes part of a file name.
func validSNI(name string) bool {
	if len(name) > maxSNILen {
		return false
	}
	for i := 0; i < len(name); i++ {
		c := name[i]
		switch {
		case c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z', c >= '0' && c <= '9':
		case c == '.', c == '-', c == '_', c == ':':
		default:
			return false
		}
	}
	return true
}

// hasExtensions reports whether the manager published extensions for name,
// which it does for the platform hostname and every loaded app.
func (g *RATLSCertGetter) hasExtensions(name string) bool {
	if g.ExtensionsDir == "" || name == "" {
		return false
	}
	_, err := os.Stat(filepath.Join(g.ExtensionsDir, name+".json"))
	return err == nil
}

// loadHostnameExtensions reads <extensions_dir>/<hostname>.json and returns
// the entries as pkix.Extension values, merged with the container's own
// app-defined extensions when an upstream is configured. Returns nil when the
// directory is not configured or the file does not exist.
func (g *RATLSCertGetter) loadHostnameExtensions(hostname string) ([]pkix.Extension, error) {
	if g.ExtensionsDir == "" {
		return nil, nil
	}
	path := filepath.Join(g.ExtensionsDir, hostname+".json")
	data, err := os.ReadFile(path)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, nil
		}
		return nil, fmt.Errorf("ra_tls: read extensions file %q: %w", path, err)
	}
	var file extensionsFile
	if err := json.Unmarshal(data, &file); err != nil {
		return nil, fmt.Errorf("ra_tls: parse extensions file %q: %w", path, err)
	}
	exts, err := parseExtensionEntries(file.Extensions)
	if err != nil {
		return nil, fmt.Errorf("ra_tls: %s: %w", path, err)
	}
	// A certificate may carry each extension once: Go's x509 refuses a
	// duplicate, and every handshake to the hostname would then fail. The
	// first occurrence wins, so the manager's entries win over the container's.
	seen := make(map[string]bool, len(exts))
	exts = slices.DeleteFunc(exts, func(ext pkix.Extension) bool {
		id := ext.Id.String()
		if seen[id] {
			g.logger.Warn("dropping a duplicate extension from the manager's file",
				zap.String("hostname", hostname), zap.String("oid", id))
			return true
		}
		seen[id] = true
		return false
	})

	// Reserved OIDs are stripped from what the container declares: a workload
	// may only publish under the app-defined sub-arc, never an identity or
	// configuration extension the manager stamps.
	if file.Upstream != "" {
		dynamic, err := fetchContainerExtensions(file.Upstream)
		if err != nil {
			g.logger.Warn("failed to fetch container extensions (continuing without them)",
				zap.String("hostname", hostname),
				zap.String("upstream", file.Upstream),
				zap.Error(err))
		}
		for _, ext := range dynamic {
			if reservedExtensionOID(ext.Id) {
				g.logger.Warn("dropping reserved OID self-declared by container",
					zap.String("hostname", hostname),
					zap.String("oid", ext.Id.String()))
				continue
			}
			if id := ext.Id.String(); seen[id] {
				// Already stamped by the manager (for example pushed by the
				// app and still declared on the pull endpoint): the stamped
				// value is kept.
				g.logger.Warn("dropping container-declared OID already present on the certificate",
					zap.String("hostname", hostname), zap.String("oid", id))
				continue
			} else {
				seen[id] = true
			}
			exts = append(exts, ext)
		}
	}
	return exts, nil
}

// Intel-arc quote OIDs: a v1 certificate extension. A v2 leaf never carries
// them; they are refused from container declarations.
var (
	oidTDXQuote = asn1.ObjectIdentifier{1, 2, 840, 113741, 1, 5, 5, 1, 6}
	oidSGXQuote = asn1.ObjectIdentifier{1, 2, 840, 113741, 1, 13, 1, 0}
)

// oidPrivasysArc is the Privasys Private Enterprise Number arc every platform
// extension OID lives under.
var oidPrivasysArc = asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 65230}

// containerDeclarableArc reports whether a sub-arc under the Privasys PEN may
// be self-declared by a container: the app-defined sub-arc 5.4.<n> only (OID
// scheme v2). The root 5.4 itself carries no value.
func containerDeclarableArc(sub asn1.ObjectIdentifier) bool {
	return len(sub) >= 3 && sub[0] == 5 && sub[1] == 4
}

// reservedExtensionOID reports whether a container-declared extension OID must
// be dropped at issuance: the Intel quote OIDs and every Privasys OID outside
// the app-defined sub-arc. Identity is stamped by the measured manager, never
// self-declared.
func reservedExtensionOID(oid asn1.ObjectIdentifier) bool {
	if oid.Equal(oidTDXQuote) || oid.Equal(oidSGXQuote) {
		return true
	}
	if len(oid) <= len(oidPrivasysArc) {
		return false
	}
	for i, v := range oidPrivasysArc {
		if oid[i] != v {
			return false
		}
	}
	return !containerDeclarableArc(oid[len(oidPrivasysArc):])
}

// fetchContainerExtensions calls GET <upstream>/.well-known/attestation-extensions
// and parses the response as a JSON array of extensionEntry objects.
func fetchContainerExtensions(upstream string) ([]pkix.Extension, error) {
	client := &http.Client{
		Timeout: 2 * time.Second,
		// Never follow a redirect: the workload answers this request, and a
		// 3xx would send Caddy to any address it can reach (its own admin
		// API, the manager on loopback, a metadata endpoint), whose bytes
		// would then be written into a certificate. A redirect is a non-200
		// answer: no extensions.
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	resp, err := client.Get(upstream + "/.well-known/attestation-extensions")
	if err != nil {
		return nil, fmt.Errorf("GET attestation-extensions: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, nil
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, 64*1024))
	if err != nil {
		return nil, fmt.Errorf("read attestation-extensions body: %w", err)
	}
	var entries []extensionEntry
	if err := json.Unmarshal(body, &entries); err != nil {
		return nil, fmt.Errorf("parse attestation-extensions: %w", err)
	}
	return parseExtensionEntries(entries)
}

// parseExtensionEntries converts extensionEntry values into pkix.Extension values.
func parseExtensionEntries(entries []extensionEntry) ([]pkix.Extension, error) {
	exts := make([]pkix.Extension, 0, len(entries))
	for _, e := range entries {
		oid, err := parseOID(e.OID)
		if err != nil {
			return nil, fmt.Errorf("invalid OID %q: %w", e.OID, err)
		}
		val, err := base64.StdEncoding.DecodeString(e.Value)
		if err != nil {
			return nil, fmt.Errorf("invalid base64 for OID %s: %w", e.OID, err)
		}
		exts = append(exts, pkix.Extension{Id: oid, Value: val})
	}
	return exts, nil
}

// parseOID converts a dot-notation OID string into an asn1.ObjectIdentifier.
func parseOID(s string) (asn1.ObjectIdentifier, error) {
	var oid asn1.ObjectIdentifier
	for _, part := range splitDots(s) {
		n := 0
		for _, c := range part {
			if c < '0' || c > '9' {
				return nil, fmt.Errorf("non-numeric component %q", part)
			}
			n = n*10 + int(c-'0')
		}
		oid = append(oid, n)
	}
	if len(oid) < 2 {
		return nil, fmt.Errorf("too few components")
	}
	return oid, nil
}

func splitDots(s string) []string {
	var parts []string
	start := 0
	for i := 0; i <= len(s); i++ {
		if i == len(s) || s[i] == '.' {
			if i > start {
				parts = append(parts, s[start:i])
			}
			start = i + 1
		}
	}
	return parts
}

// Interface guards.
var (
	_ caddy.Module          = (*RATLSCertGetter)(nil)
	_ caddy.Provisioner     = (*RATLSCertGetter)(nil)
	_ certmagic.Manager     = (*RATLSCertGetter)(nil)
	_ caddyfile.Unmarshaler = (*RATLSCertGetter)(nil)
)
