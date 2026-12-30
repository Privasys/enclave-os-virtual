// Package vaultkey resolves per-container volume keys from the Enclave
// Vaults constellation (the enclave-upgrade design, Phase B).
//
// The DEK for a container's LUKS volume never exists outside TEE
// memory: it is either reconstructed from k-of-n Shamir shares held by
// the vault constellation, or — on the very first boot of a key handle —
// generated here and created on the constellation as shares in a single
// CreateKey call per vault, presenting a platform-minted key-creation
// grant. The platform supplies the handle, the constellation endpoints
// and the grant; it never sees key material.
//
// # Share payload format
//
// CreateKey is one-shot per vault (it rejects a duplicate handle), so a
// partially failed create followed by a retry would leave vaults holding
// shares of DIFFERENT DEK generations — and Shamir reconstruction over
// mixed generations yields garbage silently. Each vault's share payload
// is therefore prefixed with a random 16-byte generation id:
//
//	payload = generation(16) || X(1) || data(len(secret))
//
// Reconstruction groups shares by generation and uses the largest
// set that agrees and meets the threshold (readback.go).
package vaultkey

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"slices"
	"strings"
	"time"

	ratls "enclave-os-mini/clients/go/ratls"
	vault "github.com/Privasys/enclave-vaults-client/go/vault"
	"go.uber.org/zap"
)

// generationSize is the length of the generation-id prefix on each
// share payload.
const generationSize = 16

// dekSize is the volume DEK length in bytes (LUKS passphrase = hex of it).
const dekSize = 32

// Config addresses the vault constellation. Supplied per LoadRequest by
// the platform; none of it is secret or trusted (each vault is verified
// by attestation at dial time).
type Config struct {
	// Endpoints is the constellation, "host:port" each.
	Endpoints []string
	// Threshold is the Shamir k (any k of len(Endpoints) shares
	// reconstruct). Zero means 2.
	Threshold int
	// MrenclaveHex pins the vault enclave build (64 hex chars).
	MrenclaveHex string
	// AttestationServerURL is the quote-verification endpoint the request
	// names to verify each vault's quote (e.g.
	// "https://as.privasys.org/verify"). It is asked in addition to
	// PinnedAttestationServers, never instead of them.
	AttestationServerURL string
	// PinnedAttestationServers are the platform's own attestation servers,
	// pinned at boot (the image's pinned server). Each vault's quote must be
	// verified by every one of them, and by AttestationServerURL when that
	// names another. Required: a Config without them is refused, so a server
	// the request names is never the only one asked.
	PinnedAttestationServers []string
	// MgmtURL, EnclaveID and EnclaveToken let the manager fetch a
	// short-lived OIDC bearer for the attestation-server quote
	// verification (the manager has no OIDC key of its own; the platform
	// mints the token on demand, authenticated by the per-enclave
	// credential). All come from the manager's env (MGMT_URL, ENCLAVE_ID,
	// ENCLAVE_TOKEN), delivered at approval.
	MgmtURL      string
	EnclaveID    string
	EnclaveToken string
	// AttestationToken is a pre-fetched bearer for the attestation-server
	// quote verification. Set on the boot path (manager /data unlock),
	// where the per-enclave credential is still locked inside /data and
	// the bearer comes from the quote-authenticated redeem /
	// boot-attestation-token endpoints instead. When set, MgmtURL /
	// EnclaveID / EnclaveToken are not required and no fetch happens.
	AttestationToken string
	// EgressFact is the network confinement (OID 5.3) the runtime installs for
	// the app whose key this is: planned before any vault call from the app's
	// validated load request (network.PlannedEgressFact), and the installed
	// rules must read back to it or the app does not start. The vault-leg
	// identity carries it, so a key profile that requires 5.3 can be met.
	// Empty: the app asks for no confinement.
	EgressFact string
	// BeforeProvision, when set, runs after Phase 1 has established that the
	// handle exists on NO vault and before Phase 2 creates it. Returning an
	// error aborts with that error and the key is never created.
	//
	// This is the hook for work that must not be stranded by a half-done
	// provision: creating a key the caller then cannot back with storage
	// poisons the handle permanently, because the next attempt reconstructs it
	// (expectExisting) and fails closed against the absent volume — and a
	// production enclave has no SSH to repair it by hand. Callers that back a
	// key with a resource should reserve that resource here, so a failure
	// leaves NO key and the retry starts clean.
	BeforeProvision func() error
	// Material, when set, is the DEK a create splits instead of generating a
	// fresh one: renewing a key under its next generation keeps its value (the
	// vaults' TTL is fixed at creation, so renewal is the only way to outlive
	// it). Must be dekSize bytes. Ignored when the handle already exists: the
	// caller compares what comes back.
	Material []byte
	// TestKey, when set, reports whether a key (hex) opens the storage it is
	// for. It is asked only when the vaults return shares that disagree, to
	// tell which key is the right one (choose). Without it such a key is
	// refused.
	TestKey func(keyHex string) error
	// OnRead, when set, is told what every vault answered each time an
	// existing key is read, also when the read fails.
	OnRead func(Margin, error)
	// Gone names members of this (source) group that are gone for good
	// (source_gone, gone.go). Set only for the source of an administrator's
	// renewal; empty everywhere else.
	Gone []string
	// Destroyed are signed marks that some of the Gone members were destroyed
	// with their host (destroyed.go): each verified one leaves the majority
	// count. VerifyMark checks their tokens. Source of a source_gone move only.
	Destroyed  []DestroyedMark
	VerifyMark LastingApprovalVerifier
}

func (c Config) threshold() int {
	if c.Threshold <= 0 {
		return 2
	}
	return c.Threshold
}

func (c Config) validate() error {
	if len(c.Endpoints) == 0 {
		return errors.New("vaultkey: no vault endpoints configured")
	}
	if c.threshold() > len(c.Endpoints) {
		return fmt.Errorf("vaultkey: threshold %d exceeds %d endpoints", c.threshold(), len(c.Endpoints))
	}
	if _, err := hex.DecodeString(c.MrenclaveHex); err != nil || len(c.MrenclaveHex) != 64 {
		return fmt.Errorf("vaultkey: vault_mrenclave must be 64 hex chars")
	}
	if c.AttestationServerURL == "" {
		return errors.New("vaultkey: attestation server URL is required")
	}
	if _, err := c.attestationServers(); err != nil {
		return err
	}
	if c.AttestationToken == "" && (c.MgmtURL == "" || c.EnclaveID == "" || c.EnclaveToken == "") {
		return errors.New("vaultkey: either AttestationToken or MgmtURL+EnclaveID+EnclaveToken is required (for the attestation-server quote verification)")
	}
	return nil
}

// errNoPinnedServer refuses a vault call without the platform's own
// attestation servers.
var errNoPinnedServer = errors.New("vaultkey: no pinned attestation server; a vault is never verified by the request's server alone")

// attestationServers is every server each vault's quote is verified by: the
// pinned ones first, then AttestationServerURL unless it is one of them,
// each once. With no pinned server, or an empty one, it refuses.
func (c Config) attestationServers() ([]string, error) {
	if len(c.PinnedAttestationServers) == 0 {
		return nil, errNoPinnedServer
	}
	out := make([]string, 0, len(c.PinnedAttestationServers)+1)
	for _, u := range c.PinnedAttestationServers {
		if u == "" {
			return nil, errors.New("vaultkey: a pinned attestation server is empty")
		}
		if !slices.Contains(out, u) {
			out = append(out, u)
		}
	}
	if c.AttestationServerURL != "" && !slices.Contains(out, c.AttestationServerURL) {
		out = append(out, c.AttestationServerURL)
	}
	return out, nil
}

// FetchAttestationToken gets a short-lived OIDC bearer from the management
// service (authed by the per-enclave credential) for attestation-server quote
// verification. Exported so other in-enclave verification paths — e.g. the
// manager's ingress mutual-RA-TLS verifier, which verifies a caller's quote at
// the attestation server — obtain the token the same way as the vault path.
func FetchAttestationToken(ctx context.Context, mgmtURL, enclaveID, enclaveToken string) (string, error) {
	return fetchAttestationToken(ctx, Config{MgmtURL: mgmtURL, EnclaveID: enclaveID, EnclaveToken: enclaveToken})
}

// attestationToken returns the pre-fetched bearer, or fetches one from the
// management service with the per-enclave credential.
func attestationToken(ctx context.Context, cfg Config) (string, error) {
	if cfg.AttestationToken != "" {
		return cfg.AttestationToken, nil
	}
	return fetchAttestationToken(ctx, cfg)
}

// fetchAttestationToken gets a short-lived OIDC bearer from the
// management service (authed by the per-enclave credential) for the
// attestation-server quote verification. The credential auth resolves
// the enclave row from the enclave_id in the body.
func fetchAttestationToken(ctx context.Context, cfg Config) (string, error) {
	url := strings.TrimRight(cfg.MgmtURL, "/") + "/api/v1/enclave/attestation-token"
	reqBody, _ := json.Marshal(map[string]string{"enclave_id": cfg.EnclaveID})
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, url, strings.NewReader(string(reqBody)))
	if err != nil {
		return "", err
	}
	req.Header.Set("Authorization", "Bearer "+cfg.EnclaveToken)
	req.Header.Set("Content-Type", "application/json")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return "", fmt.Errorf("attestation-token request: %w", err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<16))
	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("attestation-token: HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(body)))
	}
	var out struct {
		Token string `json:"token"`
	}
	if err := json.Unmarshal(body, &out); err != nil || out.Token == "" {
		return "", fmt.Errorf("attestation-token: bad response")
	}
	return out.Token, nil
}

// dialOptions builds the per-vault dial options: pin the vault
// MRENCLAVE, verify its quote at every attestation server
// (Config.attestationServers), and present a freshly minted
// challenge-bound client identity carrying the container's image digest
// (OID 3.2) so the vault's Principal::Tee profile matches.
//
// The vault client verifies VaultPolicy, which names one server: the first
// pinned one. Every other server is asked on the same connection, right after
// the handshake and before the client's own check, by the Connect hook; any
// one refusing closes the connection, so nothing is sent to the vault.
func dialOptions(cfg Config, imageDigest, appID []byte, attToken string) (vault.DialOptions, error) {
	mre, err := hex.DecodeString(cfg.MrenclaveHex)
	if err != nil {
		return vault.DialOptions{}, fmt.Errorf("vaultkey: bad mrenclave hex: %w", err)
	}
	servers, err := cfg.attestationServers()
	if err != nil {
		return vault.DialOptions{}, err
	}
	quoteChecks := quoteChecksFor(cfg, servers, attToken)
	policy := &ratls.VerificationPolicy{
		TEE:               ratls.TeeTypeSGX,
		MRENCLAVE:         mre,
		QuoteVerification: quoteChecks[0],
	}
	certFn := clientCertificateFn(imageDigest, appID, cfg.EgressFact)
	// Challenge mode (the SDK default): the vault's evidence is bound to this
	// connection's exporter value and a fresh context, and the vault requires
	// our own evidence for the presented identity (clientEvidenceFn).
	// The hook is always set: it is where the connection requires the hybrid
	// post-quantum key exchange (the vault client's own dial does not), and
	// with one server it has no extra server to ask.
	opts := vault.DialOptions{
		VaultPolicy:          policy,
		GetClientCertificate: certFn,
		ClientEvidence:       clientEvidenceFn(),
		Connect:              verifiedConnect(policy, quoteChecks[1:]),
	}
	return opts, nil
}

// certVerifier is the part of *ratls.Client verifiedBy uses.
type certVerifier interface {
	VerifyCertificate(*ratls.VerificationPolicy) (ratls.CertInfo, error)
}

// verifiedBy verifies a connection's certificate and evidence against policy
// once per attestation server in checks, every one of which must confirm.
func verifiedBy(c certVerifier, policy *ratls.VerificationPolicy, checks []ratls.QuoteVerification) error {
	for _, q := range checks {
		p := *policy
		p.QuoteVerification = q
		if _, err := c.VerifyCertificate(&p); err != nil {
			return fmt.Errorf("attestation server %s: %w", q.Base[0].URL, err)
		}
	}
	return nil
}

// verifiedConnect is a vault.DialOptions.Connect that opens the RA-TLS
// connection as the vault client would, but offering only the hybrid
// post-quantum key exchange (mutual RA-TLS is post-quantum, decided
// 2026-12-12), and has every server in checks verify it; one refusing closes
// the connection.
func verifiedConnect(policy *ratls.VerificationPolicy, checks []ratls.QuoteVerification) func(string, int, *ratls.Options) (*ratls.Client, error) {
	return func(host string, port int, o *ratls.Options) (*ratls.Client, error) {
		pq := ratls.Options{}
		if o != nil {
			pq = *o
		}
		pq.KeyExchange = ratls.KeyExchangeRequireHybrid
		rc, err := ratls.Connect(host, port, &pq)
		if err != nil {
			return nil, err
		}
		if err := verifiedBy(rc, policy, checks); err != nil {
			rc.Close()
			return nil, err
		}
		return rc, nil
	}
}

// encodeShare builds the per-vault CreateKey material payload.
func encodeShare(generation []byte, s *vault.Share) []byte {
	out := make([]byte, 0, generationSize+1+len(s.Data))
	out = append(out, generation...)
	out = append(out, vault.ShareToBytes(s)...)
	return out
}

// decodeShare splits a payload back into (generation, share).
func decodeShare(payload []byte) (string, *vault.Share, error) {
	if len(payload) < generationSize+2 {
		return "", nil, fmt.Errorf("share payload too short (%d bytes)", len(payload))
	}
	s, err := vault.ShareFromBytes(payload[generationSize:])
	if err != nil {
		return "", nil, err
	}
	return hex.EncodeToString(payload[:generationSize]), s, nil
}

// decodeRawShare reads an owner's secret share: the plain share the owner's
// CreateKeyShares writes, with no generation prefix, so every share is one
// group.
func decodeRawShare(payload []byte) (string, *vault.Share, error) {
	s, err := vault.ShareFromBytes(payload)
	return "", s, err
}

// ResolveOrProvision returns the LUKS passphrase (hex of the 32-byte
// DEK) and the attested key-origin string for the given handle.
//
// It first tries to reconstruct the DEK from the constellation. When the
// handle does not exist yet (first boot), it generates the DEK here and
// creates the key on each vault with a share as material, presenting the
// platform-minted grant, and only returns once at least k vaults hold a
// share of the SAME generation — so a volume is never formatted with a
// key the constellation cannot give back. A grant is required to create.
// The third return is reconstructed: true when the DEK was rebuilt from an
// existing key on the constellation (so an on-disk volume MUST exist), false
// when the key was freshly created (first deploy — a fresh volume is correct).
func ResolveOrProvision(ctx context.Context, log *zap.Logger, cfg Config, handle, grant string, imageDigest, appID []byte) (string, string, bool, error) {
	return resolveOrProvision(ctx, log, cfg, handle, grant, imageDigest, appID, nil)
}

// collected is what phase 1 found for one handle across a constellation.
type collected struct {
	byGen    map[string][]*vault.Share
	notFound int // vaults that report the handle absent
	deleted  int // vaults that report it deleted (a tombstone until expiry)
	denied   int // vaults that hold it but refuse this measurement
	// answers is every vault's answer, in endpoint order.
	answers []memberAnswer
	// undecodable is vaults that returned something for the handle that is
	// not a share this runtime reads: the handle is there, in some form.
	undecodable int
	// unavailable is vaults that gave no answer about the handle at all
	// (dial, TLS or attestation failure, a timeout): neither present nor
	// absent.
	unavailable int
	lastErr     error
}

// present is the number of vaults that answered that they hold the handle in
// some form: a share, a refusal of this measurement, a tombstone, or
// something undecodable. A vault that gave no answer is not counted.
func (c collected) present() int {
	n := c.denied + c.deleted + c.undecodable
	for _, shares := range c.byGen {
		n += len(shares)
	}
	return n
}

// collect exports this vault's share of handle from every endpoint. Never
// creates anything. decode splits a share's payload into its generation and
// share: decodeShare for a volume DEK, decodeRawShare for an owner's secret.
func collect(ctx context.Context, log *zap.Logger, cfg Config, opts vault.DialOptions, handle string, decode func([]byte) (string, *vault.Share, error)) collected {
	c := collected{byGen: make(map[string][]*vault.Share)}
	for _, ep := range cfg.Endpoints {
		a, err := ask(ctx, ep, opts, handle, decode)
		switch a.state {
		case StateAbsent:
			c.notFound++
		case StateDeleted:
			// A deleted handle stays a tombstone until its expiry: it is gone
			// for a retire, but it can never be created again (never absent).
			c.deleted++
		case StateDenied:
			// The key EXISTS on this vault but our TEE is not in its policy
			// (the upgrade gate). The vault holds material we are simply not
			// authorised to export.
			c.denied++
		case StateUndecodable:
			log.Warn("undecodable share", zap.String("vault", ep), zap.Error(err))
			c.undecodable++
		case StateNoAnswer:
			c.lastErr = err
			c.unavailable++
			log.Warn("vault unavailable", zap.String("vault", ep), zap.Error(err))
		default:
			c.byGen[a.generation] = append(c.byGen[a.generation], a.share)
		}
		c.answers = append(c.answers, a)
	}
	return c
}

// ask exports one vault's share of handle. The state says what it answered;
// a share is StateUnproven until it is compared with the others (choose).
func ask(ctx context.Context, endpoint string, opts vault.DialOptions, handle string, decode func([]byte) (string, *vault.Share, error)) (memberAnswer, error) {
	a := memberAnswer{endpoint: endpoint}
	material, err := exportFrom(ctx, endpoint, opts, handle)
	switch {
	case err == nil:
		if a.generation, a.share, err = decode(material); err != nil {
			a.share, a.state = nil, StateUndecodable
			return a, err
		}
		a.state = StateUnproven
	case strings.Contains(err.Error(), "key not found"):
		a.state = StateAbsent
	case strings.Contains(err.Error(), "key deleted"):
		a.state = StateDeleted
	case strings.Contains(err.Error(), "policy.principals"):
		a.state = StateDenied
	default:
		a.state = StateNoAnswer
	}
	return a, err
}

// reconstruct rebuilds the DEK from the shares that agree (choose). ok is
// false when fewer than threshold do.
func (c collected) reconstruct(threshold int, test func(string) error) (string, bool, error) {
	got, err := choose(c.answers, threshold, test)
	if err != nil || got == nil {
		return "", false, err
	}
	return hex.EncodeToString(got.key), true, nil
}

// margin is what this read saw, once reconstruct has judged the shares.
func (c collected) margin(cfg Config) Margin {
	m := Margin{Members: len(cfg.Endpoints), Threshold: cfg.threshold(), At: time.Now().UTC(), Reads: reads(c.answers)}
	for _, r := range m.Reads {
		if r.State == StateOK || r.State == StateUnproven {
			m.Gave++
		}
	}
	return m
}

// report says loudly when a key was rebuilt but some vault did not give a
// right share of it: the app runs, and its key is closer to being lost.
func (c collected) report(log *zap.Logger) {
	for _, r := range reads(c.answers) {
		if r.State != StateOK && r.State != StateUnproven {
			log.Error("KEY REBUILT WITHOUT EVERY VAULT: a vault did not give a right share",
				zap.String("vault", r.Endpoint), zap.String("state", r.State))
		}
	}
}

// rebuild reconstructs handle's DEK, export only: it can never create a key.
// absent is true only when every vault reports the handle absent or deleted
// (a retire that already ran). Never use absent to decide a create.
func rebuild(ctx context.Context, log *zap.Logger, cfg Config, opts vault.DialOptions, handle string) (dekHex string, absent bool, err error) {
	got := collect(ctx, log, cfg, opts, handle, decodeShare)
	dekHex, ok, err := got.reconstruct(cfg.threshold(), cfg.TestKey)
	switch {
	case err != nil:
		return "", false, err
	case ok:
		return dekHex, false, nil
	case got.notFound+got.deleted == len(cfg.Endpoints):
		return "", true, nil
	}
	return "", false, fmt.Errorf("vaultkey: cannot rebuild %q (%d absent, %d deleted, %d denied of %d; last error: %v)", handle, got.notFound, got.deleted, got.denied, len(cfg.Endpoints), got.lastErr)
}

// renewalFor builds what a v2 create carries besides the share, from the whole
// key about to be split. nil means a v1 create: the grant alone.
type renewalFor func(key []byte) (*vault.Renewal, error)

func resolveOrProvision(ctx context.Context, log *zap.Logger, cfg Config, handle, grant string, imageDigest, appID []byte, renewal renewalFor) (string, string, bool, error) {
	if err := cfg.validate(); err != nil {
		return "", "", false, err
	}
	if handle == "" {
		return "", "", false, errors.New("vaultkey: empty key handle")
	}
	log = log.Named("vaultkey").With(zap.String("handle", handle))

	attToken, err := attestationToken(ctx, cfg)
	if err != nil {
		return "", "", false, fmt.Errorf("vaultkey: %w", err)
	}
	opts, err := dialOptions(cfg, imageDigest, appID, attToken)
	if err != nil {
		return "", "", false, err
	}

	// ---- Phase 1: try to collect existing shares -----------------------
	got := collect(ctx, log, cfg, opts, handle, decodeShare)
	byGen, notFound, denied, lastErr := got.byGen, got.notFound, got.denied, got.lastErr
	dekHex, ok, err := got.reconstruct(cfg.threshold(), cfg.TestKey)
	if cfg.OnRead != nil && got.notFound != len(cfg.Endpoints) {
		cfg.OnRead(got.margin(cfg), err)
	}
	if err != nil {
		return "", "", false, err
	}
	if ok {
		got.report(log)
		log.Info("volume DEK reconstructed from constellation")
		return dekHex, "vault:" + handle, true, nil
	}

	// The key EXISTS (some vault denied our export on policy grounds) but we
	// could not assemble a quorum we are authorised to read. This is the
	// upgrade gate, NOT a first boot. Fail CLOSED — never fall through to
	// create: a fresh DEK created onto the absent vaults would split the key's
	// generations and permanently corrupt it (the volume was formatted with the
	// original DEK). The app/data owner must promote this measurement first.
	if denied > 0 {
		return "", "", false, fmt.Errorf("vaultkey: key %q exists but this measurement is not authorised to reconstruct it (%d/%d vaults denied on policy) — the owner must approve (promote) this version before it can run", handle, denied, len(cfg.Endpoints))
	}

	// First boot requires a clean slate: every vault must agree the handle is
	// absent. A partial set (some shares present below quorum, or an unreachable
	// vault) is NOT a first boot — creating a fresh generation could split the
	// key — so fail and let the reconciler retry.
	if got.deleted > 0 {
		return "", "", false, fmt.Errorf("vaultkey: key %q was deleted on %d of %d vaults; it cannot be created again until it expires", handle, got.deleted, len(cfg.Endpoints))
	}
	if notFound != len(cfg.Endpoints) {
		if len(byGen) > 0 {
			return "", "", false, fmt.Errorf("vaultkey: key %q exists on some vaults but no share group meets threshold %d — refusing to create a new generation", handle, cfg.threshold())
		}
		return "", "", false, fmt.Errorf("vaultkey: cannot reconstruct (no share group meets threshold %d) and not every vault reports the handle absent; last error: %v", cfg.threshold(), lastErr)
	}
	if grant == "" {
		return "", "", false, fmt.Errorf("vaultkey: handle %q does not exist and no key-creation grant was supplied (the platform must mint one at deploy)", handle)
	}

	// The handle exists nowhere and we are about to create it. This is the last
	// point at which failing leaves no trace: once the key exists, every later
	// attempt reconstructs it and fails closed unless the backing storage is
	// there too.
	if cfg.BeforeProvision != nil {
		if err := cfg.BeforeProvision(); err != nil {
			return "", "", false, fmt.Errorf("vaultkey: refusing to create key %q: %w", handle, err)
		}
	}

	// Phase 1 and the create are not one step: a key move carrying this handle
	// member by member, or another create, can land in between. Ask again right
	// before creating and refuse if any vault now answers anything but absent:
	// a create interleaved with a carry could push the carried value below
	// threshold on its own handle.
	//
	// Residual: a carry landing in the moment between this check and the
	// createOn calls (the Shamir split) is caught per member by a first-attempt
	// "already exists" below, and the value made here is then never used; but
	// the members that already took its share keep an orphan generation, and
	// the carried value stands only if the carry reached threshold. Closing
	// that needs a vault-side compare-and-create. Over a volume that holds
	// data, the launcher's BeforeProvision refuses before any of this.
	//
	// Both cases refuse: a vault that holds the handle now, and a vault that
	// did not answer (it cannot be shown absent). They are told apart, so a
	// timeout does not read as a key move.
	if again := collect(ctx, log, cfg, opts, handle, decodeShare); again.notFound != len(cfg.Endpoints) {
		if p := again.present(); p > 0 {
			return "", "", false, fmt.Errorf("vaultkey: key %q appeared on %d of %d vaults while it was about to be created (a key move or another create in progress): refusing to create; retry once the move is done", handle, p, len(cfg.Endpoints))
		}
		return "", "", false, fmt.Errorf("vaultkey: key %q could not be confirmed absent on %d of %d vaults just before it was created (no answer: %v): refusing to create; retry when every vault answers", handle, again.unavailable, len(cfg.Endpoints), again.lastErr)
	}

	// ---- Phase 2: first boot — generate + create -----------------------
	dek := make([]byte, dekSize)
	if cfg.Material != nil {
		if len(cfg.Material) != dekSize {
			return "", "", false, fmt.Errorf("vaultkey: material has %d bytes, want %d", len(cfg.Material), dekSize)
		}
		copy(dek, cfg.Material)
	} else if _, err := rand.Read(dek); err != nil {
		return "", "", false, fmt.Errorf("vaultkey: generate DEK: %w", err)
	}
	generation := make([]byte, generationSize)
	if _, err := rand.Read(generation); err != nil {
		return "", "", false, fmt.Errorf("vaultkey: generate generation id: %w", err)
	}
	shares, err := vault.ShamirSplit(dek, cfg.threshold(), len(cfg.Endpoints))
	if err != nil {
		return "", "", false, fmt.Errorf("vaultkey: shamir split: %w", err)
	}
	var carried *vault.Renewal
	if renewal != nil {
		if carried, err = renewal(dek); err != nil {
			return "", "", false, fmt.Errorf("vaultkey: %w", err)
		}
	}

	acks, raced := 0, 0
	for i, ep := range cfg.Endpoints {
		payload := encodeShare(generation, shares[i])
		// One retry per vault: transient dial failures are common right
		// after a vault restart. The payload is identical, so a retry
		// can never split generations.
		var cerr error
		for attempt := 0; attempt < 2; attempt++ {
			cerr = createOn(ctx, ep, opts, handle, payload, grant, carried)
			if cerr == nil {
				acks++
				break
			}
			if strings.Contains(cerr.Error(), "already exists") {
				// On a first attempt, every vault answered absent twice just
				// before, so this share was written by someone else since: a
				// key move or another create; the key is then not used. On the
				// retry it may be our own first attempt that landed before its
				// answer was lost. Either way it is not counted.
				if attempt == 0 {
					raced++
				}
				break
			}
		}
		if cerr != nil {
			log.Warn("share create failed", zap.String("vault", ep), zap.Error(cerr))
		}
	}
	if raced > 0 {
		// The vaults that took this generation's share now hold a value nobody
		// uses; the handle's other value stands wherever it reached threshold.
		// Never format or open anything with this DEK.
		return "", "", false, fmt.Errorf("vaultkey: key %q was created by someone else on %d of %d vaults during this create (a key move or another create in progress): this value is not used; retry once the move is done", handle, raced, len(cfg.Endpoints))
	}
	if acks < cfg.threshold() {
		// The volume has NOT been formatted with this DEK; failing the
		// load here is safe and the reconciler will retry the whole
		// resolution with a fresh generation.
		return "", "", false, fmt.Errorf("vaultkey: only %d of %d vaults accepted a share (threshold %d) — refusing to use an unrecoverable DEK", acks, len(cfg.Endpoints), cfg.threshold())
	}
	log.Info("volume DEK generated in-enclave and created on constellation",
		zap.Int("acks", acks), zap.Int("threshold", cfg.threshold()))
	keyHex := hex.EncodeToString(dek)
	if renewal == nil {
		// Nothing is stored under this key yet, so a threshold of the vaults
		// is enough, as it was for the create; a wrong share is not. On a
		// failure the key stays where it is: the next load rebuilds it, and
		// formats nothing under it unless its shares prove it (Margin.Proven). A renewal or a rotation reads back itself, from
		// every vault, after its last step that may discard (readBackNew).
		if err := readBack(ctx, log, cfg, opts, handle, keyHex, false); err != nil {
			return "", "", false, err
		}
	}
	return keyHex, "vault:" + handle, false, nil
}

// Export reconstructs an opaque secret (e.g. a private-registry pull
// credential) the app owner created on the constellation, presenting this TEE's
// attested identity so a vault whose key policy grants THIS measurement
// ExportKey will release its share. Unlike a volume DEK the material is plain
// raw shares (no generation prefix, arbitrary length) — the layout the owner's
// CreateKeyShares writes — so this exports k shares and Shamir-reconstructs. It
// never creates: the key must already exist (the owner registered it).
//
// imageDigest/appID stamp this TEE's vault-client identity exactly as for a DEK
// resolution; the credential's policy gates release on the manager measurement.
func Export(ctx context.Context, log *zap.Logger, cfg Config, handle string, imageDigest, appID []byte) ([]byte, error) {
	if err := cfg.validate(); err != nil {
		return nil, err
	}
	if handle == "" {
		return nil, errors.New("vaultkey: empty key handle")
	}
	log = log.Named("vaultkey").With(zap.String("handle", handle))

	attToken, err := attestationToken(ctx, cfg)
	if err != nil {
		return nil, fmt.Errorf("vaultkey: %w", err)
	}
	opts, err := dialOptions(cfg, imageDigest, appID, attToken)
	if err != nil {
		return nil, err
	}

	got := collect(ctx, log, cfg, opts, handle, decodeRawShare)
	shares := got.byGen[""]
	if len(shares) >= cfg.threshold() {
		secret, err := vault.ShamirReconstruct(shares[:cfg.threshold()])
		if err != nil {
			return nil, fmt.Errorf("vaultkey: reconstruct: %w", err)
		}
		log.Info("secret reconstructed from constellation", zap.Int("shares", len(shares)))
		return secret, nil
	}
	if got.denied > 0 {
		return nil, fmt.Errorf("vaultkey: key %q exists but this measurement is not authorised to export it (%d/%d vaults denied on policy) — the owner must grant this manager measurement ExportKey on the credential", handle, got.denied, len(cfg.Endpoints))
	}
	if got.deleted > 0 {
		return nil, fmt.Errorf("vaultkey: credential %q was deleted on %d of %d vaults — register a new one before deploying", handle, got.deleted, len(cfg.Endpoints))
	}
	if got.notFound == len(cfg.Endpoints) {
		return nil, fmt.Errorf("vaultkey: credential %q does not exist on the constellation — register it before deploying", handle)
	}
	return nil, fmt.Errorf("vaultkey: only %d of %d usable shares (threshold %d); last error: %v", len(shares), len(cfg.Endpoints), cfg.threshold(), got.lastErr)
}

// vaultConn is the part of a vault session this package uses; tests fake it.
type vaultConn interface {
	ExportKey(ctx context.Context, handle string) ([]byte, error)
	CreateKey(ctx context.Context, handle string, material []byte, grant string) (uint64, error)
	CreateKeyRenewal(ctx context.Context, handle string, material []byte, grant string, r vault.Renewal) (uint64, error)
	GetPolicyRaw(ctx context.Context, handle string) (json.RawMessage, uint32, error)
	GetVaultIdentity(ctx context.Context) (vault.VaultIdentity, error)
	GetKeyInfo(ctx context.Context, handle string) (vault.KeyInfo, error)
	RetireKey(ctx context.Context, handle, successor string, successorMembers []string) (bool, error)
	FreezeForCarry(ctx context.Context, handle string, policyVersion uint32, seconds uint64) (uint32, uint64, error)
	DiscardCarry(ctx context.Context, handle string) error
	Close() error
}

// dial opens an attested session to one vault (opts pins and verifies it). A
// variable so tests can replace it.
var dial = func(ctx context.Context, endpoint string, opts vault.DialOptions) (vaultConn, error) {
	return vault.Dial(ctx, vault.VaultRegistration{ID: endpoint, Endpoint: endpoint, Status: "static"}, opts)
}

func exportFrom(ctx context.Context, endpoint string, opts vault.DialOptions, handle string) ([]byte, error) {
	c, err := dial(ctx, endpoint, opts)
	if err != nil {
		return nil, err
	}
	defer c.Close()
	return c.ExportKey(ctx, handle)
}

// createOn creates this vault's share. With renewal set it is a v2 create
// (formats §9): in place with a predecessor, or with the carried policy.
func createOn(ctx context.Context, endpoint string, opts vault.DialOptions, handle string, material []byte, grant string, renewal *vault.Renewal) error {
	c, err := dial(ctx, endpoint, opts)
	if err != nil {
		return err
	}
	defer c.Close()
	if renewal != nil {
		_, err = c.CreateKeyRenewal(ctx, handle, material, grant, *renewal)
	} else {
		_, err = c.CreateKey(ctx, handle, material, grant)
	}
	return err
}

// oneServer is a quote verification by s alone. The runtime asks its servers
// one at a time (verifiedBy, and the vault client for the first), so each
// check names exactly one.
func oneServer(s ratls.AttestationServer) ratls.QuoteVerification {
	return ratls.QuoteVerification{Base: []ratls.AttestationServer{s}}
}

// bearer is tok as a TokenSource, or none when it is empty.
func bearer(tok string) ratls.TokenSource {
	if tok == "" {
		return nil
	}
	return ratls.StaticToken(tok)
}

// quoteChecksFor is one check per server in servers, in order. Each pinned
// server needs an OIDC bearer, which the manager fetched from mgmt-service (it
// has no OIDC key of its own): a token goes only to the servers pinned at
// boot, and the request's server, when it is not one of them, is asked with
// none.
func quoteChecksFor(cfg Config, servers []string, attToken string) []ratls.QuoteVerification {
	out := make([]ratls.QuoteVerification, len(servers))
	for i, u := range servers {
		s := ratls.AttestationServer{URL: u}
		if slices.Contains(cfg.PinnedAttestationServers, u) {
			s.Token = bearer(attToken)
		}
		out[i] = oneServer(s)
	}
	return out
}
