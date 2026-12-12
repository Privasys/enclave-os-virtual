package manager

import (
	"context"
	"crypto/x509"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	ratls "enclave-os-mini/clients/go/ratls"

	"github.com/Privasys/enclave-os-virtual/internal/launcher"
	"go.uber.org/zap"
)

func newTestVerifier() *ingressVerifier {
	return newIngressVerifier(zap.NewNop(), func() []launcher.AttestationServer { return nil }, false)
}

// TestStripPeerHeadersRemovesNamespace proves every X-Privasys-Peer-* header is
// removed while unrelated headers survive — the anti-spoof invariant.
func TestStripPeerHeadersRemovesNamespace(t *testing.T) {
	r, _ := http.NewRequest("GET", "http://app/", nil)
	r.Header.Set("X-Privasys-Peer-Verified", "true")
	r.Header.Set("X-Privasys-Peer-App-Id", "deadbeef")
	r.Header.Set("X-Privasys-Peer-Cert-Der", "spoofed")
	r.Header.Set("Authorization", "Bearer keep-me")
	r.Header.Set("Content-Type", "application/json")

	stripPeerHeaders(r)

	for h := range r.Header {
		if len(h) >= len(peerHeaderPrefix) && http.CanonicalHeaderKey(h)[:len(peerHeaderPrefix)] == peerHeaderPrefix {
			t.Fatalf("peer header survived stripping: %s", h)
		}
	}
	if r.Header.Get("Authorization") != "Bearer keep-me" {
		t.Fatal("Authorization header was wrongly stripped")
	}
	if r.Header.Get("Content-Type") != "application/json" {
		t.Fatal("Content-Type header was wrongly stripped")
	}
}

// TestEnforceNonMutualHostStripsAndPasses proves that for a host with no
// allowed-caller policy (server-auth only), enforce scrubs any spoofed peer
// headers and permits the request. A caller cannot forge an attested identity.
func TestEnforceNonMutualHostStripsAndPasses(t *testing.T) {
	v := newTestVerifier()
	r, _ := http.NewRequest("GET", "http://not-mutual.example/", nil)
	r.Host = "not-mutual.example"
	r.Header.Set("X-Privasys-Peer-Verified", "true") // forged by the caller

	if err := v.enforce(r); err != nil {
		t.Fatalf("non-mutual host should pass, got %v", err)
	}
	if got := r.Header.Get("X-Privasys-Peer-Verified"); got != "" {
		t.Fatalf("forged peer header survived on non-mutual host: %q", got)
	}
}

// TestEnforceMutualHostWithoutCertPassesAnonymously proves the manager-side
// half of the ALPN split: on a mutual-auth host, a request carrying NO client
// certificate is an anonymous caller (a gateway-terminated browser, which
// cannot produce a TEE-bound cert), not a failed one. It proceeds with the peer
// namespace scrubbed, so the app's own authentication decides and anything
// gated on an attested caller still fails closed.
//
// This is a regression guard: rejecting here would make every mutual-auth app
// unreachable from the web the moment allowed_callers is set — which is exactly
// what would break chat's sealed sessions to confidential-ai.
func TestEnforceMutualHostWithoutCertPassesAnonymously(t *testing.T) {
	v := newTestVerifier()
	v.setPolicy("app.example", &ratls.DependencySet{
		Entries: []ratls.DependencyEntry{{AppID: "deadbeef"}},
	}, nil, "")

	r, _ := http.NewRequest("GET", "http://app.example/", nil)
	r.Host = "app.example"
	// No X-Privasys-Peer-Cert-Der, and a forged verdict the caller supplied.
	r.Header.Set("X-Privasys-Peer-Verified", "true")
	r.Header.Set("X-Privasys-Peer-App-Id", "cafebabe")

	if err := v.enforce(r); err != nil {
		t.Fatalf("certless request on a mutual host must pass anonymously, got %v", err)
	}
	if got := r.Header.Get("X-Privasys-Peer-Verified"); got != "" {
		t.Fatalf("forged peer verdict survived: %q", got)
	}
	if got := r.Header.Get("X-Privasys-Peer-App-Id"); got != "" {
		t.Fatalf("forged peer app-id survived: %q", got)
	}
}

// TestEnforceMutualHostWithBadCertRejects proves the other side of that rule:
// presenting a certificate that fails verification is an attack, not an
// anonymous call, and must be rejected rather than downgraded.
func TestEnforceMutualHostWithBadCertRejects(t *testing.T) {
	v := newTestVerifier()
	v.setPolicy("app.example", &ratls.DependencySet{
		Entries: []ratls.DependencyEntry{{AppID: "deadbeef"}},
	}, nil, "")

	r, _ := http.NewRequest("GET", "http://app.example/", nil)
	r.Host = "app.example"
	r.Header.Set("X-Privasys-Peer-Cert-Der", "not-base64-DER!!")
	r.Header.Set("X-Privasys-Peer-Channel-Binder", "AAAA")

	if err := v.enforce(r); err == nil {
		t.Fatal("an undecodable client certificate must be rejected, not downgraded to anonymous")
	}
}

// TestSetPolicyStoreAndRemove proves policy registration and removal, and that
// an empty entry set is treated as "no policy".
func TestSetPolicyStoreAndRemove(t *testing.T) {
	v := newTestVerifier()
	if _, ok := v.policyFor("app.example"); ok {
		t.Fatal("no policy expected initially")
	}
	v.setPolicy("App.Example", &ratls.DependencySet{Entries: []ratls.DependencyEntry{{AppID: "x"}}}, nil, "")
	if _, ok := v.policyFor("app.example"); !ok {
		t.Fatal("policy should be found case-insensitively")
	}
	v.setPolicy("app.example", nil, nil, "")
	if _, ok := v.policyFor("app.example"); ok {
		t.Fatal("nil policy should remove the entry")
	}
	v.setPolicy("app.example", &ratls.DependencySet{}, nil, "") // empty entries
	if _, ok := v.policyFor("app.example"); ok {
		t.Fatal("empty-entry policy should be treated as no policy")
	}
}

// The wildcard is honoured only with a platform allow-list: without one it
// is dropped and the pinned entries stay; alone, it leaves no policy at all.
func TestSetPolicyWildcardNeedsPlatforms(t *testing.T) {
	v := newTestVerifier()
	wild := ratls.DependencyEntry{AppID: anyCallerAppID}
	pinned := ratls.DependencyEntry{AppID: "x"}

	v.setPolicy("a.example", &ratls.DependencySet{Entries: []ratls.DependencyEntry{wild, pinned}}, nil, "")
	p, ok := v.policyFor("a.example")
	if !ok || p.admitsAnyCaller() || len(p.set.Entries) != 1 || p.set.Entries[0].AppID != "x" {
		t.Fatalf("wildcard without platforms must be dropped, pinned entry kept: %+v", p)
	}

	v.setPolicy("b.example", &ratls.DependencySet{Entries: []ratls.DependencyEntry{wild}}, nil, "")
	if _, ok := v.policyFor("b.example"); ok {
		t.Fatal("a lone wildcard without platforms must leave no policy")
	}

	v.setPolicy("c.example", &ratls.DependencySet{Entries: []ratls.DependencyEntry{wild}}, []string{"d4602590b11c770aa7b9ee404649e802"}, "")
	p, ok = v.policyFor("c.example")
	if !ok || !p.admitsAnyCaller() || len(p.platforms) != 1 {
		t.Fatalf("wildcard with platforms must be installed: %+v", p)
	}
}

func TestAppIDMatches(t *testing.T) {
	raw := []byte{0xde, 0xad, 0xbe, 0xef}
	if !appIDMatches("deadbeef", raw) {
		t.Fatal("lowercase hex app-id should match")
	}
	if !appIDMatches("DEADBEEF", raw) {
		t.Fatal("app-id match should be case-insensitive")
	}
	if appIDMatches("deadbe", raw) {
		t.Fatal("different app-id must not match")
	}
	if appIDMatches("deadbeef", nil) {
		t.Fatal("empty caller app-id must not match")
	}
}

// verdictClock drives the verdict table's sweep.
type verdictClock struct{ t time.Time }

func (c *verdictClock) now() time.Time      { return c.t }
func (c *verdictClock) add(d time.Duration) { c.t = c.t.Add(d) }

func clockedVerifier() (*ingressVerifier, *verdictClock) {
	v := newTestVerifier()
	c := &verdictClock{t: time.Now()}
	v.clock = c.now
	return v, c
}

// A large verdict table sweeps expired verdicts at most once per interval,
// not on every insert.
func TestVerdictSweepIsRateLimited(t *testing.T) {
	v, c := clockedVerifier()
	v.mu.Lock()
	defer v.mu.Unlock()
	v.verdicts["h"] = v.newVerdictTable(verdictMax)
	for i := 0; i <= verdictSweepAbove; i++ {
		_ = v.recordVerdictLocked(fmt.Sprintf("old-%d", i), &peerVerdict{host: "h", mono: c.t})
	}
	c.add(2 * verdictTTL)
	_ = v.recordVerdictLocked("a", &peerVerdict{host: "h", mono: c.t})
	if n := v.verdicts["h"].Len(); n != 1 {
		t.Fatalf("after the first sweep the table holds %d, want 1", n)
	}
	for i := 0; i <= verdictSweepAbove; i++ {
		_ = v.recordVerdictLocked(fmt.Sprintf("old2-%d", i), &peerVerdict{host: "h", mono: c.t.Add(-2 * verdictTTL)})
	}
	_ = v.recordVerdictLocked("b", &peerVerdict{host: "h", mono: c.t})
	if n := v.verdicts["h"].Len(); n != verdictSweepAbove+3 {
		t.Fatalf("a second sweep ran inside the interval: table holds %d", n)
	}
	c.add(2 * verdictSweepInterval)
	_ = v.recordVerdictLocked("c", &peerVerdict{host: "h", mono: c.t})
	if n := v.verdicts["h"].Len(); n != 3 {
		t.Fatalf("after the interval the table holds %d, want 3", n)
	}
}

// A full table of live verdicts refuses a new connection's evidence and keeps
// every live caller; the connection's own verdict is still replaced. A full
// table sweeps no more often than any other (once per interval), and a
// sweep after the interval frees the expired verdicts.
func TestVerdictTableRefusesWhenFull(t *testing.T) {
	v, c := clockedVerifier()
	v.mu.Lock()
	defer v.mu.Unlock()
	v.verdicts["h"] = v.newVerdictTable(verdictMax)
	for i := 0; i < verdictMax; i++ {
		if err := v.recordVerdictLocked(fmt.Sprintf("live-%d", i), &peerVerdict{host: "h", mono: c.t}); err != nil {
			t.Fatal(err)
		}
	}
	if err := v.recordVerdictLocked("new", &peerVerdict{host: "h", mono: c.t}); err != errVerdictTableFull {
		t.Fatalf("a new verdict in a full table: %v", err)
	}
	if _, ok := v.verdicts["h"].Get("new"); ok || v.verdicts["h"].Len() != verdictMax {
		t.Fatal("a live verdict was evicted, or the new one recorded")
	}
	if err := v.recordVerdictLocked("live-7", &peerVerdict{host: "h", mono: c.t}); err != nil {
		t.Fatalf("a known connection's re-attestation was refused: %v", err)
	}

	for i := 0; i < verdictMax; i++ {
		_ = v.recordVerdictLocked(fmt.Sprintf("live-%d", i), &peerVerdict{host: "h", mono: c.t.Add(-2 * verdictTTL)})
	}
	if err := v.recordVerdictLocked("new", &peerVerdict{host: "h", mono: c.t}); err != errVerdictTableFull {
		t.Fatalf("a full table swept inside the interval: %v", err)
	}
	c.add(2 * verdictSweepInterval)
	if err := v.recordVerdictLocked("new", &peerVerdict{host: "h", mono: c.t}); err != nil {
		t.Fatalf("a full table of expired verdicts was not swept: %v", err)
	}
	if v.verdicts["h"].Len() != 1 {
		t.Fatalf("after the sweep the table holds %d, want 1", v.verdicts["h"].Len())
	}
}

// An owner who names their own attestation server has it asked in addition to
// every platform server, with no platform credential and the restricted
// client; every other host has the platform's servers alone, each with its
// token; and a URL the owner may not name refuses the callers instead of
// leaving them to the platform's servers.
func TestOwnerAttestationServerIsAddedNotReplacing(t *testing.T) {
	v := newIngressVerifier(zap.NewNop(), func() []launcher.AttestationServer {
		return []launcher.AttestationServer{
			{URL: "https://as.platform.example/verify", Token: "platform-token"},
			{URL: "https://as2.platform.example/verify", Token: "token-2"},
		}
	}, false)
	set := &ratls.DependencySet{Entries: []ratls.DependencyEntry{{AppID: "deadbeef"}}}
	v.setPolicy("owned.example", set, nil, "https://as.owner.example/verify")
	v.setPolicy("plain.example", set, nil, "")
	v.setPolicy("bad.example", set, nil, "http://169.254.169.254/verify")
	v.setPolicy("same.example", set, nil, "https://as.platform.example/verify")

	platform := func(t *testing.T, checks []quoteCheck) {
		t.Helper()
		if len(checks) < 2 {
			t.Fatalf("%d checks, want the two platform servers first", len(checks))
		}
		for i, want := range []struct{ url, token string }{{"https://as.platform.example/verify", "platform-token"}, {"https://as2.platform.example/verify", "token-2"}} {
			q := checks[i]
			if q.owner || q.cfg.Base[0].URL != want.url || tokenOf(q) != want.token || q.cfg.Base[0].HTTPClient != nil {
				t.Errorf("check %d: endpoint %q, token %q, owner %v", i, q.cfg.Base[0].URL, tokenOf(q), q.owner)
			}
		}
	}

	p, _ := v.policyFor("owned.example")
	checks, err := v.quoteVerifications(p)
	if err != nil {
		t.Fatalf("owner's server: %v", err)
	}
	platform(t, checks)
	if len(checks) != 3 {
		t.Fatalf("owner's server: %d checks, want 3", len(checks))
	}
	if q := checks[2]; !q.owner || q.cfg.Base[0].URL != "https://as.owner.example/verify" || tokenOf(q) != "" || q.cfg.Base[0].HTTPClient != v.ownerClient || q.cfg.Base[0].HTTPClient == nil {
		t.Errorf("owner's server: endpoint %q, token %q, restricted client %v", q.cfg.Base[0].URL, tokenOf(q), q.cfg.Base[0].HTTPClient == v.ownerClient)
	}

	p, _ = v.policyFor("plain.example")
	if checks, err = v.quoteVerifications(p); err != nil {
		t.Fatalf("platform's servers: %v", err)
	}
	platform(t, checks)
	if len(checks) != 2 {
		t.Fatalf("platform's servers: %d checks, want 2", len(checks))
	}

	// An owner naming one of the platform's servers has it asked once, with its token.
	p, _ = v.policyFor("same.example")
	if checks, err = v.quoteVerifications(p); err != nil {
		t.Fatal(err)
	}
	platform(t, checks)
	if len(checks) != 2 {
		t.Fatalf("an owner naming a platform server: %d checks, want 2", len(checks))
	}

	p, _ = v.policyFor("bad.example")
	if _, err = v.quoteVerifications(p); err == nil {
		t.Fatal("an unusable owner's server fell back instead of refusing")
	}
}

// With no platform attestation server, every caller is refused, whether or
// not the owner named a server of their own.
func TestNoPlatformServerRefuses(t *testing.T) {
	v := newTestVerifier()
	set := &ratls.DependencySet{Entries: []ratls.DependencyEntry{{AppID: "deadbeef"}}}
	v.setPolicy("owned.example", set, nil, "https://as.owner.example/verify")
	v.setPolicy("plain.example", set, nil, "")
	for _, h := range []string{"owned.example", "plain.example"} {
		p, _ := v.policyFor(h)
		if _, err := v.quoteVerifications(p); err != errNoPlatformServer {
			t.Errorf("%s: %v, want errNoPlatformServer", h, err)
		}
	}
	// verifyEvidence refuses an owner-only list too, without asking anyone.
	p, _ := v.policyFor("owned.example")
	asked := stubVerifyEvidence(t, nil)
	owner := quoteCheck{cfg: oneQuoteServer(ratls.AttestationServer{URL: "https://as.owner.example/verify"}), owner: true}
	if _, err := v.verifyEvidence("owned.example", p, nil, nil, &ratls.VerificationPolicy{}, []quoteCheck{owner}); err != errNoPlatformServer {
		t.Fatalf("owner-only checks: %v", err)
	}
	if len(*asked) != 0 {
		t.Fatalf("servers asked with no platform server: %v", *asked)
	}
}

// stubVerifyEvidence replaces ratls.VerifyEvidence with one that records the
// attestation server each call names and fails for those in refuse.
func stubVerifyEvidence(t *testing.T, refuse map[string]bool) *[]string {
	t.Helper()
	asked := &[]string{}
	old := verifyEvidenceFn
	t.Cleanup(func() { verifyEvidenceFn = old })
	verifyEvidenceFn = func(_ *x509.Certificate, _ *ratls.Evidence, pol *ratls.VerificationPolicy) (ratls.CertInfo, error) {
		url := pol.QuoteVerification.Base[0].URL
		*asked = append(*asked, url)
		if refuse[url] {
			return ratls.CertInfo{}, fmt.Errorf("%s refused", url)
		}
		return ratls.CertInfo{}, nil
	}
	return asked
}

// Every server is asked, the platform's first, and a caller is admitted only
// when all of them verify it; any one refusing refuses the caller, and the
// owner's server's detail is not handed back.
func TestEveryAttestationServerMustConfirm(t *testing.T) {
	v := newIngressVerifier(zap.NewNop(), func() []launcher.AttestationServer {
		return []launcher.AttestationServer{{URL: "https://p1/verify", Token: "t1"}, {URL: "https://p2/verify", Token: "t2"}}
	}, false)
	set := &ratls.DependencySet{Entries: []ratls.DependencyEntry{{AppID: "deadbeef"}}}
	v.setPolicy("owned.example", set, nil, "https://as.owner.example/verify")
	p, _ := v.policyFor("owned.example")
	checks, err := v.quoteVerifications(p)
	if err != nil {
		t.Fatal(err)
	}
	base := &ratls.VerificationPolicy{TEE: ratls.TeeTypeTDX}
	all := []string{"https://p1/verify", "https://p2/verify", "https://as.owner.example/verify"}

	asked := stubVerifyEvidence(t, nil)
	if _, err := v.verifyEvidence("owned.example", p, nil, nil, base, checks); err != nil {
		t.Fatalf("every server verified: %v", err)
	}
	if !slices.Equal(*asked, all) {
		t.Fatalf("asked %v, want %v", *asked, all)
	}
	if len(base.QuoteVerification.Base) != 0 {
		t.Fatal("the caller's base policy was changed")
	}
	if len(p.slots) != 0 || len(v.ownerSlots) != 0 {
		t.Fatal("a finished verification kept its slots")
	}

	for _, refused := range all {
		stubVerifyEvidence(t, map[string]bool{refused: true})
		_, err := v.verifyEvidence("owned.example", p, nil, nil, base, checks)
		if err == nil {
			t.Fatalf("%s refused, the caller was admitted", refused)
		}
		if refused == "https://as.owner.example/verify" {
			if err != errOwnerServerRefused {
				t.Fatalf("owner's server refused: %v", err)
			}
		} else if !strings.Contains(err.Error(), refused) {
			t.Fatalf("%s refused: %v", refused, err)
		}
	}
}

// Each host has its own verdict table: an app whose callers fill theirs
// (with the owner's own server, cheaply) leaves every other app's room. A
// new verifier, or removing the policy, drops the host's verdicts; a change
// of callers alone keeps them.
func TestVerdictTablesArePerHost(t *testing.T) {
	v, c := clockedVerifier()
	set := &ratls.DependencySet{Entries: []ratls.DependencyEntry{{AppID: "deadbeef"}}}
	v.setPolicy("owned.example", set, nil, "https://as.owner.example/verify")
	v.setPolicy("Plain.Example", set, nil, "")

	v.mu.Lock()
	for i := 0; i < ownerVerdictMax; i++ {
		if err := v.recordVerdictLocked(fmt.Sprintf("c-%d", i), &peerVerdict{host: "owned.example", mono: c.t}); err != nil {
			t.Fatal(err)
		}
	}
	if err := v.recordVerdictLocked("one-more", &peerVerdict{host: "owned.example", mono: c.t}); err != errVerdictTableFull {
		t.Fatalf("the owner-verified host's table is not capped at %d: %v", ownerVerdictMax, err)
	}
	if err := v.recordVerdictLocked("other", &peerVerdict{host: "plain.example", mono: c.t}); err != nil {
		t.Fatalf("another host's caller was refused: %v", err)
	}
	if err := v.recordVerdictLocked("x", &peerVerdict{host: "unknown.example", mono: c.t}); err != errPolicyChanged {
		t.Fatalf("a verdict for a host without a policy: %v", err)
	}
	v.mu.Unlock()

	// Callers change, same verifier: the verdicts stay.
	v.setPolicy("owned.example", &ratls.DependencySet{Entries: []ratls.DependencyEntry{{AppID: "cafebabe"}}}, nil, "https://as.owner.example/verify")
	if n := v.verdicts["owned.example"].Len(); n != ownerVerdictMax {
		t.Fatalf("a callers-only change dropped verdicts: %d left", n)
	}
	// Another verifier: the table starts afresh.
	v.setPolicy("owned.example", set, nil, "https://as.other.example/verify")
	if n := v.verdicts["owned.example"].Len(); n != 0 {
		t.Fatalf("verdicts survived a change of verifier: %d", n)
	}
	// Removed: no policy, no table.
	v.setPolicy("plain.example", nil, nil, "")
	if _, ok := v.verdicts["plain.example"]; ok {
		t.Fatal("verdicts survived the policy's removal")
	}
}

// A host's verifications to its owner's server are bounded, and so are the
// manager's across hosts: past either bound a caller is told to retry,
// without the request being sent.
func TestOwnerServerVerificationsAreBounded(t *testing.T) {
	v := newTestVerifier()
	set := &ratls.DependencySet{Entries: []ratls.DependencyEntry{{AppID: "deadbeef"}}}
	v.setPolicy("a.example", set, nil, "https://as.owner.example/verify")
	v.setPolicy("b.example", set, nil, "https://as.owner.example/verify")
	a, _ := v.policyFor("a.example")
	b, _ := v.policyFor("b.example")

	for i := 0; i < ownerHostSlots; i++ {
		a.slots <- struct{}{}
	}
	asked := stubVerifyEvidence(t, nil)
	checks := []quoteCheck{
		{cfg: oneQuoteServer(ratls.AttestationServer{URL: "https://as.platform.example/verify"})},
		{cfg: oneQuoteServer(ratls.AttestationServer{URL: "https://as.owner.example/verify"}), owner: true},
	}
	if _, err := v.verifyEvidence("a.example", a, nil, nil, nil, checks); err != errOwnerServerBusy {
		t.Fatalf("a host with every slot in flight: %v", err)
	}
	for i := 0; i < ownerSlotsMax; i++ {
		v.ownerSlots <- struct{}{}
	}
	if _, err := v.verifyEvidence("b.example", b, nil, nil, nil, checks); err != errOwnerServerBusy {
		t.Fatalf("the manager with every slot in flight: %v", err)
	}
	if len(b.slots) != 0 {
		t.Fatal("a refused verification kept its host slot")
	}
	if len(*asked) != 0 {
		t.Fatalf("a busy refusal asked %v", *asked)
	}
}

// The same policy applied again (a reload, a re-delivery) is kept as it is,
// so the verifications in flight still record and the slots stay bounded.
func TestSetPolicyKeepsAnUnchangedPolicy(t *testing.T) {
	v := newTestVerifier()
	set := func() *ratls.DependencySet {
		return &ratls.DependencySet{Entries: []ratls.DependencyEntry{{AppID: "deadbeef"}}}
	}
	v.setPolicy("a.example", set(), []string{"p1"}, "https://as.owner.example/verify")
	before, _ := v.policyFor("a.example")
	v.setPolicy("a.example", set(), []string{"p1"}, "https://as.owner.example/verify")
	if after, _ := v.policyFor("a.example"); after != before {
		t.Fatal("an unchanged policy was replaced")
	}
	v.setPolicy("a.example", set(), []string{"p2"}, "https://as.owner.example/verify")
	if after, _ := v.policyFor("a.example"); after == before {
		t.Fatal("a changed policy was kept")
	}
}

// A verdict counts only while an entry still admits the caller's app id.
func TestAdmitsAppID(t *testing.T) {
	p := &ingressPolicy{set: &ratls.DependencySet{Entries: []ratls.DependencyEntry{{AppID: "DEADBEEF"}}}}
	if !p.admitsAppID("deadbeef") || p.admitsAppID("cafebabe") || p.admitsAppID("") {
		t.Error("pinned entry")
	}
	p = &ingressPolicy{set: &ratls.DependencySet{Entries: []ratls.DependencyEntry{{AppID: anyCallerAppID}}}}
	if !p.admitsAppID("cafebabe") || p.admitsAppID("") {
		t.Error("wildcard entry")
	}
	p = &ingressPolicy{set: &ratls.DependencySet{Entries: []ratls.DependencyEntry{{AppID: ""}}}}
	if !p.admitsAppID("") || !p.admitsAppID("cafebabe") {
		t.Error("entry for any app id")
	}
}

// tokenOf is the bearer a check sends its one server, or "" for none.
func tokenOf(q quoteCheck) string {
	if q.cfg.Base[0].Token == nil {
		return ""
	}
	tok, _ := q.cfg.Base[0].Token.Token(context.Background())
	return tok
}
