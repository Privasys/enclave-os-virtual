package launcher

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/Privasys/enclave-os-virtual/internal/vaultkey"
	"go.uber.org/zap"
)

// The ingress verifier is handed every configured attestation server, each
// once and with its own token, not only the first.
func TestPlatformAttestationServersListsEveryServer(t *testing.T) {
	l := New(Config{AttestationServers: []string{"https://as.pinned.example/verify", "https://as2.pinned.example/verify", "", "https://as.pinned.example/verify"}}, zap.NewNop())
	l.attestationTokens = map[string]string{"https://as.pinned.example/verify": "t1", "https://as2.pinned.example/verify": "t2"}
	got := l.PlatformAttestationServers()
	want := []AttestationServer{{URL: "https://as.pinned.example/verify", Token: "t1"}, {URL: "https://as2.pinned.example/verify", Token: "t2"}}
	if !slices.Equal(got, want) {
		t.Fatalf("got %v, want %v", got, want)
	}
	if got := New(Config{}, zap.NewNop()).PlatformAttestationServers(); len(got) != 0 {
		t.Fatalf("no server configured: %v", got)
	}
}

// A PUT of the attestation servers can add servers and set tokens, never
// remove or replace a boot-pinned one, and the hash covers the full list.
func TestSetAttestationServersKeepsPinned(t *testing.T) {
	const pinned = "https://as.pinned.example/verify"
	l := New(Config{AttestationServers: []string{pinned}}, zap.NewNop())
	bootHash := l.attestationServersHash

	n, hash := l.SetAttestationServers([]AttestationServer{{URL: "https://as.other.example/verify", Token: "o"}})
	want := []string{pinned, "https://as.other.example/verify"}
	if !slices.Equal(l.cfg.AttestationServers, want) || n != 2 {
		t.Fatalf("replacing the pinned server: %v (%d), want %v", l.cfg.AttestationServers, n, want)
	}
	sorted := slices.Clone(want)
	slices.Sort(sorted)
	if sum := sha256.Sum256([]byte(strings.Join(sorted, "\n"))); hash != hex.EncodeToString(sum[:]) || l.attestationServersHash != sum {
		t.Fatalf("hash %s does not cover the full list", hash)
	}
	got := l.PlatformAttestationServers()
	if len(got) != 2 || got[0].URL != pinned || got[1] != (AttestationServer{URL: "https://as.other.example/verify", Token: "o"}) {
		t.Fatalf("platform servers after the PUT: %v", got)
	}

	// Naming the pinned server sets its token; a repeat is listed once.
	l.SetAttestationServers([]AttestationServer{{URL: pinned, Token: "p"}, {URL: pinned}, {URL: ""}})
	if !slices.Equal(l.cfg.AttestationServers, []string{pinned}) || l.AttestationToken(pinned) != "p" {
		t.Fatalf("pinned server with a token: %v, token %q", l.cfg.AttestationServers, l.AttestationToken(pinned))
	}
	if l.attestationServersHash != bootHash || !l.hasAttestationServers {
		t.Fatal("the pinned list alone does not hash as at boot")
	}

	// An empty list removes nothing.
	if n, _ := l.SetAttestationServers(nil); n != 1 || !slices.Equal(l.cfg.AttestationServers, []string{pinned}) {
		t.Fatalf("an empty list: %v", l.cfg.AttestationServers)
	}
}

// A runtime vault call keeps the boot-pinned servers whatever server the
// request names: the request's is asked in addition (vaultkey), and a server
// a PUT added is not made a pinned one. A recorded predecessor's group is
// verified by the same pinned servers.
func TestVaultCallsKeepPinnedServers(t *testing.T) {
	const pinned = "https://as.pinned.example/verify"
	l := New(Config{AttestationServers: []string{pinned}}, zap.NewNop())
	l.SetAttestationServers([]AttestationServer{{URL: "https://as.added.example/verify"}})
	cfg := l.volumeVaultConfig(LoadRequest{VaultAttestationServer: "https://as.request.example/verify"})
	if !slices.Equal(cfg.PinnedAttestationServers, []string{pinned}) || cfg.AttestationServerURL != "https://as.request.example/verify" {
		t.Fatalf("pinned %v, request's %q", cfg.PinnedAttestationServers, cfg.AttestationServerURL)
	}
	cfg.PinnedAttestationServers[0] = "changed"
	if l.pinnedAttestationServers[0] != pinned {
		t.Fatal("a vault config shares the launcher's pinned list")
	}

	prevPath, prevRead := keyPredecessorPath, keyExpiryRead
	keyPredecessorPath = filepath.Join(t.TempDir(), "pred.json")
	t.Cleanup(func() { keyPredecessorPath, keyExpiryRead = prevPath, prevRead })
	var seen []string
	keyExpiryRead = func(_ context.Context, _ *zap.Logger, c vaultkey.Config, _ string, _, _ []byte) (uint64, error) {
		seen = c.PinnedAttestationServers
		return 0, nil
	}
	p := vaultkey.Predecessor{Handle: "h/v2", Endpoints: []string{"x:1"}, Mrenclave: "00", AttestationServer: "https://as.old.example/verify"}
	l.fillPredecessorExpiries(context.Background(), "c", l.volumeVaultConfig(LoadRequest{}), nil, make([]byte, 16), []vaultkey.Predecessor{p})
	if !slices.Equal(seen, []string{pinned}) {
		t.Fatalf("a predecessor's group is verified by %v", seen)
	}

	if got := New(Config{}, zap.NewNop()).volumeVaultConfig(LoadRequest{VaultAttestationServer: "https://as.request.example/verify"}); len(got.PinnedAttestationServers) != 0 {
		t.Fatalf("no boot-pinned server, yet pinned %v", got.PinnedAttestationServers)
	}
}

// everyURL is a TokenSource that has a token for any server.
type everyURL struct{}

func (everyURL) Token(string) string { return "platform" }

// A token goes only to the servers pinned at boot: a server a PUT added gets
// only the token given for it, or none, never the platform's.
func TestPlatformTokenOnlyToPinnedServers(t *testing.T) {
	const pinned, added, addedTok = "https://as.pinned.example/verify", "https://as.added.example/verify", "https://as.given.example/verify"
	l := New(Config{AttestationServers: []string{pinned}}, zap.NewNop())
	l.SetTokenSource(everyURL{})
	l.SetAttestationServers([]AttestationServer{{URL: added}, {URL: addedTok, Token: "given"}})
	want := []AttestationServer{{URL: pinned, Token: "platform"}, {URL: added}, {URL: addedTok, Token: "given"}}
	if got := l.PlatformAttestationServers(); !slices.Equal(got, want) {
		t.Fatalf("got %+v, want %+v", got, want)
	}
}
