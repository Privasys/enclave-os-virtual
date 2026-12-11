package launcher

import (
	"slices"
	"testing"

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
