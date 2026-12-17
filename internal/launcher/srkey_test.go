package launcher

import (
	"context"
	"encoding/hex"
	"errors"
	"sync"
	"testing"

	"go.uber.org/zap"

	"github.com/Privasys/enclave-os-virtual/internal/vaultkey"
)

// seedRouter records which seed each Host serves with.
type seedRouter struct {
	fakeAppHostRouter
	mu    sync.Mutex
	seeds map[string]string
}

func (r *seedRouter) SetSessionRelayIdentityKeySeed(host string, seed []byte) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.seeds[host] = hex.EncodeToString(seed)
	return nil
}

func (r *seedRouter) ClearSessionRelayIdentityKey(host string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	delete(r.seeds, host)
}

func (r *seedRouter) seed(host string) string {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.seeds[host]
}

// fakeSeeds answers each handle with its own seed, or fails it.
func fakeSeeds(t *testing.T, seeds map[string]string, calls *int) {
	t.Helper()
	prev := resolveSessionRelaySeed
	resolveSessionRelaySeed = func(ctx context.Context, log *zap.Logger, cfg vaultkey.Config, handle, grant string, digest, appID []byte) (string, string, bool, error) {
		*calls++
		if s, ok := seeds[handle]; ok {
			return s, "vault:" + handle, true, nil
		}
		return "", "", false, errors.New("vault unavailable")
	}
	t.Cleanup(func() { resolveSessionRelaySeed = prev })
}

const (
	seedA = "1111111111111111111111111111111111111111111111111111111111111111"
	seedB = "2222222222222222222222222222222222222222222222222222222222222222"
	appA  = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	appB  = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
)

// A second app on the same Host resolves its own key: never the first app's
// cached one, and if its own resolve fails the first app's key is gone all
// the same (the Host falls back to an ephemeral key).
func TestSessionRelayKeyIsPerAppOnAHost(t *testing.T) {
	r := &seedRouter{seeds: map[string]string{}}
	l := &Launcher{log: zap.NewNop(), appHostRouter: r}
	calls := 0
	fakeSeeds(t, map[string]string{"h/a": seedA, "h/b": seedB}, &calls)
	host := "app.apps.test.example"
	ctx := context.Background()

	if !l.resolveSessionRelayKey(ctx, LoadRequest{AppId: appA, SessionRelayKeyHandle: "h/a"}, host, nil, "") || r.seed(host) != seedA {
		t.Fatalf("app A: %q", r.seed(host))
	}
	// The same app again: cached, nothing installed, no vault call.
	if l.resolveSessionRelayKey(ctx, LoadRequest{AppId: appA, SessionRelayKeyHandle: "h/a"}, host, nil, "") || calls != 1 {
		t.Fatalf("app A again: calls %d", calls)
	}
	// Another app id on the same Host resolves its own key.
	if !l.resolveSessionRelayKey(ctx, LoadRequest{AppId: appB, SessionRelayKeyHandle: "h/b"}, host, nil, "") || r.seed(host) != seedB {
		t.Fatalf("app B: %q", r.seed(host))
	}
	// A third app whose resolve fails never serves with B's key.
	if l.resolveSessionRelayKey(ctx, LoadRequest{AppId: appA, SessionRelayKeyHandle: "h/missing"}, host, nil, "") || r.seed(host) != "" {
		t.Fatalf("failed resolve kept %q", r.seed(host))
	}
	// An app with no handle on that Host does not inherit a key either.
	l.resolveSessionRelayKey(ctx, LoadRequest{AppId: appB, SessionRelayKeyHandle: "h/b"}, host, nil, "")
	if l.resolveSessionRelayKey(ctx, LoadRequest{AppId: appA}, host, nil, "") || r.seed(host) != "" {
		t.Fatalf("an app without a handle kept %q", r.seed(host))
	}
}

// forgetSessionRelayKey (unload, a failed load) clears both the cache and the
// Host's key, so the next load resolves again.
func TestForgetSessionRelayKey(t *testing.T) {
	r := &seedRouter{seeds: map[string]string{}}
	l := &Launcher{log: zap.NewNop(), appHostRouter: r}
	calls := 0
	fakeSeeds(t, map[string]string{"h/a": seedA}, &calls)
	host := "app.apps.test.example"
	req := LoadRequest{AppId: appA, SessionRelayKeyHandle: "h/a"}
	l.resolveSessionRelayKey(context.Background(), req, host, nil, "")
	l.forgetSessionRelayKey(host)
	if r.seed(host) != "" {
		t.Fatal("the Host still serves the key")
	}
	if !l.resolveSessionRelayKey(context.Background(), req, host, nil, "") || calls != 2 {
		t.Fatalf("not resolved again after forget (calls %d)", calls)
	}
}
