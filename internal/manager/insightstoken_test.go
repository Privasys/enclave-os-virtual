//go:build testhooks

package manager

import (
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"go.uber.org/zap"

	"github.com/Privasys/enclave-os-virtual/internal/launcher"
	"github.com/Privasys/enclave-os-virtual/pkg/routeauth"
)

// An insights dashboard token (azp privasys-insights) is the runtime's alone:
// no gate accepts it as a bearer and no container ever receives it, even on a
// route no gate guards (Security, insights sign-in review, 2026-12-15).
func TestInsightsTokenIsNeverABearer(t *testing.T) {
	ids, iss := newIdentityServer(t)
	log := zap.NewNop()
	l := launcher.New(launcher.Config{}, log)
	s := New(Config{}, log, l, ids.verifier)

	var sawAuth []string
	app := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		sawAuth = append(sawAuth, r.Header.Get("Authorization"))
		io.WriteString(w, "app sub="+r.Header.Get("X-Privasys-Sub"))
	}))
	t.Cleanup(app.Close)
	upstream := strings.TrimPrefix(app.URL, "http://")

	const host = "insights.apps.test"
	st := launcher.FreezeState{
		AppID:     toolAppHex,
		ConfigAPI: &launcher.ConfigAPISpec{Method: http.MethodPost, Path: "/configure", Optional: true},
		RouteAuth: []routeauth.RouteAuth{
			{Tool: "owner", Path: "/v1/owner", Policy: routeauth.PolicyOwner},
			{Tool: "me", Path: "/v1/me", Policy: routeauth.PolicyAuthenticated},
		},
	}
	launcher.RegisterAppForTest(l, "insights", host, st, nil)
	s.RegisterAppHost(host, upstream)
	h := s.handler()

	ownerRole := map[string]any{"roles": []string{"enclave-os-virtual:app:" + toolAppHex + ":owner"}}
	insights := func(aud string, extra map[string]any) string {
		claims := map[string]any{"azp": "privasys-insights", "typ": "at+jwt"}
		for k, v := range extra {
			claims[k] = v
		}
		return iss.token(t, "acct-1", aud, claims)
	}
	call := func(method, path, tok string) (int, string) {
		t.Helper()
		r := httptest.NewRequest(method, "https://"+host+path, nil)
		r.Host = host
		r.RemoteAddr = "127.0.0.1:40000"
		r.Header.Set("Authorization", "Bearer "+tok)
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		return w.Code, w.Body.String()
	}

	appTok := insights("app:"+toolAppHex, nil)
	platformOwner := insights("enclave-os-virtual", ownerRole)
	for _, c := range []struct {
		name, method, path, tok string
	}{
		{"an authenticated route", "GET", "/v1/me", appTok},
		{"an owner route, app audience", "GET", "/v1/owner", appTok},
		{"an owner route, owner role", "GET", "/v1/owner", platformOwner},
		{"the configure gate", "POST", "/configure", platformOwner},
	} {
		code, body := call(c.method, c.path, c.tok)
		if code == http.StatusOK {
			t.Errorf("%s: accepted an insights token (%d %q)", c.name, code, body)
		}
	}
	// The control: the same claims without the insights client pass the
	// authenticated route, so the refusal is the azp and nothing else.
	plain := iss.token(t, "acct-1", "app:"+toolAppHex, map[string]any{"typ": "at+jwt", "act": map[string]any{"client_id": "privasys-wallet"}})
	if code, body := call("GET", "/v1/me", plain); code != http.StatusOK {
		t.Fatalf("control token refused: %d %q", code, body)
	}

	// On a route no gate guards, the app is reached but never gets the token.
	sawAuth = nil
	if code, _ := call("GET", "/v1/plain", appTok); code != http.StatusOK {
		t.Fatalf("unguarded route: %d", code)
	}
	for _, a := range sawAuth {
		if strings.Contains(a, appTok) {
			t.Fatal("the container received an insights token")
		}
	}
	if len(sawAuth) == 0 {
		t.Fatal("the unguarded route did not reach the app")
	}
}
