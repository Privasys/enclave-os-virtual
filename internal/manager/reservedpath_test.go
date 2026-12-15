//go:build testhooks

package manager

import (
	"bytes"
	"go/ast"
	"go/parser"
	"go/token"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"

	"go.uber.org/zap"

	"github.com/Privasys/enclave-os-virtual/internal/launcher"
)

// No path under /__privasys reaches a container, on any host and in any
// spelling an app's server could read as that prefix: the runtime answers
// 404 for any it does not serve itself (Security condition 4, insights
// dashboard sign-in, 2026-12-15).
func TestNoReservedPathReachesTheContainer(t *testing.T) {
	ids, _ := newIdentityServer(t)
	log := zap.NewNop()
	l := launcher.New(launcher.Config{}, log)
	s := New(Config{}, log, l, ids.verifier)

	var hits atomic.Int64
	var lastPath atomic.Value
	app := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		lastPath.Store(r.URL.String())
		w.WriteHeader(299)
	}))
	t.Cleanup(app.Close)
	upstream := strings.TrimPrefix(app.URL, "http://")

	const host, alias = "reserved.apps.test", "shop.example.org"
	launcher.RegisterAppForTest(l, "reserved", host, launcher.FreezeState{AppID: toolAppHex}, nil)
	s.RegisterAppHost(host, upstream)
	h := s.handler()

	send := func(rawHost, rawPath string, direct bool) int {
		t.Helper()
		r := httptest.NewRequest(http.MethodGet, "https://"+rawHost+"/", nil)
		u, err := url.ParseRequestURI(rawPath)
		if err != nil {
			// A path net/url will not parse cannot be sent through the
			// proxy either; set it raw.
			u = &url.URL{Path: rawPath}
		}
		r.URL.Path, r.URL.RawPath, r.URL.RawQuery = u.Path, u.RawPath, u.RawQuery
		r.RequestURI = rawPath
		r.Host = rawHost
		if direct {
			// Caddy's direct-alias route: Host rewritten to the platform
			// name, the adopter's name in X-Forwarded-Host.
			r.Host = host
			r.Header.Set("X-Forwarded-Host", alias)
		}
		r.RemoteAddr = "127.0.0.1:40000"
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		return w.Code
	}

	reserved := []string{
		"/__privasys",
		"/__privasys/",
		"/__privasys/insights/",
		"/__privasys/insights/login",
		"/__privasys/insights/callback?code=abc&state=x",
		"/__privasys/unknown/deep/path",
		"/__PRIVASYS/insights/callback",
		"/x/../__privasys/insights/callback",
		"//__privasys/insights/callback",
		"/./__privasys/insights",
		"/%5F%5Fprivasys/insights/callback",
		"/__privasys%2Finsights%2Fcallback",
		"/__privasys;v=1/insights",
		"/\\__privasys/insights",
	}
	for _, direct := range []bool{false, true} {
		for _, p := range reserved {
			before := hits.Load()
			code := send(host, p, direct)
			if hits.Load() != before {
				t.Errorf("direct=%v %q reached the container (as %v)", direct, p, lastPath.Load())
			}
			if code == 299 || code/100 == 2 && code != http.StatusOK {
				t.Errorf("direct=%v %q: status %d", direct, p, code)
			}
		}
	}
	// Ordinary paths still reach the app, on both legs.
	for _, p := range []string{"/", "/privasys/x", "/__privasysx", "/a/__privasys/b"} {
		for _, direct := range []bool{false, true} {
			if code := send(host, p, direct); code != 299 {
				t.Errorf("direct=%v %q: status %d, want the app's 299", direct, p, code)
			}
		}
	}
}

// The guard is the app proxy itself, and nothing in the manager reaches a
// container another way: no other ReverseProxy, and every proxy call goes
// through s.appProxy (a reservedGuard).
func TestTheAppProxyIsTheOnlyWayToAContainer(t *testing.T) {
	files, _ := filepath.Glob("*.go")
	fset := token.NewFileSet()
	for _, f := range files {
		if strings.HasSuffix(f, "_test.go") {
			continue
		}
		src, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		if bytes.Contains(src, []byte("NewSingleHostReverseProxy")) {
			t.Errorf("%s builds another reverse proxy", f)
		}
		file, err := parser.ParseFile(fset, f, src, 0)
		if err != nil {
			t.Fatal(err)
		}
		ast.Inspect(file, func(n ast.Node) bool {
			cl, ok := n.(*ast.CompositeLit)
			if !ok {
				return true
			}
			if sel, ok := cl.Type.(*ast.SelectorExpr); ok && sel.Sel.Name == "ReverseProxy" {
				// The only one is the guard's next, built in New.
				if f != "manager.go" {
					t.Errorf("%s: a ReverseProxy outside New", fset.Position(cl.Pos()))
				}
			}
			return true
		})
	}
	var s Server
	if _, ok := any(s.appProxy).(reservedGuard); !ok {
		t.Fatal("appProxy is not the reserved-path guard")
	}
}

func TestReservedPathReadings(t *testing.T) {
	for p, want := range map[string]bool{
		"/__privasys/a":    true,
		"/a/../__privasys": true,
		"/__Privasys/":     true,
		"/__privasys;x":    true,
		"/__privasysx":     false,
		"/x/__privasys":    false,
		"/":                false,
	} {
		if got := reservedPath(&url.URL{Path: p}); got != want {
			t.Errorf("%q: %v", p, got)
		}
	}
	if !reservedPath(&url.URL{Path: "/x", RawPath: "/%2E%2E/__privasys/y"}) {
		t.Error("an encoded dot segment in the raw path was not caught")
	}
}
