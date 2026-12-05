package manager

import (
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"go.uber.org/zap"

	"github.com/Privasys/enclave-os-virtual/internal/edge"
	"github.com/Privasys/enclave-os-virtual/internal/launcher"
	"github.com/Privasys/enclave-os-virtual/pkg/surfaces"
)

// A container on the bridge reaches the manager with no TLS and no leg
// marker. It must never reach an app host: not a sibling's undeclared route
// (which a markerless request would otherwise reach as RA-TLS), not with a
// marker it set itself, and not through the session relay or the gateway
// mux. Callers from the host (Caddy) keep every leg as before.
func TestBridgeCallersNeverReachAnAppHost(t *testing.T) {
	log := zap.NewNop()
	s := New(Config{}, log, launcher.New(launcher.Config{}, log), nil)

	app := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/private-record" {
			io.WriteString(w, "SIBLING-PRIVATE transport="+r.Header.Get(TransportHeader))
			return
		}
		io.WriteString(w, "SIBLING-PUBLIC")
	}))
	t.Cleanup(app.Close)
	const host = "sibling.apps.test"
	s.RegisterAppHost(host, strings.TrimPrefix(app.URL, "http://"))
	s.SetSurfaces(host, &surfaces.Surfaces{})
	h := s.handler()

	call := func(remote, method, path string, hdr map[string]string) (int, string) {
		t.Helper()
		r := httptest.NewRequest(method, "http://"+host+path, nil)
		r.Host = host
		r.RemoteAddr = remote
		for k, v := range hdr {
			r.Header.Set(k, v)
		}
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		return w.Code, w.Body.String()
	}

	for _, remote := range []string{"10.88.0.7:40000", "10.88.3.200:40000", "192.0.2.10:40000"} {
		for _, c := range []struct {
			name, method, path string
			hdr                map[string]string
		}{
			{"markerless private route", "GET", "/private-record", nil},
			{"with a terminate marker it set", "GET", "/private-record", map[string]string{edge.Header: "terminate"}},
			{"with a direct marker it set", "GET", "/private-record", map[string]string{edge.Header: "direct"}},
			{"with a transport it set", "GET", "/private-record", map[string]string{TransportHeader: TransportSealed}},
			{"the health path", "GET", "/healthz", nil},
			{"a session init", "POST", "/__privasys/session-bootstrap", nil},
			{"a sealed body", "POST", "/private-record", map[string]string{"Content-Type": "application/privasys-sealed+cbor"}},
			{"a gateway mux upgrade", "GET", "/", map[string]string{"Connection": "Upgrade", "Upgrade": "privasys-mux/1"}},
		} {
			code, body := call(remote, c.method, c.path, c.hdr)
			if code != http.StatusForbidden || strings.Contains(body, "SIBLING") {
				t.Errorf("%s from %s: %d %q; want 403 and no app answer", c.name, remote, code, body)
			}
		}
	}

	// The host keeps today's legs: RA-TLS (no marker) reaches the app as
	// attested, the terminate leg is refused on an undeclared route.
	code, body := call("127.0.0.1:40000", "GET", "/private-record", nil)
	if code != http.StatusOK || body != "SIBLING-PRIVATE transport="+TransportAttested {
		t.Fatalf("RA-TLS from the host: %d %q", code, body)
	}
	code, body = call("127.0.0.1:40000", "GET", "/private-record", map[string]string{edge.Header: "terminate"})
	if code != http.StatusForbidden || strings.Contains(body, "SIBLING") {
		t.Fatalf("terminate leg from the host: %d %q; want the sealing refusal", code, body)
	}
}

// A container keeps its platform routes over the bridge.
func TestBridgeCallersKeepThePlatformRoutes(t *testing.T) {
	log := zap.NewNop()
	s := New(Config{}, log, launcher.New(launcher.Config{}, log), nil)
	h := s.handler()
	r := httptest.NewRequest("GET", "http://10.88.0.1:9443/healthz", nil)
	r.RemoteAddr = "10.88.0.7:40000"
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	if w.Code != http.StatusOK {
		t.Fatalf("healthz from the bridge: %d %q", w.Code, w.Body.String())
	}
	// A container route still answers from the bridge (refused here for the
	// missing token, not for the address).
	r = httptest.NewRequest("POST", "http://10.88.0.1:9443/api/v1/egress-identity", nil)
	r.RemoteAddr = "10.88.0.7:40000"
	w = httptest.NewRecorder()
	h.ServeHTTP(w, r)
	if w.Code == http.StatusForbidden || w.Code == http.StatusNotFound {
		t.Fatalf("container route from the bridge: %d %q", w.Code, w.Body.String())
	}
}
