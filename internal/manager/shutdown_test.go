//go:build testhooks

package manager

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"

	"go.uber.org/zap"

	"github.com/Privasys/enclave-os-virtual/internal/launcher"
)

// Once the manager has received SIGTERM, its status and any new load answer
// 503 "shutting down" with since when: the containers it stops are not
// missing apps, and a load sent to it would be lost.
func TestShuttingDownRefusesStatusAndLoads(t *testing.T) {
	l := launcher.New(launcher.Config{}, zap.NewNop())
	s := &Server{log: zap.NewNop(), launcher: l}

	w := httptest.NewRecorder()
	s.handleStatus(w, withRole(httptest.NewRequest(http.MethodGet, "/api/v1/status", nil), "monitoring"))
	if w.Code != http.StatusOK {
		t.Fatalf("before the signal: %d", w.Code)
	}

	launcher.MarkShuttingDownForTest(l)

	w = httptest.NewRecorder()
	s.handleStatus(w, withRole(httptest.NewRequest(http.MethodGet, "/api/v1/status", nil), "monitoring"))
	var body map[string]string
	_ = json.Unmarshal(w.Body.Bytes(), &body)
	if w.Code != http.StatusServiceUnavailable || body["error"] != "shutting down" || body["shutting_down_since"] == "" || w.Header().Get("Retry-After") == "" {
		t.Fatalf("status while shutting down: %d %v", w.Code, body)
	}

	load := `{"name":"x","image":"example.invalid/x@sha256:` + strings.Repeat("0", 64) + `","port":10001}`
	w = httptest.NewRecorder()
	s.handleLoadContainer(w, withRole(httptest.NewRequest(http.MethodPost, "/api/v1/containers", strings.NewReader(load)), "manager"))
	if w.Code != http.StatusServiceUnavailable {
		t.Fatalf("a load while shutting down: %d %s", w.Code, w.Body.String())
	}
	// A key rotation and an owner-signed policy are refused too: a dying host
	// would cut the one off and may not persist the other.
	w = httptest.NewRecorder()
	r := withRole(httptest.NewRequest(http.MethodPost, "/api/v1/containers/x/rotate-key", strings.NewReader(`{}`)), "manager")
	r.SetPathValue("name", "x")
	s.notWhileShuttingDown(s.handleRotateKey)(w, r)
	if w.Code != http.StatusServiceUnavailable {
		t.Fatalf("a key rotation while shutting down: %d %s", w.Code, w.Body.String())
	}
	w = httptest.NewRecorder()
	r = httptest.NewRequest(http.MethodPut, "/api/v1/containers/x/policy", strings.NewReader(`{}`))
	r.SetPathValue("name", "x")
	s.notWhileShuttingDown(s.handleSetAppPolicy)(w, r)
	if w.Code != http.StatusServiceUnavailable {
		t.Fatalf("a policy while shutting down: %d %s", w.Code, w.Body.String())
	}
	// The role checks still come first: a caller without them learns nothing.
	w = httptest.NewRecorder()
	s.handleStatus(w, withRole(httptest.NewRequest(http.MethodGet, "/api/v1/status", nil), ""))
	if w.Code != http.StatusForbidden {
		t.Fatalf("no role while shutting down: %d", w.Code)
	}
}

// The mutating routes a dying host would accept and lose are registered behind
// the guard (inside requireAuth where they have it): read from the route table
// itself, so a route re-registered without it fails here.
func TestShuttingDownGuardsTheMutatingRoutes(t *testing.T) {
	src, err := os.ReadFile("manager.go")
	if err != nil {
		t.Fatal(err)
	}
	text := strings.Join(strings.Fields(string(src)), " ")
	for _, route := range []string{
		`"POST /api/v1/containers/{name}/rotate-key", s.requireAuth(s.notWhileShuttingDown(`,
		`"POST /api/v1/data-key/rotate", s.requireAuth(s.notWhileShuttingDown(`,
		`"POST /api/v1/data-key/renew", s.requireAuth(s.notWhileShuttingDown(`,
		`"PUT /api/v1/containers/{name}/dependencies", s.requireAuth(s.notWhileShuttingDown(`,
		`"PUT /api/v1/containers/{name}/policy", s.notWhileShuttingDown(`,
		`"POST /api/v1/volumes/{name}/resize", s.requireAuth(s.notWhileShuttingDown(`,
		`"DELETE /api/v1/volumes/{name}", s.requireAuth(s.notWhileShuttingDown(`,
		`"POST /api/v1/volumes/{name}/backups", s.requireAuth(s.notWhileShuttingDown(`,
		`"PUT /api/v1/volumes/{name}/backups/policy", s.requireAuth(s.notWhileShuttingDown(`,
		`"POST /api/v1/volumes/{name}/backups/move", s.requireAuth(s.notWhileShuttingDown(`,
	} {
		if !strings.Contains(text, route) {
			t.Errorf("not registered behind the shutdown guard: %s", route)
		}
	}
}
