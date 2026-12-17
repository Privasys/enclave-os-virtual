package manager

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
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
	// The role checks still come first: a caller without them learns nothing.
	w = httptest.NewRecorder()
	s.handleStatus(w, withRole(httptest.NewRequest(http.MethodGet, "/api/v1/status", nil), ""))
	if w.Code != http.StatusForbidden {
		t.Fatalf("no role while shutting down: %d", w.Code)
	}
}
