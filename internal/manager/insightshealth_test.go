package manager

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"go.uber.org/zap"
)

// GET /api/v1/insights-health needs the monitoring role and answers the
// strict v1 shape: hour_start, runtime_started_at, apps (never null).
func TestInsightsHealthHandler(t *testing.T) {
	s := &Server{log: zap.NewNop()}
	get := func(role string) *httptest.ResponseRecorder {
		w := httptest.NewRecorder()
		s.handleInsightsHealth(w, withRole(httptest.NewRequest(http.MethodGet, "/api/v1/insights-health", nil), role))
		return w
	}
	if w := get(""); w.Code != http.StatusForbidden {
		t.Fatalf("no role: %d", w.Code)
	}
	w := get("monitoring")
	if w.Code != http.StatusOK {
		t.Fatalf("monitoring: %d", w.Code)
	}
	var rep struct {
		HourStart        int64             `json:"hour_start"`
		RuntimeStartedAt int64             `json:"runtime_started_at"`
		Apps             []json.RawMessage `json:"apps"`
	}
	dec := json.NewDecoder(bytes.NewReader(w.Body.Bytes()))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&rep); err != nil {
		t.Fatal(err)
	}
	if rep.HourStart%3600 != 0 || rep.RuntimeStartedAt == 0 || rep.Apps == nil || len(rep.Apps) != 0 {
		t.Fatalf("report %s", w.Body.Bytes())
	}
}
