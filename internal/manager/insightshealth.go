package manager

import (
	"net/http"
	"time"

	"github.com/Privasys/enclave-os-virtual/internal/auth"
	"github.com/Privasys/enclave-os-virtual/internal/launcher"
)

// runtimeStartedAt is when this manager process started: the runtime's
// start as the health feed reports it.
var runtimeStartedAt = time.Now()

// insightsHealthReport is GET /api/v1/insights-health, version 1 of the
// contract the control plane decodes strictly: every member present, no
// nulls, apps never null.
type insightsHealthReport struct {
	HourStart        int64                        `json:"hour_start"`
	RuntimeStartedAt int64                        `json:"runtime_started_at"`
	Apps             []launcher.InsightsAppHealth `json:"apps"`
}

// handleInsightsHealth serves GET /api/v1/insights-health (monitoring role):
// for every app with insights on, the last completed hour's totals, so the
// control plane can page on an unreadable or overflowing store. It carries
// no route, no dimension and no reader identity.
func (s *Server) handleInsightsHealth(w http.ResponseWriter, r *http.Request) {
	result := r.Context().Value(authResultKey).(*auth.AuthResult)
	if !result.HasMonitoringAccess() {
		s.jsonError(w, http.StatusForbidden, "monitoring role required")
		return
	}
	now := time.Now()
	rep := insightsHealthReport{RuntimeStartedAt: runtimeStartedAt.Unix(), Apps: []launcher.InsightsAppHealth{}}
	if s.launcher != nil {
		var start time.Time
		start, rep.Apps = s.launcher.InsightsHealth(now)
		rep.HourStart = start.Unix()
	} else {
		rep.HourStart = now.UTC().Truncate(time.Hour).Add(-time.Hour).Unix()
	}
	s.writeJSON(w, http.StatusOK, rep)
}
