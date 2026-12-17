package manager

import (
	"net/http"
	"time"
)

// refuseWhileShuttingDown answers 503 "shutting down" once the manager has
// received SIGTERM (launcher.ShuttingDown), and reports whether it did. The
// status would otherwise shrink as the containers stop, and the control plane
// would read them as missing and redeploy into a host about to power off; a
// load sent then would be accepted and lost (m1, 2026-12-17). The body says
// since when, so the control plane can bound how long it waits.
func (s *Server) refuseWhileShuttingDown(w http.ResponseWriter) bool {
	if s.launcher == nil {
		return false
	}
	down, since := s.launcher.ShuttingDown()
	if !down {
		return false
	}
	w.Header().Set("Retry-After", "60")
	s.writeJSON(w, http.StatusServiceUnavailable, map[string]any{
		"error":               "shutting down",
		"shutting_down_since": since.Format(time.RFC3339Nano),
	})
	return true
}
