package manager

import (
	"net/http"

	"go.uber.org/zap"

	"github.com/Privasys/enclave-os-virtual/internal/auth"
	"github.com/Privasys/enclave-os-virtual/internal/bootstrap"
)

// handleKeyHealth serves GET /api/v1/key-health (monitoring role): the carried
// key generations a failed move could not discard, always present, an empty
// list when none. The monitor pages while it is not empty. Beside it, the
// /data key generations a renewal gave up, until they expire. An unreadable
// list answers 503, never an empty list. Last, the machine's memory, because
// the /data key is not renewed when there is too little to test it: null when unknown.
func (s *Server) handleKeyHealth(w http.ResponseWriter, r *http.Request) {
	result := r.Context().Value(authResultKey).(*auth.AuthResult)
	if !result.HasMonitoringAccess() {
		s.jsonError(w, http.StatusForbidden, "monitoring role required")
		return
	}
	if s.cfg.StaleKeys == nil {
		s.jsonError(w, http.StatusServiceUnavailable, "the stale key list on /data could not be read")
		return
	}
	if s.cfg.GivenUp == nil {
		s.jsonError(w, http.StatusServiceUnavailable, "the list of given-up key generations on /data could not be read")
		return
	}
	leftovers, err := s.cfg.GivenUp.Leftovers(r.Context(), findDataDevice)
	if err != nil {
		s.log.Error("given-up key generations not shown: the /data header could not be read", zap.Error(err))
		s.jsonError(w, http.StatusServiceUnavailable, "the /data header could not be read to check the list of given-up key generations")
		return
	}
	mem, err := memoryFigure()
	if err != nil {
		s.log.Warn("available memory not shown", zap.Error(err))
	}
	s.writeJSON(w, http.StatusOK, map[string]any{
		"stale_key_generations": s.cfg.StaleKeys.Views(),
		"given_up_generations":  leftovers,
		"memory":                mem,
	})
}

// memoryFigure is bootstrap.ReadMemoryFigure; tests replace it.
var memoryFigure = bootstrap.ReadMemoryFigure

// recordStale adds the stale generation a failed data-key move left, if any.
func (s *Server) recordStale(err error) {
	if ok, rerr := s.cfg.StaleKeys.Record(err); ok && rerr != nil {
		s.log.Error("stale key generation not recorded on /data: the ERROR line above is the only trace", zap.Error(rerr))
	}
}
