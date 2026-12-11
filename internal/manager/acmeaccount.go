package manager

import (
	"encoding/json"
	"net/http"

	"go.uber.org/zap"

	"github.com/Privasys/enclave-os-virtual/internal/auth"
	"github.com/Privasys/enclave-os-virtual/internal/launcher"
)

// handleForgetACMEAccount handles DELETE /api/v1/containers/{name}/acme-account:
// the deliberate reset of an app's ACME account, for an owner who re-pins
// CAA to the next one. The runtime's record and the sealed file go, and the
// next load of the app seals a new account. Nothing else ever does this: a
// deleted file alone makes the load refuse (launcher.ErrACMEAccountMissing).
func (s *Server) handleForgetACMEAccount(w http.ResponseWriter, r *http.Request) {
	result := r.Context().Value(authResultKey).(*auth.AuthResult)
	if !result.HasManagerAccess() {
		s.jsonError(w, http.StatusForbidden, "manager role required to reset an ACME account")
		return
	}
	name := r.PathValue("name")
	if !s.permitsContainer(w, result, name) {
		return
	}
	appID := s.launcher.AppIDOf(name)
	if name == "" || appID == "" {
		s.jsonError(w, http.StatusConflict, "container carries no app id, so it has no ACME account")
		return
	}
	if err := launcher.ForgetACMEAccount(name, appID); err != nil {
		s.log.Error("ACME account reset failed", zap.String("container", name), zap.Error(err))
		s.jsonError(w, http.StatusInternalServerError, err.Error())
		return
	}
	s.log.Warn("ACME account reset on request: the next load seals a new account, and CAA pins on the old one stop matching",
		zap.String("container", name), zap.String("app_id", appID), zap.String("subject", result.Subject))
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{"app_id": appID, "status": "forgotten"})
}
