package manager

import (
	"context"
	"errors"
	"net/http"
	"time"

	"go.uber.org/zap"

	"github.com/Privasys/enclave-os-virtual/internal/auth"
	"github.com/Privasys/enclave-os-virtual/internal/bootstrap"
	"github.com/Privasys/enclave-os-virtual/internal/launcher"
	"github.com/Privasys/enclave-os-virtual/internal/vaultkey"
)

// keyCheckTimeout bounds a check of the /data key; an app's has the launcher's
// own limit.
const keyCheckTimeout = 5 * time.Minute

// The key checks: read a key in use from every vault and test it on the data,
// with nothing created, moved or changed. Manager role: each one makes every
// vault release a share, and takes 1 GB of memory for a moment. One at a time
// on a host, for that memory.
//
//	POST /api/v1/containers/{name}/key-check
//	POST /api/v1/data-key/check

// handleContainerKeyCheck checks the key of an app's volume.
func (s *Server) handleContainerKeyCheck(w http.ResponseWriter, r *http.Request) {
	name := r.PathValue("name")
	s.keyCheck(w, r, func(result *auth.AuthResult) bool { return s.permitsContainer(w, result, name) },
		func(ctx context.Context) (vaultkey.KeyCheck, error) {
			return s.launcher.CheckVolumeKey(ctx, name, bootstrap.EnoughMemoryToTestAKey)
		})
}

// handleDataKeyCheck checks the key of this host's /data.
func (s *Server) handleDataKeyCheck(w http.ResponseWriter, r *http.Request) {
	s.keyCheck(w, r, func(*auth.AuthResult) bool { return true },
		func(ctx context.Context) (vaultkey.KeyCheck, error) {
			device, err := findDataDevice()
			if err != nil {
				return vaultkey.KeyCheck{}, err
			}
			return bootstrap.CheckDataKey(ctx, s.log, bootstrap.Config{}, device)
		})
}

func (s *Server) keyCheck(w http.ResponseWriter, r *http.Request, permits func(*auth.AuthResult) bool, check func(context.Context) (vaultkey.KeyCheck, error)) {
	result := r.Context().Value(authResultKey).(*auth.AuthResult)
	if !result.HasManagerAccess() {
		s.jsonError(w, http.StatusForbidden, "manager role required to check a key")
		return
	}
	if !permits(result) {
		return
	}
	if !s.keyChecking.TryLock() {
		s.writeJSON(w, http.StatusConflict, map[string]string{"error": "another key check is running on this host", "code": "key_check_running"})
		return
	}
	defer s.keyChecking.Unlock()
	ctx, cancel := context.WithTimeout(r.Context(), keyCheckTimeout)
	defer cancel()
	c, err := check(ctx)
	if err != nil {
		code, body := keyCheckFailure(err)
		s.writeJSON(w, code, body)
		return
	}
	s.log.Info("key check", zap.String("handle", c.Handle), zap.String("result", c.Result), zap.String("reason", c.Reason))
	s.writeJSON(w, http.StatusOK, c)
}

// keyCheckFailure is the answer when there was nothing to check, or not now.
func keyCheckFailure(err error) (int, map[string]string) {
	switch {
	case errors.Is(err, bootstrap.ErrDataKeyBusy):
		return http.StatusConflict, dataKeyBusy(err)
	case errors.Is(err, launcher.ErrKeyMoving):
		return http.StatusConflict, map[string]string{"error": err.Error(), "code": "key_moving"}
	case errors.Is(err, launcher.ErrNotLoaded), errors.Is(err, vaultkey.ErrNoVaultKey):
		return http.StatusNotFound, map[string]string{"error": err.Error()}
	}
	return http.StatusInternalServerError, map[string]string{"error": err.Error()}
}
