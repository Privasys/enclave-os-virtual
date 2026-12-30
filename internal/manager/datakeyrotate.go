package manager

// Moving this enclave's /data DEK onto another vault constellation.
//
// A prod confidential VM has no operator shell — that is the point of it — so
// this cannot be a command someone runs on the box. The control plane drives
// it over the manager's authenticated API, exactly as it drives a container
// volume's KEK rotation, and the work itself happens in-TD where the quote and
// the LUKS header are.

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"

	"go.uber.org/zap"

	"github.com/Privasys/enclave-os-virtual/internal/auth"
	"github.com/Privasys/enclave-os-virtual/internal/bootstrap"
	"github.com/Privasys/enclave-os-virtual/internal/vaultkey"
)

// dataDeviceCandidates mirrors luks-setup's discovery order: the GCE
// device-name=data disk first, then the legacy partlabel.
var dataDeviceCandidates = []string{
	"/dev/disk/by-id/google-data",
	"/dev/disk/by-partlabel/data",
}

func findDataDevice() (string, error) {
	for _, c := range dataDeviceCandidates {
		if _, err := os.Stat(c); err == nil {
			return c, nil
		}
	}
	return "", fmt.Errorf("no /data device found (looked for %v)", dataDeviceCandidates)
}

// handleRotateDataKey handles POST /api/v1/data-key/rotate. Manager-role only.
//
// Body is the grant bundle the control plane minted for THIS enclave
// (POST /api/v1/admin/enclaves/{id}/data-key/rotate-grant). The volume stays
// openable throughout and the call is idempotent — a volume already on the
// target constellation reports ok with rotated=false. See
// bootstrap.RotateDataDEK for the ordering and why the material is fresh.
func (s *Server) handleRotateDataKey(w http.ResponseWriter, r *http.Request) {
	result := r.Context().Value(authResultKey).(*auth.AuthResult)
	if !result.HasManagerAccess() {
		s.jsonError(w, http.StatusForbidden, "manager role required to rotate the data key")
		return
	}
	raw, err := io.ReadAll(io.LimitReader(r.Body, 1<<20))
	if err != nil {
		s.jsonError(w, http.StatusBadRequest, "could not read the request body")
		return
	}
	var bundle bootstrap.RotateBundle
	if err := json.Unmarshal(raw, &bundle); err != nil {
		s.jsonError(w, http.StatusBadRequest, "body is not a rotate bundle: "+err.Error())
		return
	}
	device, err := findDataDevice()
	if err != nil {
		s.jsonError(w, http.StatusInternalServerError, err.Error())
		return
	}
	before, _ := bootstrap.DataKeyConstellation(r.Context(), device)
	if err := bootstrap.RotateDataDEK(r.Context(), s.log, bootstrap.Config{}, device, &bundle); err != nil {
		if errors.Is(err, bootstrap.ErrDataKeyBusy) {
			s.writeJSON(w, http.StatusConflict, dataKeyBusy(err))
			return
		}
		s.recordStale(err)
		s.log.Error("data-key rotation failed", zap.Error(err))
		code, body := rotateFailure(err)
		s.writeJSON(w, code, body)
		return
	}
	after, _ := bootstrap.DataKeyConstellation(r.Context(), device)
	s.log.Info("data-key rotated", zap.String("from", before), zap.String("to", after))
	s.writeJSON(w, http.StatusOK, map[string]any{
		"device":  device,
		"from":    before,
		"to":      after,
		"rotated": before != after,
	})
}

// handleRenewDataKey handles POST /api/v1/data-key/renew. Manager-role only.
//
// Body is a bundle like the rotation's, whose handle is the NEXT generation of
// the one in the header: the manager re-creates the same /data DEK under it
// (fresh vault TTL; on another constellation when the bundle names one) and
// points the header at it. No keyslot changes. Idempotent: a header already on
// that handle reports renewed=false. See bootstrap.RenewDataDEK.
// renewConfig is the bootstrap configuration of a /data renewal: the
// manager's own OIDC verifier (the pinned issuer key set) checks the step-up
// tokens of any destroyed marks the bundle carries.
func (s *Server) renewConfig() bootstrap.Config {
	c := bootstrap.Config{GivenUp: s.cfg.GivenUp}
	if s.verifier != nil {
		c.VerifyLastingApproval = s.verifier.VerifyLastingApproval
	}
	return c
}

// dataKeyBusy is the body of the 409 a renewal or a rotation gets while another
// one runs. The control plane asks again later.
func dataKeyBusy(err error) map[string]string {
	return map[string]string{"error": err.Error(), "code": "data_key_busy"}
}

// lowMemory is the body of the 409 a renewal or a rotation gets while the
// machine is short of memory: nothing changed, it can be sent again later.
func lowMemory(err error) map[string]string {
	return map[string]string{"error": err.Error(), "code": "low_memory"}
}

// rotateFailure is the answer to a rotation that failed, of /data or of an
// app's volume. Two codes say that nothing changed: with same_key_value, sending
// the same request again cannot help; with low_memory, it can be sent again when
// the machine has more memory.
func rotateFailure(err error) (int, map[string]string) {
	if errors.Is(err, vaultkey.ErrSameKeyValue) {
		return http.StatusConflict, map[string]string{"error": err.Error(), "code": "same_key_value"}
	}
	if errors.Is(err, bootstrap.ErrLowMemory) {
		return http.StatusConflict, lowMemory(err)
	}
	return http.StatusBadGateway, map[string]string{"error": err.Error()}
}

// renewFailure is the answer to a renewal that failed. generation_outcome
// tells the control plane which generation to name next: "given_up", a later
// one; "retry", the same one again. A call refused because another one is
// running, or for lack of memory, says nothing about a generation, so it
// carries no outcome.
func renewFailure(handle string, err error) (int, map[string]string) {
	if errors.Is(err, bootstrap.ErrDataKeyBusy) {
		return http.StatusConflict, dataKeyBusy(err)
	}
	if errors.Is(err, bootstrap.ErrLowMemory) {
		return http.StatusConflict, lowMemory(err)
	}
	outcome := "retry"
	var gone *bootstrap.GivenUpError
	if errors.As(err, &gone) && gone.Handle == handle {
		outcome = "given_up"
	}
	return http.StatusBadGateway, map[string]string{"error": err.Error(), "generation": handle, "generation_outcome": outcome}
}

func (s *Server) handleRenewDataKey(w http.ResponseWriter, r *http.Request) {
	result := r.Context().Value(authResultKey).(*auth.AuthResult)
	if !result.HasManagerAccess() {
		s.jsonError(w, http.StatusForbidden, "manager role required to renew the data key")
		return
	}
	raw, err := io.ReadAll(io.LimitReader(r.Body, 1<<20))
	if err != nil {
		s.jsonError(w, http.StatusBadRequest, "could not read the request body")
		return
	}
	var bundle bootstrap.RotateBundle
	if err := json.Unmarshal(raw, &bundle); err != nil {
		s.jsonError(w, http.StatusBadRequest, "body is not a renew bundle: "+err.Error())
		return
	}
	device, err := findDataDevice()
	if err != nil {
		s.jsonError(w, http.StatusInternalServerError, err.Error())
		return
	}
	from, to, err := bootstrap.RenewDataDEK(r.Context(), s.log, s.renewConfig(), device, &bundle)
	if err != nil {
		s.recordStale(err)
		s.log.Error("data-key renewal failed", zap.Error(err))
		code, body := renewFailure(bundle.Handle, err)
		s.writeJSON(w, code, body)
		return
	}
	s.writeJSON(w, http.StatusOK, map[string]any{"device": device, "from": from, "to": to, "renewed": from != to})
}
