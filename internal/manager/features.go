package manager

import (
	"encoding/json"
	"net/http"
)

// Features this runtime understands beyond the fields every runtime reads.
// A runtime that predates a feature ignores its field in a load request or
// a signed policy, so the control plane asks GET /api/v1/features before it
// sends one, and refuses rather than let an older runtime act without it.
const (
	// FeatureIngressAttestationServer: the owner's own attestation server
	// for an app's attested callers (LoadRequest.IngressAttestationServer,
	// "attestation_server" in a signed policy's allowed callers).
	FeatureIngressAttestationServer = "ingress_attestation_server"

	// FeatureKeyRetireChecked: the "retire" phase of a volume key rotation
	// reads the new key back from every vault, proves the old key before it
	// says its slot is gone, and refuses two keys of one value. Only then may
	// the control plane send the phase again by itself: an older runtime can
	// remove the only slot of a volume.
	FeatureKeyRetireChecked = "key_retire_checked"

	// FeatureKeyCheck: the key checks of keycheck.go.
	FeatureKeyCheck = "key_check"
)

// features is the list GET /api/v1/features answers.
var features = []string{FeatureIngressAttestationServer, FeatureKeyRetireChecked, FeatureKeyCheck}

// handleFeatures answers {"features": [...]}.
func (s *Server) handleFeatures(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string][]string{"features": features})
}
