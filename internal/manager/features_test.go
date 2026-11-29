package manager

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
)

// The control plane reads GET /api/v1/features before it sends a field an
// older runtime would ignore; the owner's attestation server is one.
func TestFeaturesNamesTheOwnerAttestationServer(t *testing.T) {
	w := httptest.NewRecorder()
	(&Server{}).handleFeatures(w, httptest.NewRequest(http.MethodGet, "/api/v1/features", nil))
	var body struct {
		Features []string `json:"features"`
	}
	if err := json.NewDecoder(w.Body).Decode(&body); err != nil {
		t.Fatal(err)
	}
	found := false
	for _, f := range body.Features {
		found = found || f == FeatureIngressAttestationServer
	}
	if w.Code != http.StatusOK || !found {
		t.Fatalf("status %d, features %v", w.Code, body.Features)
	}
}
