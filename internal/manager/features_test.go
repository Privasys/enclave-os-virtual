package manager

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"slices"
	"testing"
)

// The control plane reads GET /api/v1/features before it sends a field an
// older runtime would ignore, or a step an older runtime does unchecked.
func TestFeaturesNamesWhatTheControlPlaneReads(t *testing.T) {
	w := httptest.NewRecorder()
	(&Server{}).handleFeatures(w, httptest.NewRequest(http.MethodGet, "/api/v1/features", nil))
	var body struct {
		Features []string `json:"features"`
	}
	if err := json.NewDecoder(w.Body).Decode(&body); err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"ingress_attestation_server", "key_retire_checked", "key_check"} {
		if w.Code != http.StatusOK || !slices.Contains(body.Features, want) {
			t.Fatalf("status %d, features %v, want %s", w.Code, body.Features, want)
		}
	}
}
