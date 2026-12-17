package manager

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strings"

	"github.com/Privasys/enclave-os-virtual/internal/launcher"
)

// maxInsightsReport bounds one report of an app's own counts (§4c).
const maxInsightsReport = 16 << 10

// handleInsightsCounts serves POST /api/v1/containers/{name}/insights: an
// app's own counts for its usage insights (eov-usage-insights.md §4c), with
// its container token, for itself only (requireContainerSelf). The body is
// read strictly: unknown fields, trailing data or a value outside the app's
// lists refuse the whole report.
func (s *Server) handleInsightsCounts(w http.ResponseWriter, r *http.Request) {
	name := r.PathValue("name")
	body, err := io.ReadAll(io.LimitReader(r.Body, maxInsightsReport+1))
	if err != nil {
		s.jsonError(w, http.StatusBadRequest, "the report could not be read")
		return
	}
	if len(body) > maxInsightsReport {
		s.jsonError(w, http.StatusRequestEntityTooLarge, "a report is at most 16 KiB")
		return
	}
	var req struct {
		Vocabulary *uint32             `json:"vocabulary"`
		Counts     []launcher.AppCount `json:"counts"`
	}
	dec := json.NewDecoder(strings.NewReader(string(body)))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&req); err != nil || dec.More() || req.Vocabulary == nil {
		s.jsonError(w, http.StatusBadRequest, "the report must be {\"vocabulary\": N, \"counts\": [...]}, with no other field")
		return
	}
	err = s.launcher.RecordAppCounts(name, *req.Vocabulary, req.Counts)
	switch {
	case errors.Is(err, launcher.ErrInsightsOff):
		s.jsonError(w, http.StatusNotFound, err.Error())
	case errors.Is(err, launcher.ErrInsightsVocabulary):
		s.jsonError(w, http.StatusConflict, err.Error())
	case err != nil:
		s.jsonError(w, http.StatusBadRequest, err.Error())
	default:
		s.writeJSON(w, http.StatusOK, map[string]any{"counted": len(req.Counts)})
	}
}
