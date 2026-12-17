package manager

import (
	"io"
	"mime"
	"net/http"
	"strings"

	"github.com/Privasys/enclave-os-virtual/internal/edge"
	"github.com/Privasys/enclave-os-virtual/internal/insights"
)

// insightsBeaconPath is where an app's pages send usage beacons (plan 4d),
// on the app's own hostname, under the runtime's reserved prefix: served
// here, never forwarded to the app.
const insightsBeaconPath = ReservedPrefix + "/insights"

// beaconStatus is the answer to each refusal. A duplicate is answered as a
// success, so a page that resent a counted batch stops resending it.
var beaconStatus = map[insights.Refusal]int{
	insights.RefusedOrigin:       http.StatusForbidden,
	insights.RefusedContentType:  http.StatusUnsupportedMediaType,
	insights.RefusedTooLarge:     http.StatusRequestEntityTooLarge,
	insights.RefusedMalformed:    http.StatusBadRequest,
	insights.RefusedUnsignedIn:   http.StatusUnauthorized,
	insights.RefusedRateLimited:  http.StatusTooManyRequests,
	insights.RefusedUnknownValue: http.StatusUnprocessableEntity,
	insights.RefusedDuplicate:    http.StatusNoContent,
}

// serveInsightsBeacon takes one page batch for host's app. It runs after the
// session leg, so X-Privasys-Sub is the runtime's own assertion (the relay
// strips any inbound copy) and only signed-in people are counted [S3]:
//
//   - the page's origin must be the app's hostname: the relay-asserted
//     X-Privasys-Origin when the session's statement named one, else the
//     request's Origin;
//   - the body must be application/json and at most 16 KiB;
//   - the launcher rate limits, reads and maps it (RecordBeacon).
//
// Every refusal is counted by reason for the health feed; the body is never
// logged.
func (s *Server) serveInsightsBeacon(w http.ResponseWriter, r *http.Request, host string) {
	if !s.launcher.BeaconsOn(host) {
		http.Error(w, "not found", http.StatusNotFound)
		return
	}
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodPost)
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	refuse := func(reason insights.Refusal) {
		s.launcher.NoteBeaconRefused(host, reason)
		answerBeacon(w, reason)
	}
	if !beaconOriginOK(r, host) {
		refuse(insights.RefusedOrigin)
		return
	}
	if mt, _, err := mime.ParseMediaType(r.Header.Get("Content-Type")); err != nil || mt != "application/json" {
		refuse(insights.RefusedContentType)
		return
	}
	if strings.TrimSpace(r.Header.Get(edge.SubHeader)) == "" {
		refuse(insights.RefusedUnsignedIn)
		return
	}
	raw, err := io.ReadAll(io.LimitReader(r.Body, insights.MaxBeacon+1))
	if err != nil {
		refuse(insights.RefusedMalformed)
		return
	}
	if len(raw) > insights.MaxBeacon {
		refuse(insights.RefusedTooLarge)
		return
	}
	// RecordBeacon counts its own refusals.
	if reason := s.launcher.RecordBeacon(host, r.Header.Get(edge.SubHeader), raw); reason != "" {
		answerBeacon(w, reason)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func answerBeacon(w http.ResponseWriter, reason insights.Refusal) {
	code, ok := beaconStatus[reason]
	if !ok {
		code = http.StatusBadRequest
	}
	if code == http.StatusNoContent {
		w.WriteHeader(code)
		return
	}
	http.Error(w, "usage report refused: "+string(reason), code)
}

// beaconOriginOK says whether the batch came from a page on the app's own
// hostname.
func beaconOriginOK(r *http.Request, host string) bool {
	want := "https://" + strings.ToLower(hostOnly(host))
	if o := r.Header.Get(edge.OriginHeader); o != "" {
		return strings.EqualFold(o, want)
	}
	o := r.Header.Values("Origin")
	return len(o) == 1 && strings.EqualFold(o[0], want)
}
