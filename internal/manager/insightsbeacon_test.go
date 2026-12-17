//go:build testhooks

package manager

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"go.uber.org/zap"

	"github.com/Privasys/enclave-os-virtual/internal/edge"
	"github.com/Privasys/enclave-os-virtual/internal/insights"
	"github.com/Privasys/enclave-os-virtual/internal/launcher"
)

const beaconTestBlock = `{"vocabulary":4,"routes":["/","/records","/records/:id"],
	"dimensions":{"role":["clerk","auditor"]},
	"page_dimensions":{"view":["compact"],"band":["laptop"]},
	"events":{"kinds":["view","back"],"actions":["save"],"outcomes":["success"],"regions":["header","form"]},
	"beacon":true}`

func beaconBody(journey, role string) string {
	return `{"vocabulary":4,"build":"1.0.0","journey":"` + journey + `","sequence":1,"dropped":0,` +
		`"reports":[{"screen":"/records/42","revision":1,"view":"compact","role":"` + role + `","band":"laptop",` +
		`"sequence":1,"visibleSeconds":3,"activeSeconds":1,"signals":[` +
		`{"kind":"back","from":"header","to":"form","action":"save","outcome":"none","via":"/records","bucket":1,"count":1}]}]}`
}

func journeyFor(i int) string { return fmt.Sprintf("%032x", i+1) }

// Page beacons on the app's own name: signed-in people only, from a page on
// the app's hostname, JSON of at most 16 KiB, rate limited, duplicates
// dropped, values outside the lists refused, every refusal counted by reason
// for the health feed. The role counts only when the app vouched for it on
// that person's session; otherwise it is counted unvouched.
func TestInsightsBeacons(t *testing.T) {
	ids, _ := newIdentityServer(t)
	log := zap.NewNop()
	l := launcher.New(launcher.Config{}, log)
	s := New(Config{}, log, l, ids.verifier)
	const host = "register.apps.test"
	launcher.RegisterAppForTest(l, "register", host, launcher.FreezeState{AppID: toolAppHex}, nil)
	read, closeFn, err := launcher.SetInsightsForTest(l, "register", beaconTestBlock, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(closeFn)

	post := func(sub, origin, assertedOrigin, ctype, body string) int {
		r := httptest.NewRequest(http.MethodPost, "https://"+host+insightsBeaconPath, strings.NewReader(body))
		if sub != "" {
			r.Header.Set(edge.SubHeader, sub)
		}
		if origin != "" {
			r.Header.Set("Origin", origin)
		}
		if assertedOrigin != "" {
			r.Header.Set(edge.OriginHeader, assertedOrigin)
		}
		r.Header.Set("Content-Type", ctype)
		w := httptest.NewRecorder()
		s.serveInsightsBeacon(w, r, host)
		return w.Code
	}
	page, json := "https://"+host, "application/json"

	for name, c := range map[string]struct {
		code                               int
		sub, origin, asserted, ctype, body string
	}{
		"not signed in":        {401, "", page, "", json, beaconBody(journeyFor(900), "clerk")},
		"another origin":       {403, "u-x", "https://evil.example", "", json, beaconBody(journeyFor(901), "clerk")},
		"asserted origin wins": {403, "u-y", page, "https://evil.example", json, beaconBody(journeyFor(902), "clerk")},
		"no origin":            {403, "u-z", "", "", json, beaconBody(journeyFor(903), "clerk")},
		"not json":             {415, "u-w", page, "", "text/plain", beaconBody(journeyFor(904), "clerk")},
		"too large":            {413, "u-v", page, "", json, `{"x":"` + strings.Repeat("a", insights.MaxBeacon) + `"}`},
		"malformed":            {400, "u-u", page, "", json, `{"vocabulary":4}`},
		"value outside a list": {422, "u-t", page, "", json, strings.Replace(beaconBody(journeyFor(905), "clerk"), `"view":"compact"`, `"view":"wide"`, 1)},
	} {
		if code := post(c.sub, c.origin, c.asserted, c.ctype, c.body); code != c.code {
			t.Errorf("%s: %d, want %d", name, code, c.code)
		}
	}

	// Seven people send one batch each; the first five were vouched as clerks
	// by the app's own answers, the last two were not.
	for i := 0; i < 7; i++ {
		sub := fmt.Sprintf("person-%d", i)
		if i < 5 {
			l.RecordRequest(host, "/records/42", 200, time.Millisecond, sub, "role=clerk")
		}
		origin, asserted := page, ""
		if i == 4 {
			origin, asserted = "", page // a sealed session whose statement named the page
		}
		if code := post(sub, origin, asserted, "application/json; charset=utf-8", beaconBody(journeyFor(i), "clerk")); code != http.StatusNoContent {
			t.Fatalf("person %d: %d", i, code)
		}
	}
	// A resent batch is answered as counted, and not counted again.
	if code := post("person-0", page, "", json, beaconBody(journeyFor(0), "clerk")); code != http.StatusNoContent {
		t.Fatalf("duplicate: %d", code)
	}
	// One person's burst is cut off.
	limited := false
	for i := 0; i < 10; i++ {
		if post("busy", page, "", json, beaconBody(journeyFor(100+i), "clerk")) == http.StatusTooManyRequests {
			limited = true
			break
		}
	}
	if !limited {
		t.Fatal("no rate limit")
	}

	rows, _, err := read()
	if err != nil {
		t.Fatal(err)
	}
	var backs, unvouched uint32
	for _, r := range rows {
		if r.Source != "beacon" || r.Kind != "back" {
			continue
		}
		if r.Route != "/records/:id" || r.From != "header" || r.To != "form" || r.Via != "/records" || r.Outcome != "none" ||
			r.Dims["view"] != "compact" || r.Dims["band"] != "laptop" {
			t.Fatalf("row %+v", r)
		}
		switch r.Dims["role"] {
		case "clerk":
			backs += r.Count
		case "unvouched":
			unvouched += r.Count
		}
	}
	// Five vouched clerks make a row of five people: shown, counted once each
	// (the duplicate was dropped). The two unvouched people, with the busy
	// sender, are fewer than five distinct people: held, never shown.
	if backs != 5 {
		t.Fatalf("vouched clerks counted %d, want 5", backs)
	}
	if unvouched != 0 {
		t.Fatalf("a row under the threshold was shown: %d", unvouched)
	}

	// The health feed counts every refusal by reason.
	_, apps := l.InsightsHealth(time.Now().Add(time.Hour))
	if len(apps) != 1 {
		t.Fatalf("health %+v", apps)
	}
	rb := apps[0].RefusedBeacons
	for _, reason := range []string{"unsigned_in", "origin", "content_type", "too_large", "malformed", "unknown_value", "duplicate", "rate_limited"} {
		if rb[reason] == 0 {
			t.Errorf("refusal %s not counted: %v", reason, rb)
		}
	}
	if rb["origin"] != 3 || apps[0].RateLimited == 0 {
		t.Errorf("counts %v, rate limited %d", rb, apps[0].RateLimited)
	}
}

// Without a beacon switch, the path is not found; and a beacon never reaches
// the app, on any reading of the reserved path.
func TestInsightsBeaconsOffAndNeverForwarded(t *testing.T) {
	ids, _ := newIdentityServer(t)
	log := zap.NewNop()
	l := launcher.New(launcher.Config{}, log)
	s := New(Config{}, log, l, ids.verifier)
	var hits atomic.Int32
	app := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		w.WriteHeader(200)
	}))
	t.Cleanup(app.Close)
	const host = "quiet.apps.test"
	launcher.RegisterAppForTest(l, "quiet", host, launcher.FreezeState{AppID: toolAppHex}, nil)
	_, closeFn, err := launcher.SetInsightsForTest(l, "quiet", `{"vocabulary":1,"routes":["/"]}`, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(closeFn)
	s.RegisterAppHost(host, app.Listener.Addr().String())

	r := httptest.NewRequest(http.MethodPost, "https://"+host+insightsBeaconPath, strings.NewReader("{}"))
	r.Header.Set(edge.SubHeader, "someone")
	w := httptest.NewRecorder()
	s.serveInsightsBeacon(w, r, host)
	if w.Code != http.StatusNotFound {
		t.Fatalf("beacons off: %d", w.Code)
	}
	h := s.handler()
	for _, p := range []string{insightsBeaconPath, "/__PRIVASYS/insights", "/x/../__privasys/insights", "/__privasys/insights/"} {
		r := httptest.NewRequest(http.MethodPost, "https://"+host+p, strings.NewReader("{}"))
		r.Header.Set("Content-Type", "application/json")
		r.RemoteAddr = "127.0.0.1:40000"
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		if w.Code == http.StatusNoContent {
			t.Errorf("%s: counted on an unauthenticated request", p)
		}
	}
	if hits.Load() != 0 {
		t.Fatalf("the app saw %d beacon requests", hits.Load())
	}
}
