//go:build testhooks

package manager

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/Privasys/enclave-os-virtual/internal/edge"
	"github.com/Privasys/enclave-os-virtual/internal/launcher"
	"go.uber.org/zap"
)

// Each request an app answers through the proxy is counted: route pattern,
// status class, signed in or not, and the dimensions the app named (read
// before the strip). Distinct people, not requests, make a row visible: under
// the threshold it is held, never shown.
func TestRequestsAreCountedThroughTheProxy(t *testing.T) {
	ids, _ := newIdentityServer(t)
	log := zap.NewNop()
	l := launcher.New(launcher.Config{}, log)
	s := New(Config{}, log, l, ids.verifier)

	app := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/documents/42":
			w.Header().Set(InsightsDimensionsHeader, "role=editor")
			w.WriteHeader(200)
		case "/settings":
			w.Header().Set(InsightsDimensionsHeader, "role=intruder") // not in the list
			w.WriteHeader(404)
		default:
			w.WriteHeader(200)
		}
	}))
	t.Cleanup(app.Close)
	const host = "measured.apps.test"
	launcher.RegisterAppForTest(l, "measured", host, launcher.FreezeState{AppID: toolAppHex}, nil)
	s.RegisterAppHost(host, app.Listener.Addr().String())
	read, closeFn, err := launcher.SetInsightsForTest(l, "measured",
		`{"vocabulary":1,"routes":["/documents/:id","/settings"],"dimensions":{"role":["viewer","editor"]}}`, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(closeFn)
	// Straight into the app proxy, as the session relay or the direct leg
	// hands a request on once it has asserted (or not) the subject; their
	// own tests cover that assertion and the strip before it.
	send := func(path, sub string) {
		r := httptest.NewRequest(http.MethodGet, "https://"+host+path, nil)
		r.RemoteAddr = "127.0.0.1:40000"
		if sub != "" {
			r.Header.Set(edge.SubHeader, sub)
		}
		s.appProxy.ServeHTTP(httptest.NewRecorder(), r)
	}

	// Six different people open a document (one of them twice).
	for i := 0; i < 6; i++ {
		send(fmt.Sprintf("/documents/%d", 40+i), fmt.Sprintf("person-%d", i))
	}
	send("/documents/42", "person-0")
	// Three people hit /settings: under the threshold.
	for i := 0; i < 3; i++ {
		send("/settings", fmt.Sprintf("person-%d", i))
	}
	// Anonymous requests: no sender, always held.
	for i := 0; i < 10; i++ {
		send("/documents/1", "")
	}

	rows, held, err := read()
	if err != nil {
		t.Fatal(err)
	}
	var doc *launcher.InsightsRowForTest
	for i := range rows {
		if rows[i].Route == "/documents/:id" && rows[i].SignedIn {
			doc = &rows[i]
		}
	}
	// "/documents/42" named role=editor; the other five named none, so they
	// are two rows: editor (1 person, held) and none (5 people, shown).
	if doc == nil || doc.Count != 5 || doc.Senders != 5 || doc.Status != 2 {
		t.Fatalf("documents row: %+v (all %+v)", doc, rows)
	}
	for _, r := range rows {
		if r.Route == "/settings" || !r.SignedIn {
			t.Errorf("a row under the threshold was shown: %+v", r)
		}
		if r.Dims["role"] == "intruder" {
			t.Errorf("a value outside the list was counted: %+v", r)
		}
	}
	if held < 3 {
		t.Errorf("held %d, want the editor, settings and anonymous rows held", held)
	}
}
