//go:build testhooks

package manager

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/Privasys/enclave-os-virtual/internal/launcher"
	"go.uber.org/zap"
)

// An app's own counts: with its container token, for itself only, strictly
// read, all or nothing, and shown only once its contributors reach the
// threshold.
func TestAppCountsEndpoint(t *testing.T) {
	ids, _ := newIdentityServer(t)
	log := zap.NewNop()
	l := launcher.New(launcher.Config{}, log)
	s := New(Config{}, log, l, ids.verifier)
	launcher.RegisterAppForTest(l, "eventful", "eventful.apps.test", launcher.FreezeState{AppID: toolAppHex}, nil)
	launcher.RegisterContainerIdentityForTest(l, "eventful", "tok-eventful", []byte{1}, []byte{2})
	launcher.RegisterAppForTest(l, "other", "other.apps.test", launcher.FreezeState{AppID: toolAppHex}, nil)
	launcher.RegisterContainerIdentityForTest(l, "other", "tok-other", []byte{3}, []byte{4})
	read, closeFn, err := launcher.SetInsightsForTest(l, "eventful",
		`{"vocabulary":3,"routes":["/"],"dimensions":{"role":["viewer","auditor"]},"events":{"kinds":["export"],"actions":["csv","pdf"],"outcomes":["done","failed"]}}`, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(closeFn)
	h := s.handler()
	post := func(name, token, body string) int {
		r := httptest.NewRequest(http.MethodPost, "http://10.88.0.1:9443/api/v1/containers/"+name+"/insights", strings.NewReader(body))
		r.RemoteAddr = "127.0.0.1:40000"
		if token != "" {
			r.Header.Set("Authorization", "Bearer "+token)
		}
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		return w.Code
	}
	good := `{"vocabulary":3,"counts":[{"kind":"export","action":"csv","outcome":"done","bucket":2,"count":9,"contributors":6,"dimensions":{"role":"auditor"}},{"kind":"export","action":"pdf","count":2,"contributors":2}]}`

	for name, c := range map[string]struct {
		app, token, body string
		want             int
	}{
		"no token":              {"eventful", "", good, http.StatusUnauthorized},
		"another app's token":   {"eventful", "tok-other", good, http.StatusForbidden},
		"an app without them":   {"other", "tok-other", good, http.StatusNotFound},
		"another vocabulary":    {"eventful", "tok-eventful", strings.Replace(good, `"vocabulary":3`, `"vocabulary":2`, 1), http.StatusConflict},
		"no vocabulary":         {"eventful", "tok-eventful", `{"counts":[]}`, http.StatusBadRequest},
		"an unknown field":      {"eventful", "tok-eventful", strings.Replace(good, `"counts"`, `"extra":1,"counts"`, 1), http.StatusBadRequest},
		"a kind not listed":     {"eventful", "tok-eventful", strings.Replace(good, `"kind":"export","action":"pdf"`, `"kind":"import","action":"pdf"`, 1), http.StatusBadRequest},
		"a value not listed":    {"eventful", "tok-eventful", strings.Replace(good, `"role":"auditor"`, `"role":"admin"`, 1), http.StatusBadRequest},
		"no contributors":       {"eventful", "tok-eventful", strings.Replace(good, `"contributors":2`, `"contributors":0`, 1), http.StatusBadRequest},
		"a bucket out of range": {"eventful", "tok-eventful", strings.Replace(good, `"bucket":2`, `"bucket":7`, 1), http.StatusBadRequest},
		"too large":             {"eventful", "tok-eventful", `{"vocabulary":3,"counts":[` + strings.Repeat(`{"kind":"export","count":1,"contributors":1},`, 500) + `{"kind":"export","count":1,"contributors":1}]}`, http.StatusRequestEntityTooLarge},
	} {
		if got := post(c.app, c.token, c.body); got != c.want {
			t.Errorf("%s: %d, want %d", name, got, c.want)
		}
	}
	// None of the refused reports counted anything, not even their good half.
	if rows, _, err := read(); err != nil || len(rows) != 0 {
		t.Fatalf("a refused report counted: %+v %v", rows, err)
	}

	if got := post("eventful", "tok-eventful", good); got != http.StatusOK {
		t.Fatalf("a good report: %d", got)
	}
	rows, held, err := read()
	if err != nil {
		t.Fatal(err)
	}
	// The csv count rests on 6 people: shown. The pdf count on 2: held.
	if len(rows) != 1 || rows[0].Source != "app" || rows[0].Kind != "export" || rows[0].Action != "csv" ||
		rows[0].Outcome != "done" || rows[0].Count != 9 || rows[0].Senders != 6 || rows[0].Dims["role"] != "auditor" {
		t.Fatalf("rows %+v", rows)
	}
	if held != 1 {
		t.Fatalf("held %d, want the pdf count", held)
	}
}
