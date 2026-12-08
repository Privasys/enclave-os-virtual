package clearleg

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/Privasys/enclave-os-virtual/pkg/surfaces"
)

// serve writes one static clear response with the app's headers set, and
// returns what reached the browser.
func serve(t *testing.T, surf *surfaces.Surfaces, static bool, app map[string][]string) http.Header {
	t.Helper()
	rec := httptest.NewRecorder()
	w := NewResponseWriter(rec, surf, !static, Public)
	for k, vs := range app {
		for _, v := range vs {
			w.Header().Add(k, v)
		}
	}
	w.WriteHeader(http.StatusOK)
	return rec.Result().Header
}

func TestAnAppsOwnCSPPasses(t *testing.T) {
	h := serve(t, &surfaces.Surfaces{}, true, map[string][]string{
		"Content-Security-Policy": {"default-src 'self'"},
		"X-Frame-Options":         {"DENY"},
	})
	if got := h.Get("Content-Security-Policy"); got != "default-src 'self'" {
		t.Fatalf("CSP = %q", got)
	}
	if h.Get("X-Frame-Options") != "DENY" {
		t.Fatal("X-Frame-Options dropped")
	}
}

func TestADeclaredCSPOverridesTheAppsOwn(t *testing.T) {
	surf := &surfaces.Surfaces{SecurityHeaders: map[string]string{"Content-Security-Policy": "default-src 'none'"}}
	h := serve(t, surf, true, map[string][]string{"Content-Security-Policy": {"default-src *"}})
	if got := h.Values("Content-Security-Policy"); len(got) != 1 || got[0] != "default-src 'none'" {
		t.Fatalf("CSP = %v, want only the declared one", got)
	}
}

func TestReferrerPolicyMayTightenButNeverLoosen(t *testing.T) {
	cases := map[string]string{
		"unsafe-url":                      "same-origin",
		"origin-when-cross-origin":        "same-origin",
		"no-referrer-when-downgrade":      "same-origin",
		"strict-origin-when-cross-origin": "same-origin",
		"no-referrer, unsafe-url":         "same-origin",
		"no-referrer":                     "no-referrer",
		"strict-origin":                   "strict-origin",
		"same-origin":                     "same-origin",
	}
	for app, want := range cases {
		h := serve(t, &surfaces.Surfaces{}, true, map[string][]string{"Referrer-Policy": {app}})
		if got := h.Values("Referrer-Policy"); len(got) != 1 || got[0] != want {
			t.Errorf("app %q: Referrer-Policy = %v, want %q", app, got, want)
		}
	}
}

func TestNosniffIsAddedWhenAbsent(t *testing.T) {
	for _, static := range []bool{true, false} {
		h := serve(t, &surfaces.Surfaces{}, static, nil)
		if h.Get("X-Content-Type-Options") != "nosniff" {
			t.Fatalf("static=%v: nosniff missing", static)
		}
	}
}

func TestStateAndUnlistedHeadersAreStillDropped(t *testing.T) {
	h := serve(t, &surfaces.Surfaces{}, true, map[string][]string{
		"Set-Cookie":                {"sid=1"},
		"X-Privasys-Sub":            {"someone"},
		"Server":                    {"app"},
		"Strict-Transport-Security": {"max-age=1"},
		"Content-Type":              {"text/html"},
	})
	for _, n := range []string{"Set-Cookie", "X-Privasys-Sub", "Server", "Strict-Transport-Security"} {
		if h.Get(n) != "" {
			t.Errorf("%s survived", n)
		}
	}
	if h.Get("Content-Type") != "text/html" {
		t.Error("Content-Type dropped")
	}
	if h.Get("Referrer-Policy") != "same-origin" {
		t.Error("the default Referrer-Policy is missing")
	}
}
