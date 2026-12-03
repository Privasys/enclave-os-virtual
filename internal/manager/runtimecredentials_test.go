package manager

import (
	"net/http"
	"net/http/httptest"
	"net/http/httputil"
	"strings"
	"testing"
)

// The app proxy's Rewrite is where every leg passes: no spelling and no copy
// of a header gets a runtime credential or an asserted name past it.
func TestRewriteStripsEverySpellingAndCopy(t *testing.T) {
	var got http.Header
	upstream := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) { got = r.Header.Clone() }))
	defer upstream.Close()
	s := &Server{appIDOf: func(string) string { return thirdPartyApp }}
	s.appHosts.Store("app.example", strings.TrimPrefix(upstream.URL, "http://"))

	r := httptest.NewRequest(http.MethodGet, "http://app.example/x", nil)
	r.Header["X_Privasys_Sub"] = []string{"victim"}
	r.Header["x-privasys_email"] = []string{"victim@example.org"}
	r.Header["X_App"] = []string{"kept"}
	r.Header.Set(voucherHeader, "raw")
	r.Header["Authorization"] = []string{"Bearer " + appToken(t), "Bearer " + staffToken(t)}
	r.Header["X-App-Auth"] = []string{"opaque", staffToken(t)}
	(&httputil.ReverseProxy{Rewrite: s.rewriteAppRequest}).ServeHTTP(httptest.NewRecorder(), r)
	if got == nil {
		t.Fatal("the request did not reach the app")
	}
	for name := range got {
		if n := strings.ToLower(strings.ReplaceAll(name, "_", "-")); strings.HasPrefix(n, "x-privasys-") || n == "authorization" || n == "x-app-auth" {
			t.Errorf("the app got %s", name)
		}
	}
	if len(got["X_app"])+len(got["X_App"]) != 1 {
		t.Errorf("an app's own name was removed: %v", got)
	}
}
