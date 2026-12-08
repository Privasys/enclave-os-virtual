package routeauth

import (
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/Privasys/enclave-os-virtual/pkg/surfaces"
)

// Paths are declared decoded: a tool endpoint or the configure endpoint
// spelled with "%" is refused at load, so an encoded route can never sit
// beside a public path that the gates read as the same path.
func TestAnEncodedDeclaredPathIsRefused(t *testing.T) {
	reported := `{
  "tools": [{"name": "record", "endpoint": "/api/v1/records%2F{id}", "x-privasys": {"auth": "owner"}}],
  "surfaces": {"public": [{"method": "GET", "path": "/api/v1/records/42"}]}
}`
	if _, err := Parse(reported); err == nil || !strings.Contains(err.Error(), "decoded") {
		t.Fatalf("the reported manifest was accepted: %v", err)
	}
	for _, m := range []string{
		`{"tools": [{"name": "t", "endpoint": "/a%2fb", "x-privasys": {"auth": "owner"}}]}`,
		`{"tools": [{"name": "t", "endpoint": "/a%20b"}]}`,
		`{"configure": {"endpoint": "/con%66igure"}}`,
	} {
		if _, err := Parse(m); err == nil {
			t.Errorf("accepted %s", m)
		}
	}
	// The same manifest with decoded paths loads as before.
	ok := `{"tools": [{"name": "record", "endpoint": "/api/v1/records/{id}", "x-privasys": {"auth": "owner"}}]}`
	if routes, err := Parse(ok); err != nil || len(routes) != 1 {
		t.Fatalf("decoded manifest: %v %v", routes, err)
	}
	if _, err := surfaces.Parse(`{"surfaces": {"public": [{"method": "GET", "path": "/api/v1/records%2F42"}]}}`); err == nil {
		t.Error("an encoded public path was accepted")
	}
}

func TestEncodedSlash(t *testing.T) {
	for path, want := range map[string]bool{
		"/api/v1/records%2F42":        true,
		"/api/v1/records%2f42":        true,
		"/api/v1/records%252F42":      true,
		"/api/v1/records/42":          false,
		"/api/v1/records%2042":        false,
		"/api/v1/records/42?next=%2F": false,
	} {
		r := httptest.NewRequest("GET", "http://app.example"+path, nil)
		if got := EncodedSlash(r); got != want {
			t.Errorf("%s: %v, want %v", path, got, want)
		}
	}
}
