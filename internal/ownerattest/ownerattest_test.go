package ownerattest

import (
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"testing"
)

func TestCheck(t *testing.T) {
	for _, ok := range []string{
		"https://as.example.com/verify",
		"https://as.example.com:8443/verify",
		"https://AS.Example.com./verify",
	} {
		if err := Check(ok); err != nil {
			t.Errorf("Check(%q) = %v, want nil", ok, err)
		}
	}
	for _, bad := range []string{
		"",
		"http://as.example.com/verify",
		"https://127.0.0.1/verify",
		"https://[::1]/verify",
		"https://169.254.169.254/computeMetadata",
		"https://localhost/verify",
		"https://api.localhost/verify",
		"https://metadata/verify",
		"https://user:pw@as.example.com/verify",
		"https://as.example.com/verify#x",
		"https:///verify",
		"https://as.example.com:99999/verify",
		"https://as.example.com:0/verify",
		"https://as.example.com/" + strings.Repeat("a", maxURL),
	} {
		if err := Check(bad); err == nil {
			t.Errorf("Check(%q) = nil, want a refusal", bad)
		}
	}
}

func TestPublicAddr(t *testing.T) {
	for _, s := range []string{"8.8.8.8", "34.155.69.42", "2a00:1450:4007::1"} {
		if !publicAddr(netip.MustParseAddr(s)) {
			t.Errorf("%s should be public", s)
		}
	}
	for _, s := range []string{
		"127.0.0.1", "10.1.2.3", "172.16.0.1", "192.168.1.1", "169.254.169.254",
		"100.64.0.1", "0.0.0.0", "255.255.255.255", "224.0.0.1", "198.18.0.1",
		"::1", "fe80::1", "fd00::1", "::", "64:ff9b::a9fe:a9fe", "ff02::1",
		"::a9fe:a9fe", "::7f00:1", "fec0::1", "2002:7f00:1::1", "2001::1",
	} {
		if publicAddr(netip.MustParseAddr(s)) {
			t.Errorf("%s should not be public", s)
		}
	}
	// An IPv4-mapped IPv6 address is judged as the IPv4 address it carries.
	if publicAddr(netip.MustParseAddr("::ffff:127.0.0.1").Unmap()) {
		t.Error("::ffff:127.0.0.1 should not be public")
	}
}

func TestClientRefusesAnInternalAddress(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	defer srv.Close()
	_, err := Client().Post(srv.URL, "application/json", strings.NewReader("{}"))
	if err == nil || !strings.Contains(err.Error(), "not a public address") {
		t.Fatalf("want the dial refused, got %v", err)
	}
}

func TestClientFollowsNoRedirect(t *testing.T) {
	hit := false
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { hit = true }))
	defer target.Close()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, target.URL, http.StatusTemporaryRedirect)
	}))
	defer srv.Close()
	c := newClient(func(netip.Addr) bool { return true }) // loopback allowed, to reach the test servers
	resp, err := c.Post(srv.URL, "application/json", strings.NewReader("{}"))
	if err != nil {
		t.Fatalf("post: %v", err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusTemporaryRedirect || hit {
		t.Fatalf("the redirect was followed (status %d, target hit %v)", resp.StatusCode, hit)
	}
}
