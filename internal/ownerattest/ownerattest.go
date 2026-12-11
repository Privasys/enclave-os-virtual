// Package ownerattest is an app owner's own attestation server: a service
// that verifies the quotes of the app's attested callers in addition to the
// platform's servers, so the owner does not have to trust the platform's
// verifier alone. A caller is admitted only when every server verifies it.
//
// The owner names the URL and the runtime sends it the caller's quote from
// inside the enclave, so the request is held to what the owner can
// legitimately want: HTTPS to a public host name, never an internal
// address, never a redirect, and no credential (the platform's verifier
// token is for the platform's verifier only).
package ownerattest

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"syscall"
	"time"
)

// maxURL bounds the URL an owner may name.
const maxURL = 2048

// Check reports whether raw is a URL an owner may name as their attestation
// server: https, a DNS host name (not an address literal, not localhost), no
// user info, no fragment.
func Check(raw string) error {
	if len(raw) > maxURL {
		return fmt.Errorf("the attestation server URL is longer than %d characters", maxURL)
	}
	u, err := url.Parse(raw)
	if err != nil {
		return fmt.Errorf("the attestation server URL does not parse: %w", err)
	}
	if u.Scheme != "https" {
		return errors.New("the attestation server URL must be https")
	}
	if u.User != nil {
		return errors.New("the attestation server URL must not carry user info")
	}
	if u.Fragment != "" || u.RawFragment != "" {
		return errors.New("the attestation server URL must not carry a fragment")
	}
	host := strings.TrimSuffix(strings.ToLower(u.Hostname()), ".")
	if host == "" {
		return errors.New("the attestation server URL has no host")
	}
	if _, err := netip.ParseAddr(host); err == nil {
		return errors.New("the attestation server must be named by a DNS host name, not an address")
	}
	if host == "localhost" || strings.HasSuffix(host, ".localhost") || !strings.Contains(host, ".") {
		return errors.New("the attestation server must be a public host name")
	}
	if p := u.Port(); p != "" {
		if ap, err := netip.ParseAddrPort("0.0.0.0:" + p); err != nil || ap.Port() == 0 {
			return errors.New("the attestation server URL has an invalid port")
		}
	}
	return nil
}

// Client returns the HTTP client an owner's attestation server is called
// with: it dials public addresses only (checked on the address actually
// dialled, so a name that resolves inward is refused too), follows no
// redirect, uses no proxy and gives up after ten seconds.
func Client() *http.Client {
	return newClient(publicAddr)
}

func newClient(allowed func(netip.Addr) bool) *http.Client {
	dialer := &net.Dialer{
		Timeout: 5 * time.Second,
		Control: func(_, address string, _ syscall.RawConn) error {
			host, _, err := net.SplitHostPort(address)
			if err != nil {
				return err
			}
			addr, err := netip.ParseAddr(host)
			if err != nil {
				return fmt.Errorf("attestation server: unexpected dial address %q", address)
			}
			if !allowed(addr.Unmap()) {
				return fmt.Errorf("attestation server: %s is not a public address", addr)
			}
			return nil
		},
	}
	transport := &http.Transport{
		Proxy: nil,
		DialContext: func(ctx context.Context, network, address string) (net.Conn, error) {
			return dialer.DialContext(ctx, network, address)
		},
		TLSHandshakeTimeout:    5 * time.Second,
		ResponseHeaderTimeout:  10 * time.Second,
		MaxResponseHeaderBytes: 64 << 10,
		MaxIdleConns:           16,
		IdleConnTimeout:        90 * time.Second,
		ForceAttemptHTTP2:      true,
	}
	return &http.Client{
		Timeout:   10 * time.Second,
		Transport: transport,
		// A redirect is answered as the response itself, which is not a
		// verdict: the verification fails.
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
}

// nonPublic are the ranges netip's predicates do not cover.
var nonPublic = []netip.Prefix{
	netip.MustParsePrefix("0.0.0.0/8"),
	netip.MustParsePrefix("100.64.0.0/10"),
	netip.MustParsePrefix("192.0.0.0/24"),
	netip.MustParsePrefix("192.0.2.0/24"),
	netip.MustParsePrefix("198.18.0.0/15"),
	netip.MustParsePrefix("198.51.100.0/24"),
	netip.MustParsePrefix("203.0.113.0/24"),
	netip.MustParsePrefix("240.0.0.0/4"),
	netip.MustParsePrefix("64:ff9b::/96"),
	netip.MustParsePrefix("64:ff9b:1::/48"),
	netip.MustParsePrefix("100::/64"),
	netip.MustParsePrefix("2001:db8::/32"),
	netip.MustParsePrefix("2001::/32"),    // Teredo
	netip.MustParsePrefix("2002::/16"),    // 6to4
	netip.MustParsePrefix("2001:10::/28"), // ORCHID
}

// globalV6 is the IPv6 global unicast space; an IPv6 address outside it
// (IPv4-compatible, site-local, and the rest) is not public.
var globalV6 = netip.MustParsePrefix("2000::/3")

// publicAddr reports whether a is a globally routable unicast address.
func publicAddr(a netip.Addr) bool {
	if !a.IsValid() || !a.IsGlobalUnicast() || a.IsPrivate() || a.IsLoopback() ||
		a.IsLinkLocalUnicast() || a.IsUnspecified() || a.IsMulticast() {
		return false
	}
	if a.Is6() && !globalV6.Contains(a) {
		return false
	}
	for _, p := range nonPublic {
		if p.Contains(a) {
			return false
		}
	}
	return true
}
