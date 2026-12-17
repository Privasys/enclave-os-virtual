// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0.

package sessionrelay

import (
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// refusedPrivasysNames are the X-Privasys-* names of this runtime that a
// caller may not seal: what it asserts to an app, answers with, or uses
// between its own parts. A name ending in a dash covers every name below it.
var refusedPrivasysNames = []string{
	// Asserted to the app.
	"x-privasys-edge", "x-privasys-sub", "x-privasys-sub-via", "x-privasys-client", "x-privasys-origin", "x-privasys-transport",
	"x-privasys-attestation-level", "x-privasys-configure-authorized",
	"x-privasys-email", "x-privasys-name", "x-privasys-peer-",
	"x-privasys-voucher-claims", "x-privasys-voucher-jti", "x-privasys-voucher-provider", "x-privasys-voucher-rp-id",
	// The relay's own, and answers.
	"x-privasys-sealed", "x-privasys-inner-status", "x-privasys-reason", "x-privasys-encauth-reject",
	"x-privasys-payer-refused", "x-privasys-refused",
	// Between attested parties, never from a browser.
	"x-privasys-on-behalf-of", "x-privasys-app-", "x-privasys-egress-", "x-privasys-attestation",
	// From an app to the runtime, stripped from every response.
	"x-privasys-insights-dimensions",
}

// Every X-Privasys-* name in the runtime's source is either one a caller may
// seal or one it may not. A new name fails here until someone decides.
func TestEveryPrivasysNameIsDecided(t *testing.T) {
	refused := func(name string) bool {
		for _, r := range refusedPrivasysNames {
			if name == r || strings.HasSuffix(r, "-") && strings.HasPrefix(name, r) {
				return true
			}
		}
		return false
	}
	re := regexp.MustCompile(`(?i)x-privasys-[a-z0-9-]*[a-z0-9]`)
	found := map[string]string{}
	for _, dir := range []string{"internal", "pkg", "cmd", "caddy"} {
		err := filepath.WalkDir(filepath.Join("..", "..", dir), func(p string, d fs.DirEntry, err error) error {
			if err != nil || d.IsDir() || !strings.HasSuffix(p, ".go") || strings.HasSuffix(p, "_test.go") {
				return err
			}
			b, err := os.ReadFile(p)
			for _, n := range re.FindAllString(string(b), -1) {
				found[strings.ToLower(n)] = p
			}
			return err
		})
		if err != nil {
			t.Fatal(err)
		}
	}
	if found["x-privasys-sub"] == "" || found["x-privasys-spend"] == "" {
		t.Fatalf("the search found only %v", found)
	}
	for name, file := range found {
		if name == "x-privasys-peer" {
			continue // the prefix itself
		}
		if callerPrivasysHeaders[name] == refused(name) {
			t.Errorf("%s (%s): a caller may seal it: %v; it is refused: %v", name, file, callerPrivasysHeaders[name], refused(name))
		}
	}
}
