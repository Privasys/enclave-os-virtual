// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0.

package vaultkey

import (
	"context"
	"testing"
)

// A token goes only to the servers pinned at boot: the request's server, when
// it is not one of them, is asked with none, and a pinned server the request
// also names keeps its token.
func TestTokenOnlyToPinnedServers(t *testing.T) {
	const pinned, other = "https://pinned/verify", "https://req/verify"
	cfg := Config{MrenclaveHex: testMreHex, PinnedAttestationServers: []string{pinned}, AttestationServerURL: other}
	servers, err := cfg.attestationServers()
	if err != nil {
		t.Fatal(err)
	}
	checks := quoteChecksFor(cfg, servers, "tok")
	if len(checks) != 2 {
		t.Fatalf("%d checks, want 2", len(checks))
	}
	for _, c := range checks {
		s := c.Base[0]
		var got string
		if s.Token != nil {
			got, _ = s.Token.Token(context.Background())
		}
		switch s.URL {
		case pinned:
			if got != "tok" {
				t.Errorf("the pinned server's token: %q, want the platform bearer", got)
			}
		case other:
			if s.Token != nil {
				t.Errorf("the request's server, not pinned, is given a token: %q", got)
			}
		default:
			t.Errorf("unexpected server %s", s.URL)
		}
	}

	cfg.AttestationServerURL = pinned
	servers, _ = cfg.attestationServers()
	if checks := quoteChecksFor(cfg, servers, "tok"); len(checks) != 1 || checks[0].Base[0].Token == nil {
		t.Fatalf("the request naming the pinned server: %+v", checks)
	}

	// dialOptions' own check, on the first pinned server, carries the token.
	opts, err := dialOptions(Config{MrenclaveHex: testMreHex, PinnedAttestationServers: []string{pinned}, AttestationServerURL: other}, nil, nil, "tok")
	if err != nil {
		t.Fatal(err)
	}
	if tok := opts.VaultPolicy.QuoteVerification.Base[0].Token; tok == nil {
		t.Fatal("the pinned server lost its token")
	}
}
