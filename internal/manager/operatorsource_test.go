// Copyright (c) Privasys. All rights reserved.
// SPDX-License-Identifier: AGPL-3.0-only

package manager

import (
	"net/http"
	"net/http/httptest"
	"testing"
)

// An operator route is never reachable from a container, whatever bearer it
// holds: a source in the bridge subnet other than the gateway is refused with
// 403 before the token is read. The host (loopback, the gateway Caddy dials
// from) goes on to the token checks.
func TestOperatorRoutesRefuseContainerSources(t *testing.T) {
	s, iss := newIdentityServer(t)
	manager := iss.token(t, "p1", "enclave-os-virtual", map[string]any{"roles": []string{"privasys-platform:manager"}})

	for _, c := range []struct {
		name, remote string
		token        string
		want         int
		reached      bool
	}{
		{"container with a manager token", "10.88.0.2:40000", manager, http.StatusForbidden, false},
		{"another container with a manager token", "10.88.31.144:40000", manager, http.StatusForbidden, false},
		{"container without a token", "10.88.1.2:40000", "", http.StatusForbidden, false},
		{"container as IPv4-mapped IPv6", "[::ffff:10.88.1.2]:40000", manager, http.StatusForbidden, false},
		{"IPv6 link-local", "[fe80::1%privasys0]:40000", manager, http.StatusForbidden, false},
		{"unparseable source", "not-an-address", manager, http.StatusForbidden, false},
		{"gateway with a manager token", "10.88.0.1:40000", manager, http.StatusOK, true},
		{"gateway without a token", "10.88.0.1:40000", "", http.StatusUnauthorized, false},
		{"gateway with a bad token", "10.88.0.1:40000", "opaque", http.StatusUnauthorized, false},
		{"loopback with a manager token", "127.0.0.1:40000", manager, http.StatusOK, true},
		{"IPv6 loopback with a manager token", "[::1]:40000", manager, http.StatusOK, true},
		{"loopback without a token", "127.0.0.1:40000", "", http.StatusUnauthorized, false},
		{"host address with a manager token", "10.200.0.5:40000", manager, http.StatusOK, true},
	} {
		reached := false
		h := s.requireAuth(func(w http.ResponseWriter, r *http.Request) {
			reached = true
			w.WriteHeader(http.StatusOK)
		})
		r := httptest.NewRequest(http.MethodDelete, "/api/v1/containers/app", nil)
		r.RemoteAddr = c.remote
		if c.token != "" {
			r.Header.Set("Authorization", "Bearer "+c.token)
		}
		w := httptest.NewRecorder()
		h(w, r)
		if w.Code != c.want || reached != c.reached {
			t.Errorf("%s: status %d reached %v, want %d reached %v (%s)", c.name, w.Code, reached, c.want, c.reached, w.Body.String())
		}
	}
}
