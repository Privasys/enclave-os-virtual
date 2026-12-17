// Package edge names the headers that say who a request is from and which
// leg it came on, which only the runtime sets: the session relay strips
// every inbound copy, and the manager asserts them after verifying the
// caller.
package edge

import (
	"net/http"
	"strings"
)

const (
	// Header is the edge marker Caddy sets from the connection (and
	// overwrites a client's): "terminate" on the gateway-terminated leg,
	// "direct" on a direct name with the publicly trusted certificate.
	Header = "X-Privasys-Edge"
	// SubHeader is the subject the runtime asserts to the app: a sealed
	// session's, a verified direct-leg or inner bearer's, or a tool token's.
	SubHeader = "X-Privasys-Sub"
	// SubViaHeader names the tool through which SubHeader was asserted (the
	// tool token's act.client_id). Absent when the person signed in to the
	// app itself.
	SubViaHeader = "X-Privasys-Sub-Via"
	// ClientHeader and OriginHeader are the client and the page origin that
	// opened a sealed session, from privasys.id's verified encauth-bind
	// statement. Only the session relay sets them, and only for a session
	// bootstrapped with a statement: never on the direct leg or for a tool
	// token. Stripped from anything a caller sends.
	ClientHeader = "X-Privasys-Client"
	OriginHeader = "X-Privasys-Origin"
)

// StripAsserted removes every header only the runtime asserts about the
// caller: the subject, the tool it came through, and the client and origin
// of a sealed session.
func StripAsserted(h http.Header) {
	h.Del(SubHeader)
	h.Del(SubViaHeader)
	h.Del(ClientHeader)
	h.Del(OriginHeader)
}

// Says reports whether any copy of the edge marker carries one of values, in
// any letter case: a marker a client duplicated or re-cased still counts,
// and only ever makes the request stricter.
func Says(h http.Header, values ...string) bool {
	for _, line := range h.Values(Header) {
		for _, v := range strings.Split(line, ",") {
			v = strings.TrimSpace(v)
			for _, want := range values {
				if strings.EqualFold(v, want) {
					return true
				}
			}
		}
	}
	return false
}
