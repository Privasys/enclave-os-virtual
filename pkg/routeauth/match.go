package routeauth

import (
	"fmt"
	"net/http"
	"path"
	"strings"

	"github.com/Privasys/enclave-os-virtual/pkg/surfaces"
)

// Matching a request to a guarded route or to the configure endpoint. The
// app's router decides what a path means, and routers are lenient: many
// ignore letter case or a trailing slash, resolve dot segments and doubled
// slashes, drop a ";parameter", take the method from an override header or a
// `_method` form field, or accept a format suffix (`/configure.json`). So the
// gates compare canonical forms and err toward guarding: anything an app
// might route to a guarded handler is guarded. The manager and
// `privasys dev run` both match with these functions.

// MatchesEndpoint reports whether r may reach the endpoint method+path (the
// configure endpoint).
func MatchesEndpoint(method, endpointPath string, r *http.Request) bool {
	if !MethodMatches(method, r) {
		return false
	}
	return SameRouteAnyFormat(PathKey(r.URL.Path), PathKey(endpointPath))
}

// SameRouteAnyFormat reports whether got, a canonical path, is want or want
// followed by any ".format" ("/configure.json", "/configure.turbo_stream"):
// routers read such a suffix as a response format and serve the same
// handler, and the set of formats an app registers is open-ended, so every
// suffix counts. Whatever follows the dot counts too, slashes included: the
// gate sees the decoded path, and an encoded slash ("%2F") can reach the
// app's router as part of the format. Both sides are PathKey forms.
func SameRouteAnyFormat(got, want string) bool {
	if got == want {
		return true
	}
	return want != "/" && strings.HasPrefix(got, want+".")
}

// Match reports the guarded route r may reach, matched like the configure
// endpoint: every spelling a router reads as the same path, any format
// suffix. A tool names no method, so every method of the path is guarded.
func Match(routes []RouteAuth, r *http.Request) (RouteAuth, bool) {
	if len(routes) == 0 {
		return RouteAuth{}, false
	}
	got := PathKey(r.URL.Path)
	for _, ra := range routes {
		if SameRouteAnyFormat(got, PathKey(ra.Path)) {
			return ra, true
		}
	}
	return RouteAuth{}, false
}

// methodOverrides are the headers frameworks read the method from.
var methodOverrides = []string{"X-HTTP-Method-Override", "X-HTTP-Method", "X-Method-Override"}

// MethodMatches reports whether r is, or may be routed as, method want.
func MethodMatches(want string, r *http.Request) bool {
	// Frameworks also read the method from a `_method` field in a POST form
	// body, which the gate cannot inspect without consuming it. So any POST
	// to the path is guarded, whatever method the app declared.
	if r.Method == http.MethodPost {
		return true
	}
	same := func(m string) bool {
		m = strings.TrimSpace(m)
		return strings.EqualFold(want, m) || (strings.EqualFold(want, http.MethodGet) && strings.EqualFold(m, http.MethodHead))
	}
	if same(r.Method) {
		return true
	}
	for _, h := range methodOverrides {
		for _, v := range r.Header.Values(h) {
			if same(v) {
				return true
			}
		}
	}
	return same(r.URL.Query().Get("_method"))
}

// PathKey is the form two spellings of one route share: the canonical path a
// router resolves (surfaces.CanonicalPath) without its trailing slash, in
// lower case.
func PathKey(p string) string {
	return strings.ToLower(path.Clean(surfaces.CanonicalPath(p)))
}

// EncodedSlash reports whether r's path carries an encoded slash ("%2F",
// either case), as sent or left after one decoding (a double-encoded
// "%252F"). The gates match the decoded path, where it is a separator, and
// an app's router may read it as part of a segment: such a path can mean two
// things. A host with guarded routes or declared surfaces refuses it.
func EncodedSlash(r *http.Request) bool {
	raw := r.URL.EscapedPath()
	if i := strings.IndexByte(r.RequestURI, '?'); i >= 0 {
		raw += r.RequestURI[:i]
	} else {
		raw += r.RequestURI
	}
	return strings.Contains(strings.ToLower(raw), "%2f") || strings.Contains(strings.ToLower(r.URL.Path), "%2f")
}

// CheckSurfaces refuses a guarded route that is also declared public or
// static: the clear leg is anonymous and strips the bearer, so the route
// could never be checked. The launcher refuses such an image at load, and
// `privasys dev run` refuses the manifest at start.
func CheckSurfaces(routes []RouteAuth, surf *surfaces.Surfaces) error {
	for _, ra := range routes {
		if surf.CoversPath(ra.Path) {
			return fmt.Errorf("surfaces: route %s declares auth %s but is also declared public or static", ra.Path, ra.Policy)
		}
	}
	return nil
}
