// Package localedge serves an app on a developer's machine the way the
// enclave runtime serves it on the platform, without enclave-os-virtual: it
// is the edge behind `privasys dev run`. It reads the app's manifest
// (privasys.json, the document the image's org.privasys.manifest label
// carries), refuses it where the launcher would refuse the image, and in
// front of the app it applies the runtime's own code:
//
//   - the declared static and public surfaces are served in the clear with
//     the clear leg's header allow-lists in both directions, the CORS answer
//     and the page security headers (package clearleg), exactly as on the
//     gateway-terminated leg;
//   - every other route is private: on the platform a browser reaches it
//     through a sealed session, so here it is stamped
//     X-Privasys-Transport: sealed and carries the identity headers of the
//     developer's sign-in (X-Privasys-Sub, -Email, -Name), or none when the
//     edge runs anonymous;
//   - the configure endpoint is answered as on the platform: owner or admin
//     only, X-Privasys-Configure-Authorized on a pass, and every other route
//     held with a 503 until the first configure call succeeds (unless the
//     manifest marks configure optional);
//   - guarded routes (tools[].x-privasys.auth) are checked against the
//     development identity;
//   - every header only the runtime may set is removed from the request
//     first, so an app cannot come to depend on a client sending it.
//
// What it does not do, and says so at start: no attestation, no sealing, no
// prices (a priced route is served unbilled), no rate limits, no vault keys.
// It is a development tool: it listens on loopback only, refuses requests for
// any other host name (DNS rebinding) and refuses a cross-origin write to a
// private route (another page in the developer's browser).
package localedge

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httputil"
	"net/url"
	"sort"
	"strings"
	"sync/atomic"

	"github.com/Privasys/enclave-os-virtual/internal/apifees"
	"github.com/Privasys/enclave-os-virtual/pkg/clearleg"
	"github.com/Privasys/enclave-os-virtual/pkg/routeauth"
	"github.com/Privasys/enclave-os-virtual/pkg/surfaces"
)

// TransportSealed is the transport stamp of a private request: on the
// platform a browser's private request arrives unsealed from a session.
const TransportSealed = "sealed"

// The identity and grant headers the runtime asserts to the app.
const (
	SubHeader                 = "X-Privasys-Sub"
	EmailHeader               = "X-Privasys-Email"
	NameHeader                = "X-Privasys-Name"
	ConfigureAuthorizedHeader = "X-Privasys-Configure-Authorized"
)

// Identity is the development sign-in the edge asserts on private routes.
type Identity struct {
	Sub   string
	Email string
	Name  string
	// Roles are the caller's app roles: "owner" or "admin" pass the configure
	// gate and owner routes; any name is matched by role(...) routes.
	Roles []string
}

func (id *Identity) has(role string) bool {
	if id == nil {
		return false
	}
	for _, r := range id.Roles {
		if r == role {
			return true
		}
	}
	return false
}

// appRole is "owner" or "admin" when the identity holds one, else "".
func (id *Identity) appRole() string {
	switch {
	case id.has("owner"):
		return "owner"
	case id.has("admin"):
		return "admin"
	}
	return ""
}

// Configure is the app's configure endpoint, as the platform derives it from
// the manifest.
type Configure struct {
	Method   string
	Path     string
	Optional bool
}

// Config sets up an Edge.
type Config struct {
	// Manifest is the app's privasys.json.
	Manifest []byte
	// App is the app's local address, e.g. http://127.0.0.1:8080.
	App *url.URL
	// Identity is asserted on private routes; nil runs anonymous.
	Identity *Identity
	// Logf receives one line per request and per refusal; nil discards.
	Logf func(format string, args ...any)
}

// Edge is the local edge for one app.
type Edge struct {
	surf       *surfaces.Surfaces
	routes     []routeauth.RouteAuth
	configure  *Configure
	priced     []string
	id         *Identity
	logf       func(string, ...any)
	proxy      *httputil.ReverseProxy
	configured atomic.Bool
}

// New reads the manifest and refuses it where the launcher would refuse the
// image: a malformed surfaces block or auth annotation, a priced or the
// configure route declared in the clear, a guarded route also declared
// public or static.
func New(cfg Config) (*Edge, error) {
	if cfg.App == nil || cfg.App.Host == "" {
		return nil, errors.New("localedge: the app address is missing")
	}
	raw := strings.TrimSpace(string(cfg.Manifest))
	e := &Edge{id: cfg.Identity, logf: cfg.Logf}
	if e.logf == nil {
		e.logf = func(string, ...any) {}
	}
	if raw != "" {
		surf, err := surfaces.Parse(raw)
		if err != nil {
			return nil, err
		}
		e.surf = surf
		if e.routes, err = routeauth.Parse(raw); err != nil {
			return nil, err
		}
		tbl, err := apifees.ParseManifest(raw)
		if err != nil {
			return nil, fmt.Errorf("manifest prices: %w", err)
		}
		for p := range tbl {
			e.priced = append(e.priced, p)
		}
		sort.Strings(e.priced)
		if e.configure, err = ConfigureFromManifest([]byte(raw)); err != nil {
			return nil, err
		}
	}
	if !e.surf.Empty() {
		if err := e.surf.CheckPriced(e.priced); err != nil {
			return nil, err
		}
		if e.configure != nil {
			if err := e.surf.CheckConfigAPI(e.configure.Method, e.configure.Path); err != nil {
				return nil, err
			}
		}
		if err := routeauth.CheckSurfaces(e.routes, e.surf); err != nil {
			return nil, err
		}
	}
	if e.configure == nil || e.configure.Optional {
		e.configured.Store(true)
	}
	target := cfg.App
	e.proxy = &httputil.ReverseProxy{
		Rewrite: func(pr *httputil.ProxyRequest) {
			pr.SetURL(target)
			pr.Out.Host = pr.In.Host
			if c, ok := pr.In.Context().Value(clientKey{}).(string); ok && c != "" {
				pr.Out.Header.Set("X-Forwarded-For", c)
			}
			pr.Out.Header.Set("X-Forwarded-Proto", "http")
			pr.Out.Header.Set("X-Forwarded-Host", pr.In.Host)
		},
		ErrorHandler: func(w http.ResponseWriter, r *http.Request, err error) {
			e.logf("app unreachable at %s: %v", target, err)
			jsonError(w, http.StatusBadGateway, "the app is not answering at "+target.String())
		},
	}
	return e, nil
}

// ConfigureFromManifest derives the configure endpoint as the control plane
// does: the top-level configure section (optional, or readiness-gated, means
// no freeze), else a tool with role "config", else a legacy config_api block.
func ConfigureFromManifest(raw []byte) (*Configure, error) {
	var m struct {
		Configure *struct {
			Endpoint      string `json:"endpoint"`
			Optional      bool   `json:"optional"`
			ReadinessPath string `json:"readiness_path"`
		} `json:"configure"`
		Tools []struct {
			Role     string `json:"role"`
			Endpoint string `json:"endpoint"`
		} `json:"tools"`
		ConfigAPI *struct {
			Method string `json:"method"`
			Path   string `json:"path"`
		} `json:"config_api"`
	}
	if err := jsonUnmarshalManifest(raw, &m); err != nil {
		return nil, err
	}
	// configureSkipsFreeze: an optional or readiness-gated section never
	// freezes, whichever form names the endpoint.
	skip := m.Configure != nil && (m.Configure.Optional || m.Configure.ReadinessPath != "")
	if m.Configure != nil && m.Configure.Endpoint != "" {
		return &Configure{Method: http.MethodPost, Path: m.Configure.Endpoint, Optional: skip}, nil
	}
	for _, t := range m.Tools {
		if t.Role == "config" && t.Endpoint != "" {
			return &Configure{Method: http.MethodPost, Path: t.Endpoint, Optional: skip}, nil
		}
	}
	if m.ConfigAPI != nil && m.ConfigAPI.Path != "" {
		method := strings.ToUpper(strings.TrimSpace(m.ConfigAPI.Method))
		if method == "" {
			method = http.MethodPost
		}
		return &Configure{Method: method, Path: m.ConfigAPI.Path, Optional: skip}, nil
	}
	return nil, nil
}

// Summary describes what the edge enforces, one line each, for the start-up
// banner.
func (e *Edge) Summary() []string {
	var out []string
	out = append(out, "in the clear: "+e.surf.Summary())
	if len(e.surf.SecurityHeaders) > 0 {
		names := make([]string, 0, len(e.surf.SecurityHeaders))
		for n := range e.surf.SecurityHeaders {
			names = append(names, n)
		}
		sort.Strings(names)
		out = append(out, "page security headers on static responses: "+strings.Join(names, ", "))
	}
	switch {
	case e.id == nil:
		out = append(out, "private routes: anonymous (no X-Privasys-Sub)")
	default:
		role := e.id.appRole()
		if role == "" {
			role = "no app role"
		}
		out = append(out, fmt.Sprintf("private routes: signed in as %s (%s)", e.id.Sub, role))
	}
	if e.configure != nil {
		mode := "every other route waits for it"
		if e.configure.Optional {
			mode = "optional, nothing waits"
		}
		out = append(out, fmt.Sprintf("configure: %s %s, owner or admin with a bearer (any, locally); %s", e.configure.Method, e.configure.Path, mode))
	}
	for _, ra := range e.routes {
		if ra.Policy != routeauth.PolicyPublic {
			switch ra.Policy {
			case routeauth.PolicyAuthenticated:
				out = append(out, fmt.Sprintf("guarded route: %s requires a signed-in caller", ra.Path))
			default:
				out = append(out, fmt.Sprintf("guarded route: %s requires %s, with a bearer (any, locally)", ra.Path, label(ra)))
			}
		}
	}
	if len(e.priced) > 0 {
		out = append(out, "priced routes served UNBILLED locally: "+strings.Join(e.priced, ", "))
	}
	return out
}

type clientKey struct{}

// ServeHTTP applies the runtime's rules and proxies to the app, in the
// manager's order (internal/manager/apphost.go): the leg first (the clear
// treatment, or the sealed stamp and identity), then the guarded-route gate,
// then the configure gate and its freeze, which apply on both legs.
func (e *Edge) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if !loopback(r.RemoteAddr) {
		jsonError(w, http.StatusForbidden, "the local edge serves this machine only")
		return
	}
	if !localHost(r.Host) {
		// A page elsewhere can point a name it controls at 127.0.0.1 (DNS
		// rebinding); only loopback names are served.
		jsonError(w, http.StatusMisdirectedRequest, "the local edge serves localhost names only")
		return
	}
	stripRuntimeHeaders(r.Header)
	// As on the platform: a path with an encoded slash is refused when the
	// leg or a guarded route depends on the path.
	if routeauth.EncodedSlash(r) && ((e.surf != nil && !e.surf.Empty()) || len(e.routes) > 0) {
		jsonError(w, http.StatusBadRequest, "an encoded slash (%2F) in the path is not accepted on this app")
		e.logf("%s %s  refused: encoded slash in the path", r.Method, r.URL.EscapedPath())
		return
	}
	client, _, _ := net.SplitHostPort(r.RemoteAddr)
	r = r.WithContext(context.WithValue(r.Context(), clientKey{}, client))
	path := r.URL.Path

	// A CORS preflight for a public path is answered here.
	if r.Method == http.MethodOptions && e.surf.OpenCORS() && len(e.surf.PublicMethods(path)) > 0 {
		clearleg.WritePreflight(w, e.surf, path, clearleg.Public)
		e.logf("%s %s  clear (preflight)", r.Method, path)
		return
	}

	// The leg.
	clear := e.surf.Covers(r.Method, path)
	var out http.ResponseWriter = w
	var id *Identity
	leg := "private"
	if clear {
		if clearleg.IsUpgrade(r) {
			jsonError(w, http.StatusForbidden, "no upgrade on a public route")
			return
		}
		if clearleg.ScrubRequest(r, e.surf, clearleg.Public) {
			e.logf("%s %s  a credential arrived on a public route; dropped before the app (on the platform the gateway would have seen it)", r.Method, path)
		}
		_, isPublic := e.surf.PublicRoute(r.Method, path)
		out = clearleg.NewResponseWriter(w, e.surf, isPublic, clearleg.Public)
		leg = "clear"
	} else {
		// What a browser sends through a sealed session. A request another
		// site made from the developer's browser (a link, an image, a form,
		// a WebSocket) could not ride that session on the platform.
		if crossSite(r) {
			jsonError(w, http.StatusForbidden, "a request from another site to a private route; on the platform it could not carry this session")
			e.logf("%s %s  refused: from another site (%s)", r.Method, path, firstNonEmpty(r.Header.Get("Origin"), r.Header.Get("Sec-Fetch-Site")))
			return
		}
		r.Header.Set(clearleg.TransportHeader, TransportSealed)
		id = e.id
		e.assertIdentity(r.Header)
	}
	// On the platform, owner and role(...) routes and configure take their
	// authority from the caller's platform bearer, never from the sealed
	// session's subject, and the runtime removes that bearer before the app.
	// Locally any bearer stands for it.
	bearer := !clear && bearerToken(r.Header.Get("Authorization")) != ""

	isConfigure := e.configure != nil && routeauth.MatchesEndpoint(e.configure.Method, e.configure.Path, r)
	if ra, ok := routeauth.Match(e.routes, r); ok && !isConfigure {
		if err := routeGrant(ra, id, bearer); err != nil {
			jsonError(out, http.StatusForbidden, "route "+ra.Path+" requires "+label(ra)+": "+err.Error())
			e.logf("%s %s  refused: %v", r.Method, path, err)
			return
		}
		switch ra.Policy {
		case routeauth.PolicyOwner:
			grantConfigure(r.Header, id)
			r.Header.Del("Authorization")
		case routeauth.PolicyRole:
			r.Header.Del("Authorization")
		}
	}
	if e.configure != nil {
		if !isConfigure && !e.configured.Load() {
			out.Header().Set("Retry-After", "5")
			jsonError(out, http.StatusServiceUnavailable, "container is awaiting initial configuration")
			e.logf("%s %s  held: awaiting the first %s %s", r.Method, path, e.configure.Method, e.configure.Path)
			return
		}
		if isConfigure {
			if err := ownerGrant(id, bearer); err != nil {
				jsonError(out, http.StatusForbidden, "configure requires the app owner or admin: "+err.Error())
				e.logf("%s %s  refused: %v", r.Method, path, err)
				return
			}
			grantConfigure(r.Header, id)
			r.Header.Del("Authorization")
		}
	}
	if !clear && bearerToken(r.Header.Get("Authorization")) != "" {
		// The runtime removes a platform token from every request before
		// the app; locally the edge cannot tell one from the app's own.
		e.logf("%s %s  note: a bearer reaches the app; if it is a platform token, the platform removes it, so do not read it", r.Method, path)
	}
	rw := &statusWriter{ResponseWriter: out}
	e.proxy.ServeHTTP(rw, r)
	if isConfigure && rw.status() >= 200 && rw.status() < 300 && !e.configured.Swap(true) {
		e.logf("configured: the other routes are served from now on")
	}
	e.logf("%s %s  %s -> %d", r.Method, path, leg, rw.status())
}

func (e *Edge) assertIdentity(h http.Header) {
	if e.id == nil || e.id.Sub == "" {
		return
	}
	h.Set(SubHeader, e.id.Sub)
	if e.id.Email != "" && headerSafeASCII(e.id.Email) {
		h.Set(EmailHeader, e.id.Email)
	}
	if e.id.Name != "" {
		h.Set(NameHeader, percentEncodeName(e.id.Name))
	}
}

func grantConfigure(h http.Header, id *Identity) {
	role := id.appRole()
	if role == "" || !ValidSubject(id.Sub) {
		return
	}
	h.Set(ConfigureAuthorizedHeader, "role="+role+"; sub="+id.Sub)
}

// ValidSubject reports whether sub can be asserted in a header as the
// runtime asserts it.
func ValidSubject(sub string) bool {
	return sub != "" && headerSafeASCII(sub) && !strings.ContainsAny(sub, ";=")
}

var errNoBearer = errors.New("no bearer: on the platform this takes the caller's platform token (Authorization: Bearer …), not the session alone; locally any bearer stands for it")

func ownerGrant(id *Identity, bearer bool) error {
	if !bearer {
		return errNoBearer
	}
	if id.appRole() == "" {
		return errors.New("the caller is not the app's owner or admin")
	}
	return nil
}

// routeGrant applies a guarded route's policy with the runtime's semantics:
// authenticated takes the session's subject; owner and role(...) take the
// platform bearer's roles.
func routeGrant(ra routeauth.RouteAuth, id *Identity, bearer bool) error {
	switch ra.Policy {
	case routeauth.PolicyPublic:
		return nil
	case routeauth.PolicyAuthenticated:
		if id == nil || id.Sub == "" {
			return errors.New("no caller is signed in")
		}
		return nil
	case routeauth.PolicyOwner:
		return ownerGrant(id, bearer)
	case routeauth.PolicyRole:
		if !bearer {
			return errNoBearer
		}
		for _, want := range ra.Roles {
			if id.has(want) {
				return nil
			}
		}
		return errors.New("the caller carries none of the required roles")
	}
	return fmt.Errorf("unknown policy %q", ra.Policy)
}

func bearerToken(h string) string {
	if len(h) > 7 && strings.EqualFold(h[:7], "bearer ") {
		return strings.TrimSpace(h[7:])
	}
	return ""
}

func firstNonEmpty(a, b string) string {
	if a != "" {
		return a
	}
	return b
}

func label(ra routeauth.RouteAuth) string {
	switch ra.Policy {
	case routeauth.PolicyOwner:
		return "the app owner or admin"
	case routeauth.PolicyRole:
		return "one of the roles " + strings.Join(ra.Roles, ", ")
	default:
		return "a signed-in caller"
	}
}

// stripRuntimeHeaders removes every header only the runtime may set: the
// whole X-Privasys- namespace (identity, transport, edge, grants, vouchers,
// peers) and the forwarding chain, which the edge sets itself. Connection
// keeps only an upgrade: a header it names would otherwise be removed by the
// proxy after the edge set it.
func stripRuntimeHeaders(h http.Header) {
	for name := range h {
		if strings.HasPrefix(name, "X-Privasys-") || strings.HasPrefix(name, "X-Forwarded-") || name == "Forwarded" {
			h.Del(name)
		}
	}
	if v := h.Get("Connection"); v != "" {
		if strings.Contains(strings.ToLower(v), "upgrade") {
			h.Set("Connection", "Upgrade")
		} else {
			h.Del("Connection")
		}
	}
}

// crossSite reports a request another site made from the developer's
// browser. A page on any loopback origin (a dev UI server on another port)
// counts as the app's own.
func crossSite(r *http.Request) bool {
	if strings.EqualFold(r.Header.Get("Sec-Fetch-Site"), "cross-site") {
		return true
	}
	origin := r.Header.Get("Origin")
	if origin == "" {
		return false
	}
	u, err := url.Parse(origin)
	if err != nil || origin == "null" {
		return true
	}
	return !localHost(u.Host)
}

// jsonUnmarshalManifest reads a manifest as raw JSON, or base64 JSON as the
// image label may carry it.
func jsonUnmarshalManifest(raw []byte, v any) error {
	if err := json.Unmarshal(raw, v); err == nil {
		return nil
	}
	decoded, err := base64.StdEncoding.DecodeString(strings.TrimSpace(string(raw)))
	if err != nil {
		return errors.New("manifest: neither JSON nor base64 JSON")
	}
	return json.Unmarshal(decoded, v)
}

func loopback(remote string) bool {
	host, _, err := net.SplitHostPort(remote)
	if err != nil {
		host = remote
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

func localHost(hostport string) bool {
	host := hostport
	if h, _, err := net.SplitHostPort(hostport); err == nil {
		host = h
	}
	host = strings.TrimSuffix(strings.ToLower(strings.Trim(host, "[]")), ".")
	if host == "localhost" || strings.HasSuffix(host, ".localhost") {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

func headerSafeASCII(v string) bool {
	for i := 0; i < len(v); i++ {
		if v[i] <= 0x20 || v[i] >= 0x7f {
			return false
		}
	}
	return true
}

// percentEncodeName encodes the name as the runtime does: everything outside
// RFC 3986's unreserved set.
func percentEncodeName(name string) string {
	const hex = "0123456789ABCDEF"
	var b strings.Builder
	for i := 0; i < len(name); i++ {
		c := name[i]
		switch {
		case c >= 'A' && c <= 'Z', c >= 'a' && c <= 'z', c >= '0' && c <= '9', c == '-', c == '.', c == '_', c == '~':
			b.WriteByte(c)
		default:
			b.WriteByte('%')
			b.WriteByte(hex[c>>4])
			b.WriteByte(hex[c&0x0f])
		}
	}
	return b.String()
}

func jsonError(w http.ResponseWriter, code int, msg string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	fmt.Fprintf(w, "{\"error\":%q}\n", msg)
}

// statusWriter remembers the status the app answered.
type statusWriter struct {
	http.ResponseWriter
	code int
}

func (w *statusWriter) WriteHeader(code int) {
	if w.code == 0 {
		w.code = code
	}
	w.ResponseWriter.WriteHeader(code)
}

func (w *statusWriter) Write(p []byte) (int, error) {
	if w.code == 0 {
		w.code = http.StatusOK
	}
	return w.ResponseWriter.Write(p)
}

func (w *statusWriter) Flush() { _ = http.NewResponseController(w.ResponseWriter).Flush() }

// Unwrap lets a private route's WebSocket upgrade through (the platform
// serves those over the sealed mux). The clear writer has no Unwrap, so a
// public route can never be hijacked.
func (w *statusWriter) Unwrap() http.ResponseWriter { return w.ResponseWriter }

func (w *statusWriter) status() int {
	if w.code == 0 {
		return http.StatusOK
	}
	return w.code
}
