// Package clearleg is the treatment of a request served in the clear on a
// declared static or public surface (package surfaces): the request and
// response header allow-lists, the CORS answer and the runtime's own response
// headers. The manager applies it on the gateway-terminated leg and on direct
// names; `privasys dev run` applies the same code on a developer's machine,
// so an app behaves locally as it will on the platform.
//
// Whatever is let through is anonymous by construction: request headers are
// reduced to an allow-list (plus a route's declared ones), so no credential
// reaches the app; response headers are reduced to an allow-list, so an app
// cannot plant a cookie on its origin or leak an identity in a header. The
// runtime adds its own headers after the scrub: the transport marker, the
// CORS set when the app opened it, and on static responses the referrer
// policy and the page security headers the manifest declares.
package clearleg

import (
	"net/http"
	"strings"

	"github.com/Privasys/enclave-os-virtual/pkg/surfaces"
)

// TransportHeader tells the app which leg a request arrived on. Only the
// runtime sets it.
const TransportHeader = "X-Privasys-Transport"

// The transports of a clear request.
const (
	// Public is plaintext on the gateway-terminated leg: the gateway read it.
	Public = "public"
	// Direct is plaintext on a direct adopter name: TLS ended in the enclave
	// with a publicly trusted certificate, but the client verified nothing.
	Direct = "direct"
)

// requestAllow are the request headers that survive on a public or static
// route. Everything else is deleted before the app sees the request; a route
// may add its own (a webhook signature) through its declaration.
var requestAllow = canonical(map[string]bool{
	"Accept":            true,
	"Accept-Encoding":   true,
	"Accept-Language":   true,
	"Cache-Control":     true,
	"Content-Type":      true,
	"Content-Length":    true,
	"If-None-Match":     true,
	"If-Modified-Since": true,
	"Range":             true,
	"User-Agent":        true,
	"Origin":            true,
	"X-Forwarded-Proto": true,
	"X-Forwarded-Host":  true,
	// Hop-by-hop headers the proxy manages itself.
	"Connection": true, "Transfer-Encoding": true, "Te": true,
})

// responseAllow are the response headers of the app that survive on a public
// or static route. Set-Cookie is deliberately absent: with no cookie ever set
// on the app origin there is nothing for a browser to send back past the
// gateway. The CORS set and the security headers are the runtime's own.
var responseAllow = canonical(map[string]bool{
	"Content-Type":        true,
	"Content-Length":      true,
	"Content-Encoding":    true,
	"Content-Disposition": true,
	"Content-Range":       true,
	"Accept-Ranges":       true,
	"Cache-Control":       true,
	"Expires":             true,
	"ETag":                true,
	"Last-Modified":       true,
	"Location":            true,
	"Retry-After":         true,
	"Vary":                true,
	"Date":                true,
	"Transfer-Encoding":   true,
})

func canonical(m map[string]bool) map[string]bool {
	out := make(map[string]bool, len(m))
	for k, v := range m {
		out[http.CanonicalHeaderKey(k)] = v
	}
	return out
}

// RequestAllowed reports whether a request header survives by default.
func RequestAllowed(name string) bool { return requestAllow[http.CanonicalHeaderKey(name)] }

// ResponseAllowed reports whether an app's response header survives.
func ResponseAllowed(name string) bool { return responseAllow[http.CanonicalHeaderKey(name)] }

// CredentialHeaders are counted when they arrive on a public route: each one
// is a credential the gateway has already seen.
var CredentialHeaders = []string{"Authorization", "Cookie", "X-App-Auth", "X-Privasys-Spend", "X-Privasys-Spend-Proof"}

// IsUpgrade reports whether r asks for a protocol upgrade, which is never
// served on a public route.
func IsUpgrade(r *http.Request) bool {
	return r.Header.Get("Upgrade") != "" || strings.Contains(strings.ToLower(r.Header.Get("Connection")), "upgrade")
}

// ScrubRequest reduces r's headers to the allow-list plus the headers the
// routes covering the path declare, stamps the transport, and reports whether
// a credential header had arrived (it is gone either way).
func ScrubRequest(r *http.Request, surf *surfaces.Surfaces, transport string) (sawCredential bool) {
	for _, h := range CredentialHeaders {
		if r.Header.Get(h) != "" {
			sawCredential = true
			break
		}
	}
	declared := surf.PublicHeaders(r.URL.Path)
	for name := range r.Header {
		if requestAllow[name] || contains(declared, name) {
			continue
		}
		r.Header.Del(name)
	}
	r.Header.Set(TransportHeader, transport)
	return sawCredential
}

func contains(list []string, s string) bool {
	for _, v := range list {
		if v == s {
			return true
		}
	}
	return false
}

// WritePreflight answers a CORS preflight for a public path of an app that
// opened CORS. No credentials, ever.
func WritePreflight(w http.ResponseWriter, surf *surfaces.Surfaces, path, transport string) {
	h := w.Header()
	h.Set("Access-Control-Allow-Origin", "*")
	h.Set("Access-Control-Allow-Methods", strings.Join(surf.PublicMethods(path), ", "))
	allowHeaders := append([]string{"Accept", "Content-Type"}, surf.PublicHeaders(path)...)
	h.Set("Access-Control-Allow-Headers", strings.Join(allowHeaders, ", "))
	h.Set("Access-Control-Max-Age", "600")
	h.Set(TransportHeader, transport)
	w.WriteHeader(http.StatusNoContent)
}

// ResponseWriter reduces an app's response headers to the allow-list and
// adds the runtime's own before the headers go out.
type ResponseWriter struct {
	http.ResponseWriter
	// CORS adds the open CORS set (a public route of an app with cors "*").
	CORS bool
	// Static marks a static response (not a declared public route): it gets
	// the referrer policy and the declared page security headers.
	Static bool
	// Transport is Public or Direct.
	Transport string
	// Security are the declared page security headers
	// (surfaces.security_headers), sent on static responses.
	Security map[string]string

	wroteHeader bool
	// Status is the status written, once it has been.
	Status int
}

// NewResponseWriter is the writer for one clear request on surf.
func NewResponseWriter(w http.ResponseWriter, surf *surfaces.Surfaces, isPublicRoute bool, transport string) *ResponseWriter {
	rw := &ResponseWriter{
		ResponseWriter: w,
		CORS:           isPublicRoute && surf.OpenCORS(),
		Static:         !isPublicRoute,
		Transport:      transport,
	}
	if surf != nil {
		rw.Security = surf.SecurityHeaders
	}
	return rw
}

func (w *ResponseWriter) WriteHeader(code int) {
	if w.wroteHeader {
		return
	}
	w.wroteHeader = true
	w.Status = code
	h := w.ResponseWriter.Header()
	for name := range h {
		if !responseAllow[name] {
			h.Del(name)
		}
	}
	transport := w.Transport
	if transport == "" {
		transport = Public
	}
	h.Set(TransportHeader, transport)
	if w.CORS {
		h.Set("Access-Control-Allow-Origin", "*")
		h.Set("Access-Control-Expose-Headers", "Content-Type, ETag, Last-Modified, Retry-After, "+TransportHeader)
	}
	if w.Static {
		h.Set("Referrer-Policy", "same-origin")
		// Set after the scrub, from the measured declaration only: the
		// app's own copies are gone, and a declared Referrer-Policy (strict
		// values only, see surfaces) replaces the default.
		for name, value := range w.Security {
			h.Set(name, value)
		}
	}
	w.ResponseWriter.WriteHeader(code)
}

func (w *ResponseWriter) Write(p []byte) (int, error) {
	if !w.wroteHeader {
		w.WriteHeader(http.StatusOK)
	}
	return w.ResponseWriter.Write(p)
}

func (w *ResponseWriter) Flush() {
	if !w.wroteHeader {
		w.WriteHeader(http.StatusOK)
	}
	// The writer underneath may only expose Flush through Unwrap (a metrics
	// wrapper does), which ResponseController follows.
	_ = http.NewResponseController(w.ResponseWriter).Flush()
}

// No Unwrap on purpose: a clear writer must never be hijacked for an upgrade
// (the caller refuses upgrades before this writer exists).
