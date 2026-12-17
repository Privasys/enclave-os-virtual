package manager

import (
	"context"
	"net/http"
	"net/url"
	"path"
	"strings"
	"time"
)

// ReservedPrefix is the runtime's own path prefix on every app host. The
// runtime serves or refuses everything under it and never forwards any of it
// to a container, on any leg or host (platform hostnames and direct domains
// alike): the insights dashboard's sign-in receives authorisation codes
// there, and an app must never see one.
const ReservedPrefix = "/__privasys"

// reservedPath reports whether a request path is under ReservedPrefix as an
// app's server could read it: after decoding, with backslashes read as
// slashes, path parameters (";x") dropped, dot segments resolved and case
// ignored. Any reading that lands under the prefix counts.
func reservedPath(u *url.URL) bool {
	for _, p := range []string{u.Path, u.RawPath, u.EscapedPath()} {
		if p == "" {
			continue
		}
		if dec, err := url.PathUnescape(p); err == nil {
			p = dec
		}
		p = strings.ReplaceAll(p, "\\", "/")
		segs := strings.Split(p, "/")
		for i, s := range segs {
			if j := strings.IndexByte(s, ';'); j >= 0 {
				segs[i] = s[:j]
			}
		}
		c := strings.ToLower(path.Clean("/" + strings.Join(segs, "/")))
		if c == ReservedPrefix || strings.HasPrefix(c, ReservedPrefix+"/") {
			return true
		}
	}
	return false
}

// reservedGuard is the app proxy: it answers 404 for a reserved path, so the
// runtime's own handlers (registered before the proxy) are the only ones that
// ever see one.
type reservedGuard struct {
	next http.Handler
	// record counts each answered request for the app's usage insights
	// (Launcher.RecordRequest); nil counts nothing.
	record func(r *http.Request, status int, latency time.Duration, dims string)
}

func (g reservedGuard) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if reservedPath(r.URL) {
		http.Error(w, "not found", http.StatusNotFound)
		return
	}
	// The app's insights dimensions never leave the runtime, whatever carries
	// them: the final headers, a 1xx interim answer (forwarded by the proxy
	// without ModifyResponse) or a trailer (insightsdims.go).
	dw := &dimsStripWriter{ResponseWriter: w}
	r = r.WithContext(context.WithValue(r.Context(), dimsWriterKey{}, dw))
	start := time.Now()
	g.next.ServeHTTP(dw, r)
	dw.stripTrailers()
	if g.record != nil {
		g.record(r, dw.status, time.Since(start), dw.dims)
	}
}
