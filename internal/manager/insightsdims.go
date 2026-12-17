package manager

import (
	"net/http"
	"strings"
)

// InsightsDimensionsHeader is how an app names the dimensions of the request
// it is answering (role, plan, ...), for the runtime's usage counts
// (eov-usage-insights.md §4b). It is for the runtime only.
const InsightsDimensionsHeader = "X-Privasys-Insights-Dimensions"

// stripInsightsDimensions removes the app's dimensions header from a
// response, under any spelling that reads as it (letter case, or an
// underscore for a dash), on every response of every app, whether insights
// is on or off: the values describe the person (a role, a plan) and must
// never reach a browser or a caller [S4]. The runtime reads them, when it
// counts, before this.
func stripInsightsDimensions(h http.Header) {
	for name := range h {
		if isInsightsDimensions(name) {
			delete(h, name)
		}
	}
}

// isInsightsDimensions reports whether a header name reads as
// InsightsDimensionsHeader (any case, underscores for dashes).
func isInsightsDimensions(name string) bool {
	return strings.ToLower(strings.ReplaceAll(name, "_", "-")) == strings.ToLower(InsightsDimensionsHeader)
}

// dimsStripWriter is the ResponseWriter the app proxy writes through. It
// strips the dimensions header at every WriteHeader, 1xx interim answers
// included (the reverse proxy forwards those itself, without
// ModifyResponse), takes the name out of an announced Trailer list, and,
// once the proxy is done, drops it as a trailer before the server sends the
// trailers. Unwrap keeps Flush and Hijack working through
// http.ResponseController.
type dimsStripWriter struct {
	http.ResponseWriter

	// status and dims are the final answer's status and the dimensions
	// value the app named on it, read before the strip, for the app's
	// usage counts (Launcher.RecordRequest).
	status int
	dims   string
}

// capture records the final answer once: a 1xx is not one.
func (d *dimsStripWriter) capture(code int) {
	if d.status != 0 || (code >= 100 && code < 200 && code != http.StatusSwitchingProtocols) {
		return
	}
	d.status = code
	for name, vs := range d.ResponseWriter.Header() {
		if isInsightsDimensions(name) && len(vs) > 0 {
			d.dims = vs[0]
			break
		}
	}
}

func (d *dimsStripWriter) clean() {
	h := d.ResponseWriter.Header()
	stripInsightsDimensions(h)
	if vs, ok := h["Trailer"]; ok {
		var keep []string
		for _, v := range vs {
			for _, name := range strings.Split(v, ",") {
				if n := strings.TrimSpace(name); n != "" && !isInsightsDimensions(n) {
					keep = append(keep, n)
				}
			}
		}
		if len(keep) == 0 {
			delete(h, "Trailer")
		} else {
			h["Trailer"] = []string{strings.Join(keep, ", ")}
		}
	}
}

func (d *dimsStripWriter) WriteHeader(code int) {
	d.capture(code)
	d.clean()
	d.ResponseWriter.WriteHeader(code)
}

func (d *dimsStripWriter) Write(b []byte) (int, error) {
	d.capture(http.StatusOK) // an implicit 200
	d.clean()
	return d.ResponseWriter.Write(b)
}

func (d *dimsStripWriter) Unwrap() http.ResponseWriter { return d.ResponseWriter }

// stripTrailers removes the name as a trailer, announced (a plain header key
// set after the body) or not (http.TrailerPrefix), once the handler is done
// and before the server writes the trailers.
func (d *dimsStripWriter) stripTrailers() {
	h := d.ResponseWriter.Header()
	for name := range h {
		if isInsightsDimensions(strings.TrimPrefix(name, http.TrailerPrefix)) {
			delete(h, name)
		}
	}
}

// dimsWriterKey carries the proxy entry's dimsStripWriter in the request's
// context, so ModifyResponse (which strips the header before the proxy copies
// any header to the writer) can hand it the value first.
type dimsWriterKey struct{}

// noteDims records the dimensions value of the app's final answer on the
// request's dimsStripWriter, before ModifyResponse strips it.
func noteDims(resp *http.Response) {
	if resp == nil || resp.Request == nil {
		return
	}
	dw, ok := resp.Request.Context().Value(dimsWriterKey{}).(*dimsStripWriter)
	if !ok || dw.dims != "" || (resp.StatusCode >= 100 && resp.StatusCode < 200 && resp.StatusCode != http.StatusSwitchingProtocols) {
		return
	}
	for name, vs := range resp.Header {
		if isInsightsDimensions(name) && len(vs) > 0 {
			dw.dims = vs[0]
			return
		}
	}
}
