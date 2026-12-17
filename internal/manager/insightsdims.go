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
	want := strings.ToLower(InsightsDimensionsHeader)
	for name := range h {
		if strings.ToLower(strings.ReplaceAll(name, "_", "-")) == want {
			delete(h, name)
		}
	}
}
