package manager

import (
	"net/http"
	"net/http/httptest"
	"net/http/httputil"
	"net/url"
	"testing"

	"go.uber.org/zap"
)

// The raw disclosure voucher never reaches the app, on any path: a runtime
// with no token verifier proxies the request, and must drop the voucher
// first, or the app could replay it.
func TestVoucherNeverReachesTheAppWithoutAVerifier(t *testing.T) {
	var seen string
	app := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seen = r.Header.Get(voucherHeader)
	}))
	defer app.Close()
	u, _ := url.Parse(app.URL)
	s := &Server{log: zap.NewNop(), appProxy: reservedGuard{next: httputil.NewSingleHostReverseProxy(u)}}

	r := httptest.NewRequest("POST", "/x", nil)
	r.Header.Set(voucherHeader, "raw-voucher")
	s.serveAppWithVoucher(httptest.NewRecorder(), r, "app1")
	if seen != "" {
		t.Fatalf("the app received the raw voucher %q", seen)
	}
}
