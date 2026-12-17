//go:build testhooks

package manager

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"net/http/httptrace"
	"net/textproto"
	"strings"
	"testing"

	"github.com/Privasys/enclave-os-virtual/internal/launcher"
	"go.uber.org/zap"
)

// The app's dimensions header never leaves the runtime: stripped from every
// response, on the gateway leg and a direct name, insights on or off.
func TestInsightsDimensionsNeverLeaveTheRuntime(t *testing.T) {
	ids, _ := newIdentityServer(t)
	log := zap.NewNop()
	l := launcher.New(launcher.Config{}, log)
	s := New(Config{}, log, l, ids.verifier)

	app := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Privasys-Insights-Dimensions", "role=auditor; plan=team")
		w.Header()["x-privasys-insights-dimensions"] = []string{"role=admin"}
		w.Header()["X_Privasys_Insights_Dimensions"] = []string{"plan=gold"}
		w.Header().Set("X-App", "kept")
		w.WriteHeader(299)
	}))
	t.Cleanup(app.Close)

	const host, alias = "dims.apps.test", "shop.example.org"
	launcher.RegisterAppForTest(l, "dims", host, launcher.FreezeState{AppID: toolAppHex}, nil)
	s.RegisterAppHost(host, app.Listener.Addr().String())
	h := s.handler()

	for _, direct := range []bool{false, true} {
		r := httptest.NewRequest(http.MethodGet, "https://"+host+"/x", nil)
		if direct {
			r.Header.Set("X-Forwarded-Host", alias)
		}
		r.RemoteAddr = "127.0.0.1:40000"
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		if w.Code != 299 || w.Header().Get("X-App") != "kept" {
			t.Fatalf("direct=%v: %d %v", direct, w.Code, w.Header())
		}
		for name := range w.Header() {
			if len(name) > 0 && (name == "X-Privasys-Insights-Dimensions" || name == "x-privasys-insights-dimensions" || name == "X_Privasys_Insights_Dimensions") {
				t.Errorf("direct=%v: %s reached the caller", direct, name)
			}
		}
	}
}

func TestStripInsightsDimensions(t *testing.T) {
	h := http.Header{
		"X-Privasys-Insights-Dimensions": {"a"},
		"x-privasys-insights-dimensions": {"b"},
		"X_PRIVASYS_INSIGHTS_DIMENSIONS": {"c"},
		"X-Privasys-Insights":            {"kept"},
		"X-Other":                        {"kept"},
	}
	stripInsightsDimensions(h)
	if len(h) != 2 || h.Get("X-Other") != "kept" || h.Get("X-Privasys-Insights") != "kept" {
		t.Fatalf("%v", h)
	}
}

// The same header sent in a 1xx interim answer, or as a trailer (announced
// or not), never reaches the caller either, on the gateway leg and a direct
// name, under the three spellings.
func TestInsightsDimensionsNotIn1xxOrTrailers(t *testing.T) {
	ids, _ := newIdentityServer(t)
	log := zap.NewNop()
	l := launcher.New(launcher.Config{}, log)
	s := New(Config{}, log, l, ids.verifier)

	spellings := []string{"X-Privasys-Insights-Dimensions", "x-privasys-insights-dimensions", "X_Privasys_Insights_Dimensions"}
	app := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		for _, n := range spellings {
			h[n] = []string{"role=auditor"}
		}
		h.Set("Link", "</style.css>; rel=preload")
		w.WriteHeader(http.StatusEarlyHints)
		for _, n := range spellings {
			delete(h, n)
		}
		h.Set("Trailer", "X-Privasys-Insights-Dimensions, X-Ok")
		w.WriteHeader(299)
		io.WriteString(w, "body")
		h.Set("X-Privasys-Insights-Dimensions", "plan=team")
		h.Set("X-Ok", "kept")
		h[http.TrailerPrefix+"X_Privasys_Insights_Dimensions"] = []string{"plan=gold"}
		h.Set(http.TrailerPrefix+"X-Unannounced", "kept")
	}))
	t.Cleanup(app.Close)

	const host, alias = "dims2.apps.test", "shop2.example.org"
	launcher.RegisterAppForTest(l, "dims2", host, launcher.FreezeState{AppID: toolAppHex}, nil)
	s.RegisterAppHost(host, app.Listener.Addr().String())
	front := httptest.NewServer(s.handler())
	t.Cleanup(front.Close)

	for _, direct := range []bool{false, true} {
		var interim []http.Header
		trace := &httptrace.ClientTrace{Got1xxResponse: func(code int, h textproto.MIMEHeader) error {
			interim = append(interim, http.Header(h).Clone())
			return nil
		}}
		req, _ := http.NewRequestWithContext(httptrace.WithClientTrace(context.Background(), trace), http.MethodGet, front.URL+"/x", nil)
		req.Host = host
		if direct {
			req.Header.Set("X-Forwarded-Host", alias)
		}
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		body, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		if resp.StatusCode != 299 || string(body) != "body" {
			t.Fatalf("direct=%v: %d %q", direct, resp.StatusCode, body)
		}
		if len(interim) == 0 || interim[0].Get("Link") == "" {
			t.Fatalf("direct=%v: the 103 was not forwarded (%v)", direct, interim)
		}
		check := func(where string, h http.Header) {
			for name := range h {
				if isInsightsDimensions(strings.TrimPrefix(name, http.TrailerPrefix)) {
					t.Errorf("direct=%v: %s carried %s", direct, where, name)
				}
			}
		}
		for _, h := range interim {
			check("a 1xx answer", h)
		}
		check("the headers", resp.Header)
		check("the trailers", resp.Trailer)
		for _, v := range resp.Header.Values("Trailer") {
			if strings.Contains(strings.ToLower(strings.ReplaceAll(v, "_", "-")), "insights-dimensions") {
				t.Errorf("direct=%v: announced as a trailer: %q", direct, v)
			}
		}
		if resp.Trailer.Get("X-Ok") != "kept" || resp.Trailer.Get("X-Unannounced") != "kept" {
			t.Errorf("direct=%v: the app's other trailers were lost: %v", direct, resp.Trailer)
		}
	}
}
