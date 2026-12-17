package manager

import (
	"net/http"
	"net/http/httptest"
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
