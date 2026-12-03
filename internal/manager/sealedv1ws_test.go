//go:build testhooks

package manager

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/coder/websocket"
	"go.uber.org/zap"

	"github.com/Privasys/enclave-os-virtual/internal/edge"
	"github.com/Privasys/enclave-os-virtual/internal/launcher"
	"github.com/Privasys/enclave-os-virtual/pkg/routeauth"
)

// A version 1 WebSocket passes the gates a sealed request passes.
func TestSealedV1WebSocketPassesTheGates(t *testing.T) {
	ids, _ := newIdentityServer(t)
	log := zap.NewNop()
	l := launcher.New(launcher.Config{}, log)
	s := New(Config{}, log, l, ids.verifier)
	s.sessionRelay.SetEncAuthVerifier(acceptVoucher{sub: "p1"})

	seen := make(chan http.Header, 8)
	app := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seen <- r.Header.Clone()
		if ws, err := websocket.Accept(w, r, nil); err == nil {
			ws.Read(r.Context())
			ws.CloseNow()
		}
	}))
	t.Cleanup(app.Close)
	open := launcher.FreezeState{AppID: toolAppHex, RouteAuth: []routeauth.RouteAuth{
		{Tool: "owner", Path: "/owner", Policy: routeauth.PolicyOwner},
		{Tool: "me", Path: "/me", Policy: routeauth.PolicyAuthenticated},
	}}
	paused, waiting := open, open
	paused.BillingFrozen, paused.BillingReason = true, "credits exhausted"
	waiting.ConfigAPI = &launcher.ConfigAPISpec{Method: http.MethodPost, Path: "/configure"}
	for name, st := range map[string]launcher.FreezeState{"open": open, "paused": paused, "waiting": waiting} {
		launcher.RegisterAppForTest(l, name, name+".apps.test", st, nil)
		s.RegisterAppHost(name+".apps.test", strings.TrimPrefix(app.URL, "http://"))
	}
	srv := httptest.NewServer(s.handler())
	t.Cleanup(srv.Close)

	for _, tc := range []struct {
		name, host, path string
		signedIn, opens  bool
	}{
		{"an open route", "open", "/ws?room=1", true, true},
		{"an open route, anonymous", "open", "/ws", false, true},
		{"a route for signed-in people", "open", "/me", true, true},
		{"a route for signed-in people, anonymous", "open", "/me", false, false},
		{"a route for the owner", "open", "/owner", true, false},
		{"a paused app", "paused", "/ws", true, false},
		{"an app that waits for its configuration", "waiting", "/ws", true, false},
	} {
		c := bootstrapClient(t, srv.URL, tc.host+".apps.test", tc.signedIn)
		if got := c.wsV1(tc.path); got != tc.opens {
			t.Errorf("%s: opened %v, want %v", tc.name, got, tc.opens)
		}
		select {
		case h := <-seen:
			sub := ""
			if tc.signedIn {
				sub = "p1"
			}
			if !tc.opens || h.Get(edge.SubHeader) != sub || h.Get(TransportHeader) != TransportSealed {
				t.Errorf("%s: the app got %v", tc.name, h)
			}
		case <-time.After(100 * time.Millisecond):
			if tc.opens {
				t.Errorf("%s: the app was not reached", tc.name)
			}
		}
	}
}
