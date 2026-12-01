package localedge

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
)

// The app behind the edge echoes the headers it received and plants the
// headers an app might send.
func echoApp(t *testing.T) *url.URL {
	t.Helper()
	app := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seen := map[string]string{}
		for k := range r.Header {
			seen[k] = r.Header.Get(k)
		}
		w.Header().Set("Set-Cookie", "sid=1")
		w.Header().Set("Content-Security-Policy", "default-src *")
		w.Header().Set("Content-Type", "application/json")
		if r.URL.Path == "/configure" && r.Header.Get("X-Fail") != "" {
			w.WriteHeader(http.StatusBadRequest)
		}
		_ = json.NewEncoder(w).Encode(seen)
	}))
	t.Cleanup(app.Close)
	u, _ := url.Parse(app.URL)
	return u
}

const manifest = `{
  "configure": {"endpoint": "/configure"},
  "tools": [
    {"name": "admin", "endpoint": "/api/admin", "x-privasys": {"auth": "owner"}},
    {"name": "ops", "endpoint": "/api/ops", "x-privasys": {"auth": "role(ops)"}},
    {"name": "me", "endpoint": "/api/me", "x-privasys": {"auth": "authenticated"}}
  ],
  "surfaces": {
    "static": ["/", "/assets/"],
    "public": [{"method": "POST", "path": "/hooks/demo", "headers": ["X-Demo-Signature"]}],
    "cors": "*",
    "security_headers": {"Content-Security-Policy": "default-src 'self'; frame-ancestors 'none'", "X-Content-Type-Options": "nosniff"}
  }
}`

var owner = &Identity{Sub: "dev-sub", Email: "dev@example.com", Name: "Dév Eloper", Roles: []string{"owner"}}

func newEdge(t *testing.T, m string, id *Identity) *Edge {
	t.Helper()
	e, err := New(Config{Manifest: []byte(m), App: echoApp(t), Identity: id})
	if err != nil {
		t.Fatal(err)
	}
	return e
}

func do(e *Edge, method, path string, hdr map[string]string) (*http.Response, map[string]string) {
	r := httptest.NewRequest(method, "http://localhost:8787"+path, strings.NewReader(""))
	r.RemoteAddr = "127.0.0.1:50000"
	for k, v := range hdr {
		r.Header.Set(k, v)
	}
	rec := httptest.NewRecorder()
	e.ServeHTTP(rec, r)
	res := rec.Result()
	seen := map[string]string{}
	_ = json.NewDecoder(res.Body).Decode(&seen)
	return res, seen
}

func TestStaticIsServedAsOnTheClearLeg(t *testing.T) {
	e := newEdge(t, manifest, owner)
	e.configured.Store(true)
	res, seen := do(e, "GET", "/assets/app.js", map[string]string{
		"Authorization": "Bearer x", "Cookie": "a=b", "X-Privasys-Sub": "spoof", "X-Custom": "1",
	})
	for _, h := range []string{"Authorization", "Cookie", "X-Privasys-Sub", "X-Custom"} {
		if seen[h] != "" {
			t.Errorf("%s reached the app on a static route", h)
		}
	}
	if seen["X-Privasys-Transport"] != "public" {
		t.Errorf("transport = %q, want public", seen["X-Privasys-Transport"])
	}
	if res.Header.Get("Set-Cookie") != "" {
		t.Error("Set-Cookie crossed the clear leg")
	}
	if got := res.Header.Get("Content-Security-Policy"); got != "default-src 'self'; frame-ancestors 'none'" {
		t.Errorf("CSP = %q, want the declared one", got)
	}
	if res.Header.Get("X-Content-Type-Options") != "nosniff" || res.Header.Get("Referrer-Policy") != "same-origin" {
		t.Errorf("runtime headers missing: %v", res.Header)
	}
}

func TestPublicRouteKeepsItsDeclaredHeaderAndOpensCORS(t *testing.T) {
	e := newEdge(t, manifest, owner)
	res, seen := do(e, "POST", "/hooks/demo", map[string]string{"X-Demo-Signature": "s", "Authorization": "Bearer x"})
	if seen["X-Demo-Signature"] != "s" || seen["Authorization"] != "" {
		t.Errorf("public route headers: %v", seen)
	}
	if res.Header.Get("Access-Control-Allow-Origin") != "*" || res.Header.Get("Content-Security-Policy") != "" {
		t.Errorf("public route response headers: %v", res.Header)
	}
	pre, _ := do(e, "OPTIONS", "/hooks/demo", nil)
	if pre.StatusCode != http.StatusNoContent || !strings.Contains(pre.Header.Get("Access-Control-Allow-Headers"), "X-Demo-Signature") {
		t.Errorf("preflight: %d %v", pre.StatusCode, pre.Header)
	}
	up, _ := do(e, "GET", "/", map[string]string{"Upgrade": "websocket", "Connection": "Upgrade"})
	if up.StatusCode != http.StatusForbidden {
		t.Errorf("an upgrade on a clear route got %d", up.StatusCode)
	}
}

func TestPrivateRoutesCarryTheDevelopmentIdentity(t *testing.T) {
	e := newEdge(t, manifest, owner)
	e.configured.Store(true)
	res, seen := do(e, "GET", "/api/data", map[string]string{"X-Privasys-Sub": "spoof", "X-Privasys-Configure-Authorized": "role=owner; sub=spoof"})
	if res.StatusCode != http.StatusOK {
		t.Fatalf("status %d", res.StatusCode)
	}
	if seen["X-Privasys-Sub"] != "dev-sub" || seen["X-Privasys-Email"] != "dev@example.com" || seen["X-Privasys-Name"] != "D%C3%A9v%20Eloper" {
		t.Errorf("identity headers: %v", seen)
	}
	if seen["X-Privasys-Transport"] != "sealed" || seen["X-Privasys-Configure-Authorized"] != "" {
		t.Errorf("private request headers: %v", seen)
	}
	if res.Header.Get("Set-Cookie") == "" {
		t.Error("a private route keeps the app's response headers")
	}

	anon := newEdge(t, manifest, nil)
	anon.configured.Store(true)
	_, seen = do(anon, "GET", "/api/data", map[string]string{"X-Privasys-Sub": "spoof"})
	if seen["X-Privasys-Sub"] != "" {
		t.Errorf("anonymous edge asserted %q", seen["X-Privasys-Sub"])
	}
}

func TestConfigureIsAnsweredAsOnThePlatform(t *testing.T) {
	e := newEdge(t, manifest, owner)
	if res, _ := do(e, "GET", "/api/data", nil); res.StatusCode != http.StatusServiceUnavailable {
		t.Fatalf("before configure: %d, want 503", res.StatusCode)
	}
	if res, _ := do(e, "POST", "/configure", map[string]string{"X-Fail": "1"}); res.StatusCode != http.StatusBadRequest {
		t.Fatalf("failed configure: %d", res.StatusCode)
	}
	if res, _ := do(e, "GET", "/api/data", nil); res.StatusCode != http.StatusServiceUnavailable {
		t.Fatal("a failed configure lifted the freeze")
	}
	res, seen := do(e, "POST", "/Configure.json", nil)
	if res.StatusCode != http.StatusOK || seen["X-Privasys-Configure-Authorized"] != "role=owner; sub=dev-sub" {
		t.Fatalf("configure: %d %v", res.StatusCode, seen)
	}
	if res, _ := do(e, "GET", "/api/data", nil); res.StatusCode != http.StatusOK {
		t.Fatalf("after configure: %d", res.StatusCode)
	}

	stranger := newEdge(t, manifest, &Identity{Sub: "someone"})
	if res, _ := do(stranger, "POST", "/configure", nil); res.StatusCode != http.StatusForbidden {
		t.Errorf("configure without the owner role: %d", res.StatusCode)
	}
	optional := newEdge(t, `{"configure":{"endpoint":"/configure","optional":true}}`, nil)
	if res, _ := do(optional, "GET", "/x", nil); res.StatusCode != http.StatusOK {
		t.Errorf("an optional configure froze the app: %d", res.StatusCode)
	}
}

func TestGuardedRoutes(t *testing.T) {
	cases := []struct {
		id   *Identity
		path string
		want int
	}{
		{owner, "/api/admin", 200},
		{&Identity{Sub: "u"}, "/api/admin", 403},
		{&Identity{Sub: "u", Roles: []string{"ops"}}, "/api/ops", 200},
		{owner, "/api/ops", 403},
		{&Identity{Sub: "u"}, "/api/me", 200},
		{nil, "/api/me", 403},
	}
	for _, c := range cases {
		e := newEdge(t, manifest, c.id)
		e.configured.Store(true)
		res, seen := do(e, "GET", c.path, nil)
		if res.StatusCode != c.want {
			t.Errorf("%v %s: %d, want %d", c.id, c.path, res.StatusCode, c.want)
		}
		if c.path == "/api/admin" && c.want == 200 && seen["X-Privasys-Configure-Authorized"] == "" {
			t.Error("an owner route tells the app who passed")
		}
	}
}

func TestTheEdgeServesThisMachineOnly(t *testing.T) {
	e := newEdge(t, manifest, owner)
	e.configured.Store(true)
	r := httptest.NewRequest("GET", "http://rebound.example/api/data", nil)
	r.RemoteAddr = "127.0.0.1:1"
	rec := httptest.NewRecorder()
	e.ServeHTTP(rec, r)
	if rec.Code != http.StatusMisdirectedRequest {
		t.Errorf("a foreign host name got %d", rec.Code)
	}
	r = httptest.NewRequest("GET", "http://localhost/api/data", nil)
	r.RemoteAddr = "192.0.2.1:1"
	rec = httptest.NewRecorder()
	e.ServeHTTP(rec, r)
	if rec.Code != http.StatusForbidden {
		t.Errorf("a remote client got %d", rec.Code)
	}
	if res, _ := do(e, "POST", "/api/data", map[string]string{"Origin": "https://evil.example"}); res.StatusCode != http.StatusForbidden {
		t.Errorf("a cross-site write got %d", res.StatusCode)
	}
	if res, _ := do(e, "POST", "/api/data", map[string]string{"Origin": "http://localhost:5173"}); res.StatusCode != http.StatusOK {
		t.Errorf("a write from a local dev UI got %d", res.StatusCode)
	}
}

func TestTheManifestIsRefusedWhereTheLauncherRefusesTheImage(t *testing.T) {
	app := echoApp(t)
	for name, m := range map[string]string{
		"configure in the clear": `{"configure":{"endpoint":"/configure"},"surfaces":{"public":[{"method":"POST","path":"/configure"}]}}`,
		"priced in the clear":    `{"tools":[{"name":"p","endpoint":"/api/p","x-privasys":{"price":{"credits":1}}}],"surfaces":{"public":[{"method":"GET","path":"/api/p"}]}}`,
		"guarded in the clear":   `{"tools":[{"name":"a","endpoint":"/admin","x-privasys":{"auth":"owner"}}],"surfaces":{"static":["/admin"]}}`,
		"bad surfaces":           `{"surfaces":{"static":["/api/"]}}`,
		"bad security header":    `{"surfaces":{"static":["/"],"security_headers":{"Set-Cookie":"a=b"}}}`,
		"bad auth":               `{"tools":[{"name":"a","endpoint":"/a","x-privasys":{"auth":"everyone"}}]}`,
	} {
		if _, err := New(Config{Manifest: []byte(m), App: app}); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}
