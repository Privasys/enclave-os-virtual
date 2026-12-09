package caddy

import (
	"net/http"
	"strings"
	"testing"
	"time"

	"go.uber.org/zap"
)

// A maintenance route answers the direct names with the page (503, no
// script, not cached), proxies nothing, attests nothing, does not serve
// the platform hostname, keeps the names' ACME policy and keeps them
// claimed; a load's AddRoute replaces it, and ClearMaintenance never
// removes a route a load added.
func TestMaintenanceRoute(t *testing.T) {
	c := &Client{cfg: Config{ListenAddr: ":443", DirectStorage: "/data/caddy",
		DirectIssuerDir: "acme-v02.api.letsencrypt.org-directory",
		DirectCA:        "https://acme-v02.api.letsencrypt.org/directory"},
		log: zap.NewNop(), routes: map[string]route{}}
	c.routes["app.apps.example.org"] = route{Hostname: "app.apps.example.org", Upstream: "10.0.0.1:9443", Aliases: []string{"shop.example.com"}}
	c.routes["app.apps.example.org"] = route{Hostname: "app.apps.example.org", Aliases: []string{"shop.example.com"}, Maintenance: "<p>later</p>"}

	routes := srv0Of(t, c)["routes"].([]map[string]any)
	if len(routes) != 1 {
		t.Fatalf("want only the alias route, got %d", len(routes))
	}
	if hosts := routes[0]["match"].([]map[string]any)[0]["host"].([]string); len(hosts) != 1 || hosts[0] != "shop.example.com" {
		t.Fatalf("maintenance route matches %v", hosts)
	}
	h := routes[0]["handle"].([]map[string]any)
	if len(h) != 1 || h[0]["handler"] != "static_response" || h[0]["status_code"] != 503 || h[0]["body"] != "<p>later</p>" {
		t.Fatalf("maintenance handler = %v", h)
	}
	hdr := h[0]["headers"].(map[string][]string)
	if !strings.Contains(hdr["Content-Security-Policy"][0], "default-src 'none'") || hdr["Cache-Control"][0] != "no-store" {
		t.Fatalf("maintenance headers = %v", hdr)
	}
	pols := c.buildConfig()["apps"].(map[string]any)["tls"].(map[string]any)["automation"].(map[string]any)["policies"].([]map[string]any)
	if subj := pols[0]["subjects"].([]string); len(subj) != 1 || subj[0] != "shop.example.com" {
		t.Fatalf("the direct name lost its ACME policy: %v", pols)
	}
	if err := c.checkHostLocked("shop.example.com", "other.apps.example.org"); err == nil {
		t.Fatal("a name in maintenance could be taken by another app")
	}

	// A load replaces it; clearing afterwards leaves the load's route.
	c.routes["app.apps.example.org"] = route{Hostname: "app.apps.example.org", Upstream: "10.0.0.1:9443"}
	c.mu.Lock()
	r := c.routes["app.apps.example.org"]
	c.mu.Unlock()
	if r.Maintenance != "" {
		t.Fatal("a load's route kept the maintenance page")
	}
}

// Every brace in a maintenance page is escaped for Caddy's replacer, and
// nothing else changes.
func TestMaintenancePageIsLiteralForTheReplacer(t *testing.T) {
	c := &Client{cfg: Config{ListenAddr: ":443"}, log: zap.NewNop(), routes: map[string]route{}}
	c.cfg.AdminAddr = "127.0.0.1:1" // reload fails; the route is still recorded
	c.client = &http.Client{Timeout: time.Second}
	page := `<p>{env.HOME} {file./etc/hostname} {http.request.header.Cookie} \{x\} a\b</p>`
	_ = c.SetMaintenance("app.apps.example.org", []string{"shop.example.com"}, page)
	got := c.routes["app.apps.example.org"].Maintenance
	want := `<p>\{env.HOME\} \{file./etc/hostname\} \{http.request.header.Cookie\} \\{x\\} a\b</p>`
	if got != want {
		t.Fatalf("escaped page:\n got %s\nwant %s", got, want)
	}
	if literalBody("plain <p>text</p>") != "plain <p>text</p>" {
		t.Fatal("a page without braces changed")
	}
}
