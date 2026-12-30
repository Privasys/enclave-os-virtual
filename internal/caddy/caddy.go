// Package caddy provides a client for the Caddy admin API, used to
// dynamically add and remove reverse-proxy routes with RA-TLS termination
// for containers managed by Enclave OS (Virtual).
//
// Architecture:
//
//	Client (RA-TLS) → Caddy (:443) → Container (localhost:PORT)
//	Operator (RA-TLS) → Caddy (:443) → Manager API (localhost:PORT)
//
// Caddy is the sole TLS terminator. Its RA-TLS module (caddy/ratls/)
// generates certificates with hardware attestation evidence (TDX/SGX
// quotes) and per-hostname OID extensions loaded from the extensions
// directory.
//
// This client manages Caddy's JSON config via the admin API:
//   - POST /load with the full config after every route change
//   - Routes are maintained in memory and serialised on each update
package caddy

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"sort"
	"strings"
	"sync"
	"time"

	"go.uber.org/zap"
)

// ratlsALPN is the ALPN an RA-TLS-aware client advertises. Ingress mutual auth
// is keyed on it so `client_authentication: require` applies only to attested
// app-to-app callers (which the platform gateway SPLICES through at L4) and not
// to browsers (which the gateway TERMINATES and re-dials inward without a
// client certificate). Must match ratls.RATLSALPN in caddy/ratls — a separate
// build-time module, not a Go dependency of the manager (see go.mod).
const ratlsALPN = "privasys-ratls/1"

// Config holds the static Caddy configuration that does not change
// between route additions/removals.
type Config struct {
	// AdminAddr is the Caddy admin API address.
	// Defaults to "localhost:2019".  Use "unix//path/to/socket" for
	// Unix domain sockets.
	AdminAddr string

	// ListenAddr is the external HTTPS listen address (e.g. ":443").
	ListenAddr string

	// Backend is the TEE attestation backend ("tdx" or "sev-snp").
	Backend string

	// CACertPath is the intermediary CA certificate for RA-TLS.
	CACertPath string

	// CAKeyPath is the intermediary CA private key.
	CAKeyPath string

	// ExtensionsDir is the directory where the manager writes per-hostname
	// OID extension files (<hostname>.json).
	ExtensionsDir string

	// DefaultName is the manager's own hostname (one the manager writes the
	// platform extensions for). The ra_tls getter serves its leaf to every
	// handshake whose SNI names nothing this host serves (an unknown name,
	// an IP literal, or none), so no leaf ever names a client-chosen host.
	DefaultName string

	// DirectStorage is the storage root shared with the manager's ACME
	// client for direct-domain certificates; empty disables direct domains.
	// DirectIssuerDir is the CA's directory under certificates/ in it, and
	// DirectCA the ACME directory URL: Caddy needs an issuer of the same CA
	// on direct names to find the acme-tls/1 challenge the manager stored.
	DirectStorage   string
	DirectIssuerDir string
	DirectCA        string

	// ProxyProtocolFrom lists the addresses (CIDR or bare IP) of the
	// platform gateways. When set, a PROXY protocol v2 header is read on
	// connections from them (the client address of a direct splice);
	// connections from anywhere else, and gateway connections without a
	// header, are served exactly as before. Empty: no wrapper at all.
	ProxyProtocolFrom []string
}

// route is an internal representation of a Caddy reverse-proxy route.
type route struct {
	Hostname string
	Upstream string // "localhost:PORT"

	// MutualAuth enables ingress mutual RA-TLS for this hostname: Caddy is
	// configured to require a client certificate (connection policy
	// client_authentication mode "require", permissive chain) and the
	// privasys_peer_headers handler is inserted ahead of the reverse proxy to
	// scrub spoofed X-Privasys-Peer-* headers and republish the verified client
	// leaf + channel binder for the manager to verify. Off by default; every
	// non-mutual host keeps the server-auth-only catch-all policy.
	MutualAuth bool

	// Aliases are direct adopter hostnames served by this same route: the
	// platform gateway splices them to this enclave, and Caddy rewrites the
	// Host to Hostname so the manager applies the app's own rules. The
	// certificate is chosen by the ra_tls getter (caddy/ratls/direct.go).
	Aliases []string

	// Maintenance, when set, is the page the direct aliases answer with
	// (503) while the app is unloaded on this host: the route then proxies
	// nothing, the platform hostname is not served (the gateway answers for
	// it), and the aliases stay claimed so no other app takes them.
	Maintenance string
}

// Client manages Caddy routes via the admin API.
type Client struct {
	cfg    Config
	log    *zap.Logger
	client *http.Client

	mu       sync.Mutex
	routes   map[string]route // hostname → route
	fallback string           // catch-all upstream ("" = no fallback); see SetFallback

	// unapplied: the last push failed, so Caddy may serve an older
	// configuration. unappliedForce: a failed push was a forced one.
	// retrying: keepPushing runs.
	unapplied, unappliedForce, retrying bool
	waits                               pushWaits
}

// pushWaits are the times of a push. Tests shorten them.
type pushWaits struct {
	// ready is how long a caller's push waits for the admin API.
	ready time.Duration
	// again is the wait before a failed push is tried again in the
	// background, and rejected the wait after Caddy answered and refused the
	// configuration: each try makes it build everything again.
	again, rejected time.Duration
}

// NewClient creates a new Caddy admin API client.
func NewClient(cfg Config, log *zap.Logger) *Client {
	if cfg.AdminAddr == "" {
		cfg.AdminAddr = "localhost:2019"
	}
	if cfg.ListenAddr == "" {
		cfg.ListenAddr = ":443"
	}

	httpClient := &http.Client{}

	// Support Unix domain sockets.
	if len(cfg.AdminAddr) > 5 && cfg.AdminAddr[:5] == "unix/" {
		socketPath := cfg.AdminAddr[4:] // strip "unix"
		httpClient.Transport = &http.Transport{
			DialContext: func(_ context.Context, _, _ string) (net.Conn, error) {
				return net.Dial("unix", socketPath)
			},
		}
	}

	return &Client{
		cfg:    cfg,
		log:    log.Named("caddy"),
		client: httpClient,
		routes: make(map[string]route),
		waits:  pushWaits{ready: 30 * time.Second, again: time.Second, rejected: 30 * time.Second},
	}
}

// AddRoute registers a reverse-proxy route for the given hostname,
// forwarding traffic to the upstream address (e.g. "localhost:8000").
// The route is protected by RA-TLS via the ra_tls issuer. When mutualAuth is
// true the route additionally requires and exposes a client certificate for
// ingress mutual RA-TLS (see route.MutualAuth).
func (c *Client) AddRoute(hostname, upstream string, mutualAuth bool) error {
	c.mu.Lock()
	defer c.mu.Unlock()

	if err := c.checkHostLocked(hostname, hostname); err != nil {
		return err
	}

	c.routes[hostname] = route{
		Hostname:   hostname,
		Upstream:   upstream,
		MutualAuth: mutualAuth,
		Aliases:    c.routes[hostname].Aliases, // set separately (SetAliases)
	}

	c.log.Info("adding Caddy route",
		zap.String("hostname", hostname),
		zap.String("upstream", upstream),
		zap.Bool("mutual_auth", mutualAuth))

	return c.reload(false)
}

// RemoveRoute removes the reverse-proxy route for the given hostname.
func (c *Client) RemoveRoute(hostname string) error {
	c.mu.Lock()
	defer c.mu.Unlock()

	if _, ok := c.routes[hostname]; !ok {
		return fmt.Errorf("caddy: no route for hostname %q", hostname)
	}

	delete(c.routes, hostname)

	c.log.Info("removing Caddy route",
		zap.String("hostname", hostname))

	return c.reload(false)
}

// SetMaintenance replaces the route of hostname with a maintenance route:
// its direct aliases answer 503 with page, and nothing is proxied. A
// later AddRoute for hostname replaces it.
func (c *Client) SetMaintenance(hostname string, aliases []string, page string) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if len(aliases) == 0 || page == "" {
		return fmt.Errorf("caddy: a maintenance route needs aliases and a page")
	}
	for _, a := range aliases {
		if err := c.checkHostLocked(a, hostname); err != nil {
			return err
		}
	}
	r := route{Hostname: hostname, Aliases: append([]string(nil), aliases...), Maintenance: literalBody(page)}
	sort.Strings(r.Aliases)
	c.routes[hostname] = r
	c.log.Info("direct aliases in maintenance", zap.String("hostname", hostname), zap.Strings("aliases", r.Aliases))
	return c.reload(false)
}

// literalBody makes text safe as a Caddy response body, which Caddy runs
// through its placeholder replacer on every request: {env.*}, {file.*} and
// the request's own values would otherwise be expanded into the answer. Every
// brace is escaped (Caddy's replacer turns \{ and \} back into { and } and
// treats nothing else as an escape), so the body reaches the client byte for
// byte. Any text the runtime did not write itself goes through this before it
// enters a Caddy config.
func literalBody(s string) string {
	if !strings.ContainsAny(s, "{}") {
		return s
	}
	var b strings.Builder
	b.Grow(len(s) + 16)
	for i := 0; i < len(s); i++ {
		if s[i] == '{' || s[i] == '}' {
			b.WriteByte('\\')
		}
		b.WriteByte(s[i])
	}
	return b.String()
}

// ClearMaintenance removes hostname's route if it is still a maintenance
// route; a route a new load added is left alone.
func (c *Client) ClearMaintenance(hostname string) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if r, ok := c.routes[hostname]; !ok || r.Maintenance == "" {
		return nil
	}
	delete(c.routes, hostname)
	c.log.Info("maintenance route removed", zap.String("hostname", hostname))
	return c.reload(false)
}

// maintenanceHeaders are the headers of every maintenance answer: no
// script, nothing cached, a retry hint.
var maintenanceHeaders = map[string][]string{
	"Content-Type":            {"text/html; charset=utf-8"},
	"Cache-Control":           {"no-store"},
	"Retry-After":             {"30"},
	"Content-Security-Policy": {"default-src 'none'; style-src 'unsafe-inline'; img-src data:; base-uri 'none'; form-action 'none'; frame-ancestors 'none'"},
	"X-Content-Type-Options":  {"nosniff"},
	"Referrer-Policy":         {"no-referrer"},
}

// SetProxyProtocolFrom replaces the addresses whose PROXY protocol v2 header
// is honoured and reloads Caddy. It returns the normalised list in effect;
// an empty list removes the wrapper.
func (c *Client) SetProxyProtocolFrom(from []string) ([]string, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	norm := proxyProtocolCIDRs(from)
	c.cfg.ProxyProtocolFrom = norm
	c.log.Info("setting proxy protocol sources", zap.Strings("from", norm))
	return norm, c.reload(false)
}

// ProxyProtocolFrom returns the addresses currently trusted for the header.
func (c *Client) ProxyProtocolFrom() []string {
	c.mu.Lock()
	defer c.mu.Unlock()
	return append([]string(nil), proxyProtocolCIDRs(c.cfg.ProxyProtocolFrom)...)
}

// SetAliases sets the direct adopter hostnames served by the route of
// hostname. Nil removes them.
func (c *Client) SetAliases(hostname string, aliases []string) error {
	c.mu.Lock()
	defer c.mu.Unlock()

	r, ok := c.routes[hostname]
	if !ok {
		return fmt.Errorf("caddy: no route for hostname %q", hostname)
	}
	seen := make(map[string]bool, len(aliases))
	for _, a := range aliases {
		key := strings.ToLower(a)
		if seen[key] || strings.EqualFold(a, hostname) {
			return fmt.Errorf("caddy: host %q named twice on route %q", a, hostname)
		}
		seen[key] = true
		if err := c.checkHostLocked(a, hostname); err != nil {
			return err
		}
	}
	r.Aliases = append([]string(nil), aliases...)
	sort.Strings(r.Aliases)
	c.routes[hostname] = r

	c.log.Info("setting direct aliases",
		zap.String("hostname", hostname),
		zap.Strings("aliases", r.Aliases))

	return c.reload(false)
}

// checkHostLocked refuses a host the generated config must never carry: a
// pattern (Caddy would match it ahead of other routes, which sort after
// '*'), or a name another route already serves as its hostname or an alias.
// owner is the route the host is for. Every route and alias goes through
// it, so buildConfig never emits the same host twice.
//
// Must be called with c.mu held.
func (c *Client) checkHostLocked(host, owner string) error {
	if host == "" || strings.ContainsAny(host, "*{}/ ") {
		return fmt.Errorf("caddy: host %q is not one concrete hostname", host)
	}
	for h, r := range c.routes {
		if h == owner {
			continue // the owner's own route and aliases are being set
		}
		if strings.EqualFold(h, host) {
			return fmt.Errorf("caddy: host %q is already the route of %q", host, h)
		}
		for _, a := range r.Aliases {
			if strings.EqualFold(a, host) {
				return fmt.Errorf("caddy: host %q is already an alias of %q", host, h)
			}
		}
	}
	return nil
}

// RouteCount returns the number of active routes.
func (c *Client) RouteCount() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return len(c.routes)
}

// SetFallback registers a catch-all reverse-proxy upstream emitted as the
// LAST route in the generated Caddy config (no host matcher). It lets the
// management API answer for any TLS SNI value, which the platform relies on
// now that the legacy `enclaves.host` SNI is gone — mgmt-service connects
// to the enclave by IP and sends an arbitrary SNI; the RA-TLS issuer mints a
// fresh cert for whatever SNI it sees, and this fallback ensures the request
// is then routed to the management mux.
//
// Pass an empty string to clear the fallback.
func (c *Client) SetFallback(upstream string) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.fallback = upstream
	c.log.Info("setting Caddy fallback upstream",
		zap.String("upstream", upstream))
	return c.reload(false)
}

// Reload pushes the current Caddy config. Caddy SKIPS the reload when the
// posted config is byte-identical to the running one, so this is only enough
// when the caller actually changed the config (a route add/remove).
func (c *Client) Reload() error {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.reload(false)
}

// ReloadForce pushes the config and makes Caddy apply it even when it is
// unchanged, by sending the documented "Cache-Control: must-revalidate".
//
// Needed only when state OUTSIDE the Caddy JSON changed that the RA-TLS module
// reads at provisioning: the CA cert/key (ReloadCA). The per-host extensions
// files need no reload: the module re-mints a cached leaf once its name's file
// is a new one. A reload stops the old server, which closes every connection
// that has been open over 5 s without sending a request (net/http Shutdown),
// so it is kept to the rare changes that need it.
func (c *Client) ReloadForce() error {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.reload(true)
}

// ---------------------------------------------------------------------------
// Caddy JSON config generation
// ---------------------------------------------------------------------------

// reload posts the full Caddy config to the admin API.  Must be called
// with c.mu held.
//
// Transport errors (admin endpoint not yet listening on :2019) are
// retried for a bounded window: caddy.service and manager.service start
// concurrently, and the systemd "started" state does not guarantee the
// admin socket is already bound. Without this, the manager's first route
// registration at boot loses the race and returns a fatal error, killing
// the manager (it self-heals on the systemd restart, but with a multi-
// second gap that flakes e2e runs and drops runtime-status pushes). A
// non-200 response is a real config error and is returned immediately.
//
// A push that failed is reported to the caller and is not forgotten: a
// restarted Caddy resumes its last saved configuration, which can hold the
// route of an app that is gone. keepPushing sends the current configuration
// until Caddy accepts it.
func (c *Client) reload(force bool) error {
	// A zero-value Client has no HTTP client; refuse rather than panic, so a
	// mis-wired caller degrades to "config not pushed" instead of taking the
	// manager down.
	if c == nil || c.client == nil {
		return fmt.Errorf("caddy: client is not initialised (use NewClient)")
	}
	// A forced push that failed is still owed: an unforced one could be
	// skipped as unchanged.
	force = force || c.unappliedForce
	err := c.push(context.Background(), force, c.waits.ready)
	c.unapplied, c.unappliedForce = err != nil, err != nil && force
	if c.unapplied && !c.retrying {
		c.retrying = true
		go c.keepPushing()
	}
	return err
}

// errRejected: Caddy answered and did not take the configuration.
var errRejected = errors.New("caddy: configuration refused")

// keepPushing sends the current configuration until Caddy accepts it, from
// here or from a caller's own push. c.mu is held for one try at a time, never
// between two: the order of pushes stays the order of changes.
func (c *Client) keepPushing() {
	wait := c.waits.again
	for attempt := 1; ; attempt++ {
		time.Sleep(wait)
		done, err := c.pushAgain()
		if done {
			return
		}
		wait = c.waits.again
		rejected := errors.Is(err, errRejected)
		if rejected {
			wait = c.waits.rejected
		}
		if attempt == 1 || attempt%60 == 0 || rejected {
			c.log.Error("Caddy may serve an older configuration: it has not taken the current one, trying again",
				zap.Int("attempt", attempt), zap.Error(err))
		}
	}
}

// pushAgain is one try of keepPushing.
func (c *Client) pushAgain() (done bool, err error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.unapplied {
		ctx, cancel := context.WithTimeout(context.Background(), c.waits.ready)
		defer cancel()
		if err := c.push(ctx, c.unappliedForce, 0); err != nil {
			return false, err
		}
		c.unapplied, c.unappliedForce = false, false
		c.log.Info("Caddy has the current configuration again")
	}
	c.retrying = false
	return true, nil
}

// push posts the current configuration, and tries again for up to window
// while the admin API cannot be reached. Must be called with c.mu held.
func (c *Client) push(ctx context.Context, force bool, window time.Duration) error {
	cfg := c.buildConfig()

	body, err := json.Marshal(cfg)
	if err != nil {
		return fmt.Errorf("caddy: failed to marshal config: %w", err)
	}

	url := c.adminURL("/load")

	const retryInterval = 500 * time.Millisecond
	deadline := time.Now().Add(window)

	for attempt := 1; ; attempt++ {
		req, rerr := http.NewRequestWithContext(ctx, http.MethodPost, url, bytes.NewReader(body))
		if rerr != nil {
			return fmt.Errorf("caddy: build /load request: %w", rerr)
		}
		req.Header.Set("Content-Type", "application/json")
		if force {
			// Caddy skips a /load whose body matches the running config
			// unless this header is present.
			req.Header.Set("Cache-Control", "must-revalidate")
		}
		resp, err := c.client.Do(req)
		if err != nil {
			// A transport error means the admin endpoint isn't reachable
			// yet (boot ordering race, or Caddy mid-restart). Retry until
			// the deadline before treating it as fatal.
			if time.Now().Before(deadline) {
				c.log.Debug("Caddy admin not ready, retrying /load",
					zap.Int("attempt", attempt),
					zap.Error(err))
				time.Sleep(retryInterval)
				continue
			}
			return fmt.Errorf("caddy: failed to POST /load after %s: %w", window, err)
		}

		if resp.StatusCode != http.StatusOK {
			respBody, _ := io.ReadAll(resp.Body)
			resp.Body.Close()
			return fmt.Errorf("%w: /load returned %d: %s", errRejected, resp.StatusCode, string(respBody))
		}
		resp.Body.Close()

		c.log.Debug("Caddy config reloaded",
			zap.Int("routes", len(c.routes)),
			zap.Int("attempts", attempt))

		return nil
	}
}

// buildConfig generates the full Caddy JSON config from the current routes.
func (c *Client) buildConfig() map[string]any {
	// Build sorted route list for deterministic output.
	hostnames := make([]string, 0, len(c.routes))
	for h := range c.routes {
		hostnames = append(hostnames, h)
	}
	sort.Strings(hostnames)

	routes := make([]map[string]any, 0, len(c.routes)+1)
	// mutualHosts collects the SNI values that need a client-auth connection
	// policy, built alongside the routes.
	var mutualHosts []string
	// directNames collects every direct adopter name, which gets an ACME
	// issuer policy so Caddy can answer its acme-tls/1 challenge.
	var directNames []string
	for _, h := range hostnames {
		r := c.routes[h]

		// A maintenance route: only the direct aliases, answered here with
		// the page. No privasys_attest (nothing runs to attest) and no
		// proxy. The certificate is still chosen by the ra_tls getter from
		// the names' markers, and the aliases keep their ACME policy so a
		// challenge in flight is still answered.
		if r.Maintenance != "" {
			routes = append(routes, map[string]any{
				"match": []map[string]any{{"host": r.Aliases}},
				"handle": []map[string]any{{
					"handler":     "static_response",
					"status_code": 503,
					"headers":     maintenanceHeaders,
					"body":        r.Maintenance,
					"close":       false,
				}},
			})
			directNames = append(directNames, r.Aliases...)
			continue
		}

		handle := make([]map[string]any, 0, 3)
		// RA-TLS v2 evidence endpoint (POST /__privasys/attest) and the
		// per-connection attestation tag, on every route. The manager verifies
		// client evidence of mutual hosts (peer-evidence).
		handle = append(handle, map[string]any{
			"handler":     "privasys_attest",
			"manager_url": "http://" + r.Upstream,
		})
		// Ingress mutual RA-TLS: scrub spoofed X-Privasys-Peer-* headers and
		// republish the TLS-verified client leaf + channel binder for the
		// manager BEFORE the request is proxied onward.
		if r.MutualAuth {
			handle = append(handle, map[string]any{
				"handler": "privasys_peer_headers",
			})
			mutualHosts = append(mutualHosts, r.Hostname)
		}
		handle = append(handle, map[string]any{
			"handler":   "reverse_proxy",
			"upstreams": []map[string]any{{"dial": r.Upstream}},
			// flush_interval: -1 forces Caddy to flush every upstream write to
			// the client immediately. Caddy auto-detects text/event-stream and
			// does this on its own, but we set it explicitly so any non-SSE
			// streaming response (chunked JSONL, raw bytes from
			// confidential-ai's /v1/completions, etc.) also gets per-write
			// cadence. Removing buffering here is what makes vLLM
			// token-by-token chat actually feel token-by-token in the browser.
			"flush_interval": -1,
			"transport": map[string]any{
				"protocol":                "http",
				"response_header_timeout": "15m",
				"read_timeout":            "15m",
				"write_timeout":           "15m",
			},
		})

		routes = append(routes, map[string]any{
			"match": []map[string]any{
				{"host": []string{r.Hostname}},
			},
			"handle": handle,
		})

		// Direct adopter names: the same handlers, with the Host rewritten to
		// the app's platform hostname on the way to the manager, which keys
		// every per-app rule on it. The original name travels in
		// X-Forwarded-Host. The leg (direct vs RA-TLS) is stamped by
		// privasys_attest from the connection, not from anything here.
		if len(r.Aliases) > 0 {
			aliasHandle := make([]map[string]any, 0, len(handle))
			for _, h := range handle {
				if h["handler"] == "reverse_proxy" {
					rp := make(map[string]any, len(h)+1)
					for k, v := range h {
						rp[k] = v
					}
					rp["headers"] = map[string]any{
						"request": map[string]any{
							"set": map[string]any{
								"Host":             []string{r.Hostname},
								"X-Forwarded-Host": []string{"{http.request.host}"},
							},
						},
					}
					h = rp
				}
				aliasHandle = append(aliasHandle, h)
			}
			routes = append(routes, map[string]any{
				"match": []map[string]any{
					{"host": r.Aliases},
				},
				"handle": aliasHandle,
			})
			directNames = append(directNames, r.Aliases...)
			if r.MutualAuth {
				mutualHosts = append(mutualHosts, r.Aliases...)
			}
		}
	}

	// Catch-all fallback emitted LAST. Caddy evaluates routes in order and
	// stops at the first match; a route with no `match` clause matches
	// everything.
	if c.fallback != "" {
		routes = append(routes, map[string]any{
			"handle": []map[string]any{
				{
					"handler":     "privasys_attest",
					"manager_url": "http://" + c.fallback,
				},
				{
					"handler":        "reverse_proxy",
					"upstreams":      []map[string]any{{"dial": c.fallback}},
					"flush_interval": -1,
					"transport": map[string]any{
						"protocol":                "http",
						"response_header_timeout": "15m",
						"read_timeout":            "15m",
						"write_timeout":           "15m",
					},
				},
			},
		})
	}

	// Build the RA-TLS cert getter config. The cert getter module handles
	// both deterministic and challenge-response attestation, with its own
	// internal cache for non-challenge connections. Using get_certificate
	// exclusively (without issuers) ensures that challenge-response
	// connections bypass certmagic's cert cache and always receive a fresh
	// certificate bound to the client's nonce.
	certGetter := map[string]any{
		"via":          "ra_tls",
		"backend":      c.cfg.Backend,
		"ca_cert_path": c.cfg.CACertPath,
		"ca_key_path":  c.cfg.CAKeyPath,
	}
	if c.cfg.ExtensionsDir != "" {
		certGetter["extensions_dir"] = c.cfg.ExtensionsDir
	}
	if c.cfg.DefaultName != "" {
		certGetter["default_name"] = c.cfg.DefaultName
	}
	if c.cfg.DirectStorage != "" {
		certGetter["direct_storage"] = c.cfg.DirectStorage
		certGetter["direct_issuer_key"] = c.cfg.DirectIssuerDir
	}

	// Connection policies, evaluated in order (first SNI match wins). Each
	// mutual-RA-TLS host gets a policy that requires a client certificate with
	// a permissive chain (mode "require"): the TLS layer forces the
	// CertificateRequest and requires a cert, but does not chain-validate it —
	// caller certs are self-signed and, cross-VM, chain to the caller's own CA,
	// not this VM's. Trust is rooted in the quote (verified by the manager),
	// not the PKI. The empty catch-all policy MUST come last so it matches
	// every other (server-auth-only) SNI, including empty-SNI handshakes.
	connPolicies := make([]map[string]any, 0, len(mutualHosts)+1)
	for _, h := range mutualHosts {
		connPolicies = append(connPolicies, map[string]any{
			// Match the RA-TLS ALPN as well as the SNI. A mutual host may also
			// serve BROWSERS on the same hostname (chat's sealed session talks
			// to confidential-ai on the very host Drive calls for embeddings),
			// and those arrive from the gateway's TERMINATE leg with no client
			// certificate — an SNI-only policy would demand one and break every
			// browser the moment allowed_callers is set. The gateway already
			// splits the two populations on this exact ALPN (splice vs
			// terminate), so keying the policy on it enforces mutual auth for
			// attested app-to-app callers and leaves browser traffic on the
			// server-auth catch-all below.
			// ratlsALPN below must stay in step with ratls.RATLSALPN in
			// caddy/ratls (a separate build-time module, deliberately not a Go
			// dependency of the manager — see go.mod).
			"match": map[string]any{
				"sni":           []string{h},
				"privasys_alpn": []string{ratlsALPN},
			},
			"client_authentication": map[string]any{
				// "request", NOT "require": ask every RA-TLS caller for a
				// certificate, but let the handshake succeed without one.
				//
				// "require" would reject at the TLS layer every attested but
				// certificate-less client: the wallet and the CLI both
				// advertise this ALPN to reach the spliced enclave, and
				// neither can produce a TEE-bound client certificate, so
				// setting allowed_callers would lock their users out.
				//
				// Asking instead defers the decision to the manager, which is
				// the only place with enough context to make it: a caller that
				// PRESENTS a certificate is fully verified (quote,
				// measurements, allowed-callers pin, channel binder) and gets
				// X-Privasys-Peer-*; a caller that presents none proceeds with
				// that namespace scrubbed and faces the app's own
				// authentication. Nothing is weakened — anything gated on an
				// attested peer still fails closed without those headers.
				"mode": "request",
			},
		})
	}
	connPolicies = append(connPolicies, map[string]any{})
	// TLS 1.3 only, on every policy: app hosts, direct domains and the
	// catch-all alike (the platform's decision, 2026-12-08). Its key exchange
	// offers the hybrid post-quantum group, and nothing a supported client
	// uses needs 1.2.
	for _, p := range connPolicies {
		p["protocol_min"] = "tls1.3"
	}

	srv0 := map[string]any{
		"listen": []string{c.cfg.ListenAddr},
		"routes": routes,
		// Disable Caddy's auto-HTTPS machinery: we never want Caddy to derive
		// cert identifiers from route hosts and fall through to ACME / on-demand
		// permission checks. All certs come from the RA-TLS get_certificate
		// module below.
		"automatic_https": map[string]any{
			"disable": true,
		},
		// Connection policies (see connPolicies above). The trailing empty
		// policy matches every ClientHello, including empty-SNI handshakes from
		// Go HTTP clients dialing https://IP:port (Go strips IP-literal SNI per
		// RFC 6066). Without it the http server has no policy to apply when SNI
		// is missing and rejects with TLS alert 80 before invoking the cert
		// getter. Mutual-RA-TLS hosts get an earlier SNI-matched client-auth
		// policy.
		"tls_connection_policies": connPolicies,
	}
	// When any host requires a client certificate, Caddy auto-enables
	// StrictSNIHost (it requires the TLS SNI to equal the HTTP Host on every
	// connection, to stop an SNI/Host client-auth bypass). That would break the
	// management API: mgmt-service reaches the enclave by IP with an arbitrary
	// SNI != Host (the SetFallback path), so every management request would get
	// HTTP 421 once any app is mutual. Disable it explicitly: the ingress
	// mutual-auth boundary is the MANAGER, which verifies the client certificate
	// per HTTP Host (the privasys_peer_headers handler runs on the mutual host's
	// route and the manager rejects a request that reaches a mutual host without
	// a verified cert), so a benign-SNI + restricted-Host bypass still fails
	// closed there — Caddy's strict SNI-host check is not what secures ingress.
	if len(mutualHosts) > 0 {
		srv0["strict_sni_host"] = false
	}
	if allow := proxyProtocolCIDRs(c.cfg.ProxyProtocolFrom); len(allow) > 0 {
		// USE the header from the gateways; IGNORE it from anyone else (a
		// client cannot claim an address), and a connection with no header
		// passes untouched either way: RA-TLS splices, terminate-leg dials
		// and the control plane by IP send none.
		srv0["listener_wrappers"] = []map[string]any{
			{
				"wrapper":         "proxy_protocol",
				"timeout":         "5s",
				"allow":           allow,
				"fallback_policy": "IGNORE",
			},
			{"wrapper": "tls"},
		}
	}

	policies := []map[string]any{}
	if c.cfg.DirectStorage != "" && len(directNames) > 0 {
		sort.Strings(directNames)
		// Direct names: the ra_tls getter still serves every handshake (it
		// returns the publicly trusted certificate or the RA-TLS leaf by
		// ALPN). The issuer is here only so certmagic, which answers
		// acme-tls/1 before any getter runs, looks for the challenge under
		// this CA in the shared storage. The names are deliberately not
		// listed for automation: the manager obtains them, never Caddy.
		policies = append(policies, map[string]any{
			"subjects":        directNames,
			"get_certificate": []map[string]any{certGetter},
			"issuers": []map[string]any{{
				"module": "acme",
				"ca":     c.cfg.DirectCA,
				"challenges": map[string]any{
					"http": map[string]any{"disabled": true},
				},
			}},
		})
	}
	policies = append(policies, map[string]any{
		"get_certificate": []map[string]any{certGetter},
	})

	cfg := map[string]any{
		"apps": map[string]any{
			"http": map[string]any{
				"servers": map[string]any{
					"srv0": srv0,
				},
			},
			"tls": map[string]any{
				"automation": map[string]any{
					"policies": policies,
				},
			},
		},
	}
	if c.cfg.DirectStorage != "" {
		cfg["storage"] = map[string]any{
			"module": "file_system",
			"root":   c.cfg.DirectStorage,
		}
	}
	return cfg
}

// adminURL returns the full URL to the Caddy admin API endpoint.
func (c *Client) adminURL(path string) string {
	if len(c.cfg.AdminAddr) > 5 && c.cfg.AdminAddr[:5] == "unix/" {
		return "http://caddy" + path // host is ignored for Unix sockets
	}
	return "http://" + c.cfg.AdminAddr + path
}

// proxyProtocolCIDRs normalises the gateway list to CIDRs (a bare IP is one
// host), dropping anything unparsable.
func proxyProtocolCIDRs(in []string) []string {
	var out []string
	for _, a := range in {
		a = strings.TrimSpace(a)
		if a == "" {
			continue
		}
		if p, err := netip.ParsePrefix(a); err == nil {
			out = append(out, p.String())
			continue
		}
		if ip, err := netip.ParseAddr(a); err == nil {
			out = append(out, netip.PrefixFrom(ip, ip.BitLen()).String())
		}
	}
	return out
}
