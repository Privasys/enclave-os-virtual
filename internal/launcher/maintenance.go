package launcher

// Maintenance on direct names. While an app is unloaded on this host (a
// redeploy), the platform keeps its names routed here. A platform name is
// answered by the gateway; a direct name is spliced to this enclave, so it
// is answered here: with the app's own stored certificate (the ra_tls getter
// serves it while the name's marker stays) and a 503 maintenance page from
// Caddy, proxying nothing. Nothing in that answer claims the app runs: the
// app's attestation extensions are removed at unload as before.
//
// The page is the app's own (the image file the measured label
// ai.privasys.maintenance-page names, read at load) or the runtime's default,
// which carries the owner's plain-text notice from the load request,
// escaped. The window ends at the container's next load, or after
// maintenanceWindow, whichever is first.

import (
	"html"
	"strings"
	"sync"
	"time"
	"unicode"
	"unicode/utf8"

	"go.uber.org/zap"

	"github.com/Privasys/enclave-os-virtual/internal/extensions"
)

const (
	// MaintenancePageLabel names an HTML file in the image.
	MaintenancePageLabel = "ai.privasys.maintenance-page"
	// maxMaintenancePage bounds that file.
	maxMaintenancePage = 64 << 10
	// maxMaintenanceMessage bounds the owner's notice, in runes.
	maxMaintenanceMessage = 280
	// maintenanceWindow is how long a direct name stays in maintenance
	// without a new load: the control plane keeps the route as long.
	maintenanceWindow = 30 * time.Minute
)

// maintenanceMessage returns the owner's notice if it is acceptable: valid
// UTF-8, at most maxMaintenanceMessage runes, no control or format
// characters except a newline.
func maintenanceMessage(s string) (string, bool) {
	if s == "" {
		return "", true
	}
	if !utf8.ValidString(s) || utf8.RuneCountInString(s) > maxMaintenanceMessage {
		return "", false
	}
	for _, r := range s {
		if r == '\n' {
			continue
		}
		if unicode.IsControl(r) || unicode.Is(unicode.Cf, r) {
			return "", false
		}
	}
	return s, true
}

// labelMaintenancePage accepts the image's page: valid UTF-8, within the
// size bound, not empty.
func labelMaintenancePage(b []byte) (string, bool) {
	if len(b) == 0 || len(b) > maxMaintenancePage || !utf8.Valid(b) {
		return "", false
	}
	return string(b), true
}

// defaultMaintenancePage is the runtime's page, with the owner's notice
// escaped as text (a URL stays text, never a link).
func defaultMaintenancePage(message string) string {
	note := "This service is being updated and will be back in a moment."
	if message != "" {
		note = strings.ReplaceAll(html.EscapeString(message), "\n", "<br>")
	}
	return `<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>Back in a moment</title>
<style>body{font-family:system-ui,-apple-system,"Segoe UI",sans-serif;margin:0;min-height:100vh;display:flex;align-items:center;justify-content:center;background:#f6f7f9;color:#1d2330}
main{max-width:36rem;padding:2rem;text-align:center}h1{font-size:1.4rem;margin:0 0 1rem}p{line-height:1.5;margin:0 0 1rem}small{color:#5b6475}</style>
</head><body><main><h1>Back in a moment</h1><p>` + note + `</p><small>Served by Privasys while the application restarts.</small></main></body></html>
`
}

// maintenanceState is one container's open maintenance window.
type maintenanceState struct {
	hostname string
	domains  []string
	timer    *time.Timer
}

// maintenance holds the per-container pages and open windows.
type maintenance struct {
	mu     sync.Mutex
	pages  map[string]string            // by container: the page to serve at its next unload
	window map[string]*maintenanceState // by container: open windows
}

func (m *maintenance) setPage(container, page string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.pages == nil {
		m.pages = map[string]string{}
	}
	m.pages[container] = page
}

func (m *maintenance) page(container string) string {
	m.mu.Lock()
	defer m.mu.Unlock()
	if p := m.pages[container]; p != "" {
		return p
	}
	return defaultMaintenancePage("")
}

// setMaintenancePage records the page a container serves on its direct
// names at its next unload: the image's labelled file if it is acceptable,
// else the default page with the owner's notice.
func (l *Launcher) setMaintenancePage(name string, labelPage []byte, message string) {
	if p, ok := labelMaintenancePage(labelPage); ok {
		l.maint.setPage(name, p)
		return
	}
	msg, ok := maintenanceMessage(message)
	if !ok {
		l.log.Warn("maintenance notice refused (control or format characters, or too long); the default text is used",
			zap.String("container", name))
	}
	l.maint.setPage(name, defaultMaintenancePage(msg))
}

// openMaintenance puts a container's direct names in maintenance at an
// unload: certificate management stops but the markers stay, Caddy answers
// the names with the page, and the window closes on its own after
// maintenanceWindow. It reports whether it did; on false the caller removes
// the names as before.
//
// Must be called with l.directMu and l.mu held, after the container's spec
// is gone, in place of removeDirect.
func (l *Launcher) openMaintenance(containerName, hostname string) bool {
	if !l.DirectSupported() || l.caddyClient == nil {
		return false
	}
	domains := append([]string(nil), l.directDomains[containerName]...)
	if len(domains) == 0 {
		return false
	}
	page := l.maint.page(containerName)
	delete(l.directDomains, containerName)
	delete(l.directBranches, containerName)
	delete(l.directNextBranches, containerName)
	l.directView.Delete(containerName)
	l.direct.Suspend(containerName)
	// Nothing on these names may claim the app runs: its extensions go.
	for _, d := range domains {
		if l.hostOwnerLocked(d) == "" {
			_ = extensions.Remove(l.cfg.ExtensionsDir, d)
		}
	}
	if err := l.caddyClient.SetMaintenance(hostname, domains, page); err != nil {
		l.log.Warn("direct names not put in maintenance; removed instead",
			zap.String("container", containerName), zap.Error(err))
		l.direct.ReleaseMarkers(domains, hostname)
		_ = l.caddyClient.RemoveRoute(hostname)
		return true
	}
	st := &maintenanceState{hostname: hostname, domains: domains}
	st.timer = time.AfterFunc(maintenanceWindow, func() { l.closeMaintenance(containerName, st) })
	l.maint.mu.Lock()
	if l.maint.window == nil {
		l.maint.window = map[string]*maintenanceState{}
	}
	if old := l.maint.window[containerName]; old != nil {
		old.timer.Stop()
	}
	l.maint.window[containerName] = st
	l.maint.mu.Unlock()
	l.log.Info("direct names in maintenance until the next load",
		zap.String("container", containerName), zap.Strings("domains", domains), zap.Duration("at_most", maintenanceWindow))
	return true
}

// closeMaintenance ends a container's window: the markers and the
// maintenance route go (the certificates stay in storage). A load calls it
// with st nil before it adds the container's route; the timer calls it with
// its own state, and does nothing if a load closed that window already.
func (l *Launcher) closeMaintenance(containerName string, st *maintenanceState) {
	l.maint.mu.Lock()
	defer l.maint.mu.Unlock()
	cur := l.maint.window[containerName]
	if cur == nil || (st != nil && cur != st) {
		return
	}
	delete(l.maint.window, containerName)
	cur.timer.Stop()
	l.direct.ReleaseMarkers(cur.domains, cur.hostname)
	if err := l.caddyClient.ClearMaintenance(cur.hostname); err != nil {
		l.log.Warn("maintenance route not removed", zap.String("hostname", cur.hostname), zap.Error(err))
	}
	reason := "next load"
	if st != nil {
		reason = "window elapsed"
	}
	l.log.Info("maintenance closed", zap.String("container", containerName), zap.String("reason", reason))
}
