package caddy

import (
	"io"
	"net"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"

	"go.uber.org/zap"
)

// fakeCaddy keeps the configuration it accepted over a stop and a start, as
// Caddy does with --resume.
type fakeCaddy struct {
	t      *testing.T
	addr   string
	srv    *http.Server
	mu     sync.Mutex
	config string
	forced int
	refuse bool
}

func (f *fakeCaddy) start() {
	f.t.Helper()
	addr := f.addr
	if addr == "" {
		addr = "127.0.0.1:0"
	}
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		f.t.Fatal(err)
	}
	f.addr = ln.Addr().String()
	srv := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		f.mu.Lock()
		defer f.mu.Unlock()
		if f.refuse {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		f.config = string(body)
		if r.Header.Get("Cache-Control") == "must-revalidate" {
			f.forced++
		}
	})}
	f.srv = srv
	go func() { _ = srv.Serve(ln) }()
}

func (f *fakeCaddy) stop() { _ = f.srv.Close() }

func (f *fakeCaddy) serves(host string) bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	return strings.Contains(f.config, host)
}

func newFakeCaddy(t *testing.T) (*fakeCaddy, *Client) {
	t.Helper()
	f := &fakeCaddy{t: t}
	f.start()
	c := NewClient(Config{AdminAddr: f.addr}, zap.NewNop())
	c.waits = pushWaits{ready: 100 * time.Millisecond, again: 20 * time.Millisecond, rejected: 20 * time.Millisecond}
	t.Cleanup(func() {
		eventually(t, "the background push ends", func() bool {
			c.mu.Lock()
			defer c.mu.Unlock()
			return !c.retrying
		})
		f.stop()
	})
	return f, c
}

func eventually(t *testing.T, what string, ok func() bool) {
	t.Helper()
	for end := time.Now().Add(10 * time.Second); !ok(); time.Sleep(5 * time.Millisecond) {
		if time.Now().After(end) {
			t.Fatalf("not reached: %s", what)
		}
	}
}

// An app is unloaded while Caddy is down. Caddy comes back with the
// configuration it had, the app's route included: the route goes with no
// other change made. Its port may be another app's by then.
func TestARouteRemovedWhileCaddyIsDownDoesNotComeBack(t *testing.T) {
	f, c := newFakeCaddy(t)
	for host, port := range map[string]string{"gone.example": "1", "stays.example": "2"} {
		if err := c.AddRoute(host, "localhost:"+port, false); err != nil {
			t.Fatal(err)
		}
	}
	f.stop()
	if err := c.RemoveRoute("gone.example"); err == nil {
		t.Fatal("a push that reached nobody is reported as done")
	}
	if !f.serves("gone.example") {
		t.Fatal("the test's Caddy lost its configuration")
	}
	f.start()
	eventually(t, "the removed route is gone", func() bool { return !f.serves("gone.example") })
	if !f.serves("stays.example") {
		t.Fatal("the other route went too")
	}
}

// Between two tries the client is free, and a refused configuration is sent
// again too.
func TestARefusedConfigurationIsSentAgain(t *testing.T) {
	f, c := newFakeCaddy(t)
	f.mu.Lock()
	f.refuse = true
	f.mu.Unlock()
	if err := c.AddRoute("a.example", "localhost:1", false); err == nil {
		t.Fatal("a refused configuration is reported as applied")
	}
	if n := c.RouteCount(); n != 1 {
		t.Fatalf("%d routes", n)
	}
	f.mu.Lock()
	f.refuse = false
	f.mu.Unlock()
	eventually(t, "the route is there", func() bool { return f.serves("a.example") })
}

// A forced push that failed stays forced, in the background and when a
// caller's unforced push comes first: Caddy would skip an unchanged
// configuration and keep the old CA.
func TestAFailedForcedPushStaysForced(t *testing.T) {
	for name, next := range map[string]func(*Client) error{
		"background":    func(*Client) error { return nil },
		"unforced push": (*Client).Reload,
	} {
		t.Run(name, func(t *testing.T) {
			f, c := newFakeCaddy(t)
			f.stop()
			if name != "background" {
				c.waits.again = time.Second
			}
			if err := c.ReloadForce(); err == nil {
				t.Fatal("a push that reached nobody is reported as done")
			}
			f.start()
			if err := next(c); err != nil {
				t.Fatal(err)
			}
			eventually(t, "a forced push", func() bool {
				f.mu.Lock()
				defer f.mu.Unlock()
				return f.forced == 1
			})
			if err := c.Reload(); err != nil {
				t.Fatal(err)
			}
			f.mu.Lock()
			defer f.mu.Unlock()
			if f.forced != 1 {
				t.Fatal("an ordinary push after it is forced too")
			}
		})
	}
}
