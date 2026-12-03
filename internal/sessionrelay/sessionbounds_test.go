// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0.

package sessionrelay

import (
	"bytes"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"github.com/coder/websocket"
)

// An app's redirect is its answer: followed, it would carry the user's
// identity to a host the app chose, past that host's gates.
func TestMuxStreamDoesNotFollowARedirect(t *testing.T) {
	other := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		t.Errorf("the other app was reached with %v", r.Header)
	}))
	t.Cleanup(other.Close)
	app := httptest.NewServer(http.RedirectHandler(other.URL+"/x", http.StatusFound))
	t.Cleanup(app.Close)

	m := NewManager()
	sess, _ := testSession(t, m, "user-1")
	c := dialMux(t, startRelay(t, m, strings.TrimPrefix(app.URL, "http://")))
	c.write(muxTypeOpen, sess.ID, 1, c.openPayload("example.com", "/live", newStreamSealer(sess, "/live", 1).seal([]byte("open"), 0)))
	typ, _, _, payload := c.read()
	if code, _ := parseMuxClose(payload); typ != muxTypeClose || code != websocket.StatusBadGateway {
		t.Fatalf("frame type %d, close %d", typ, code)
	}
}

// A stream id stays used while anything still holds its session, evicted or
// not: opened twice, it would repeat its keys and nonces.
func TestStreamIDStaysUsedAfterEviction(t *testing.T) {
	m := NewManager()
	sess, _ := testSession(t, m, "user-1")
	relay := startRelay(t, m, startEchoApp(t))
	open := func() (byte, websocket.StatusCode) {
		c := dialMux(t, relay)
		c.write(muxTypeOpen, sess.ID, 1, c.openPayload("example.com", "/live", newStreamSealer(sess, "/live", 1).seal([]byte("open"), 0)))
		typ, _, _, payload := c.read()
		code, _ := parseMuxClose(payload)
		return typ, code
	}
	if typ, _ := open(); typ != muxTypeData {
		t.Fatal("the stream did not open")
	}
	// An open that looked the session up just before its eviction goes on
	// with the same Session.
	m.mu.Lock()
	m.evictLocked(sess.ID)
	m.sessions[sess.ID] = sess
	m.mu.Unlock()
	if typ, code := open(); typ != muxTypeClose || code != websocket.StatusPolicyViolation {
		t.Fatalf("the stream id was used again: frame type %d, close %d", typ, code)
	}
}

// Parallel requests on one session, for the race detector.
func TestParallelRequestsOnOneSession(t *testing.T) {
	m := NewManager()
	sess, seal := testSession(t, m, "")
	h := m.Middleware(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	var wg sync.WaitGroup
	for w := range uint64(8) {
		wg.Go(func() {
			for i := range uint64(200) {
				r := httptest.NewRequest(http.MethodPost, "/a", bytes.NewReader(seal(http.MethodPost, "/a", nil, i*8+w)))
				r.Header.Set("Content-Type", sealedContentType)
				r.Header.Set("Authorization", authScheme+" "+sess.ID)
				h.ServeHTTP(httptest.NewRecorder(), r)
			}
		})
	}
	wg.Wait()
}
