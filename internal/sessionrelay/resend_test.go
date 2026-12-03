// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0.

package sessionrelay

import (
	"bytes"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// resendRig is one person's old and new session on one relay, whose app counts
// its calls.
type resendRig struct {
	t        *testing.T
	m        *Manager
	clock    time.Time
	calls    atomic.Int32
	old, now *v2Client
}

func newResendRig(t *testing.T) *resendRig {
	g := &resendRig{t: t, m: NewManager(), clock: time.Now()}
	g.m.now = func() time.Time { return g.clock }
	app := func(http.ResponseWriter, *http.Request) { g.calls.Add(1) }
	g.old, g.now = newV2Client(t, g.m, app), newV2Client(t, g.m, app)
	g.old.sess.ExpiresAt, g.now.sess.ExpiresAt = g.clock.Add(g.m.ttl), g.clock.Add(g.m.ttl)
	return g
}

// first seals the first copy, on the old session.
func (g *resendRig) first() *http.Request {
	r, _ := g.old.outer(v2Request{Method: "POST", Target: "/write"})
	return r
}

// resend sends a request on the new session that names the counter ctr of the
// session sid, and returns the sealed status and the relay's code.
func (g *resendRig) resend(sid []byte, ctr uint64) (uint64, string) {
	g.t.Helper()
	r, c := g.now.outer(v2Request{Method: "POST", Target: "/write", Resend: &v2Resend{Session: sid, Ctr: ctr}})
	res := g.now.single(g.now.serve(r), "/write", c)
	return res.Status, refusedCode(res)
}

func (g *resendRig) want(what string, calls int32, status uint64, code string, gotStatus uint64, gotCode string) {
	g.t.Helper()
	if n := g.calls.Load(); n != calls || gotStatus != status || gotCode != code {
		g.t.Errorf("%s: %d %q with %d calls of the app, want %d %q with %d", what, gotStatus, gotCode, n, status, code, calls)
	}
}

// expire lets the old session end. Its record is made by the sweep or by the
// next lookup of the session.
func (g *resendRig) expire() {
	g.clock = g.clock.Add(g.m.ttl + time.Second)
	g.now.sess.ExpiresAt = g.clock.Add(g.m.ttl)
	g.m.mu.Lock()
	g.m.gcLocked()
	g.m.mu.Unlock()
}

func TestResendRunsOneCopy(t *testing.T) {
	// The first copy is held: the resend runs, and the held copy does not.
	g := newResendRig(t)
	held := g.first()
	s, c := g.resend(g.old.sess.Salt, 0)
	g.want("a resend of a held copy", 1, 200, "", s, c)
	expires := g.old.sess.ExpiresAt
	res := g.old.single(g.old.serve(held), "/write", 0)
	g.want("the held copy", 1, 409, "replay", res.Status, refusedCode(res))
	if !g.old.sess.ExpiresAt.Equal(expires) {
		t.Error("the marker extended the old session")
	}

	// The first copy ran and its answer was lost: the resend does not run.
	g = newResendRig(t)
	g.old.serve(g.first())
	s, c = g.resend(g.old.sess.Salt, 0)
	g.want("a resend of a copy that ran", 1, 409, "already-accepted", s, c)

	// Too far back to tell.
	g = newResendRig(t)
	g.old.ctr = 2000
	g.old.serve(g.first())
	s, c = g.resend(g.old.sess.Salt, 2000-windowSize)
	g.want("a counter below the window", 1, 409, "resend-unknown", s, c)

	// A restart: the old session is unknown.
	g = newResendRig(t)
	s, c = g.resend(bytes.Repeat([]byte{9}, sessionIDLen), 0)
	g.want("an unknown session", 1, 200, "", s, c)

	// A resend is a request: sent twice, it runs once.
	g = newResendRig(t)
	r, ctr := g.now.outer(v2Request{Method: "POST", Target: "/write", Resend: &v2Resend{Session: g.old.sess.Salt}})
	body, _ := io.ReadAll(r.Body)
	for i, want := range []string{"", "replay"} {
		r.Body = io.NopCloser(bytes.NewReader(body))
		if res := g.now.single(g.now.serve(r), "/write", ctr); refusedCode(res) != want || g.calls.Load() != 1 {
			t.Errorf("copy %d of a resend: %+v, %d calls", i, res, g.calls.Load())
		}
	}
}

func TestResendNamesOnlyTheCallersOwnSession(t *testing.T) {
	for name, change := range map[string]func(g *resendRig) []byte{
		"another person's": func(g *resendRig) []byte { g.old.sess.Sub = "user-2"; return g.old.sess.Salt },
		"an anonymous one": func(g *resendRig) []byte { g.old.sess.Sub = ""; return g.old.sess.Salt },
		"another app's":    func(g *resendRig) []byte { g.old.sess.Host = "other.example"; return g.old.sess.Salt },
		"the new session":  func(g *resendRig) []byte { return g.now.sess.Salt },
		"an expired one of another person": func(g *resendRig) []byte {
			g.old.serve(g.first())
			g.calls.Store(0)
			g.old.sess.Sub = "user-2"
			g.expire()
			return g.old.sess.Salt
		},
	} {
		g := newResendRig(t)
		sid := change(g)
		before := g.old.sess.window
		s, c := g.resend(sid, 5)
		g.want(name, 0, 400, "invalid", s, c)
		if g.old.sess.window != before || before != nil && before.next > 5 {
			t.Errorf("%s: the marker touched the session it named", name)
		}
	}
}

func TestResendAfterTheOldSessionExpired(t *testing.T) {
	g := newResendRig(t)
	g.old.serve(g.first()) // counter 0 ran
	held := g.first()      // counter 1 is held
	g.expire()
	if g.m.sessions[g.old.sess.ID] != nil || g.m.ended.byID[g.old.sess.ID] == nil {
		t.Fatal("the expired session left no record")
	}
	s, c := g.resend(g.old.sess.Salt, 0)
	g.want("a copy that ran before", 1, 409, "already-accepted", s, c)
	s, c = g.resend(g.old.sess.Salt, 1)
	g.want("a copy that did not", 2, 200, "", s, c)
	s, c = g.resend(g.old.sess.Salt, 1)
	g.want("the same marker again", 2, 409, "already-accepted", s, c)
	if w := g.old.serve(held); w.Code != 401 || g.calls.Load() != 2 {
		t.Errorf("the held copy: %d, %d calls", w.Code, g.calls.Load())
	}

	g.clock = g.clock.Add(endedSessionKeep + time.Second)
	g.now.sess.ExpiresAt = g.clock.Add(time.Minute)
	s, c = g.resend(g.old.sess.Salt, 0)
	g.want("a record whose time is over", 3, 200, "", s, c)
	if len(g.m.ended.byID) != 0 || len(g.m.ended.order) != 0 {
		t.Error("the record was kept")
	}
}

// The relay looks a session up before it has the body. A copy whose body ends
// after its session did must not run beside the resend, whichever is first.
func TestResendAndACopyWhoseBodyWasHeld(t *testing.T) {
	for _, resendFirst := range []bool{true, false} {
		g := newResendRig(t)
		g.old.serve(g.first()) // so that the session leaves a record
		g.calls.Store(0)
		held := g.first()
		held.Body = io.NopCloser(&slowBody{held.Body, func() {
			g.expire()
			if resendFirst {
				s, c := g.resend(g.old.sess.Salt, 1)
				g.want("the resend", 1, 200, "", s, c)
			}
		}})
		if w := g.old.serve(held); w.Code != 401 {
			t.Errorf("resend first %v: the held copy got %d", resendFirst, w.Code)
		}
		if !resendFirst {
			s, c := g.resend(g.old.sess.Salt, 1)
			g.want("the resend", 1, 200, "", s, c)
		}
	}
}

// Both copies at the same moment: one runs.
func TestResendAndFirstCopyAtOnce(t *testing.T) {
	for range 300 {
		g := newResendRig(t)
		first := g.first()
		second, _ := g.now.outer(v2Request{Method: "POST", Target: "/write", Resend: &v2Resend{Session: g.old.sess.Salt}})
		var wg sync.WaitGroup
		for _, r := range []*http.Request{first, second} {
			wg.Go(func() { g.old.h.ServeHTTP(httptest.NewRecorder(), r) })
		}
		wg.Wait()
		if n := g.calls.Load(); n != 1 {
			t.Fatalf("the app was called %d times", n)
		}
	}
}

func TestOnlyASessionWithASubjectLeavesARecord(t *testing.T) {
	for _, tc := range []struct {
		sub      string
		accepted bool
		want     int
	}{{"user-1", true, 1}, {"", true, 0}, {"user-1", false, 0}} {
		m := NewManager()
		sess, seal := testSession(t, m, tc.sub) // version 1 too
		h := m.Middleware(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
		if tc.accepted {
			h.ServeHTTP(httptest.NewRecorder(), v1Request(sess, seal(http.MethodPost, "/a", nil, 0)))
		}
		m.mu.Lock()
		m.evictLocked(sess.ID)
		m.mu.Unlock()
		if n := len(m.ended.byID); n != tc.want {
			t.Errorf("subject %q, accepted %v: %d records, want %d", tc.sub, tc.accepted, n, tc.want)
		}
	}
}

func TestEndedSessionsAreBounded(t *testing.T) {
	var e endedSessions
	now := time.Now()
	for i := range 100 {
		e.add(fmt.Sprint(i), &Session{Sub: "u", Host: "h", window: &counterWindow{}}, now, 10)
	}
	if len(e.byID) != 10 || len(e.order) != 10 || e.byID["89"] != nil || e.byID["90"] == nil {
		t.Fatalf("%d records, %d in order", len(e.byID), len(e.order))
	}
	e.drop(now.Add(endedSessionKeep+time.Second), 10)
	if len(e.byID) != 0 || len(e.order) != 0 {
		t.Fatal("records outlived their time")
	}
}
