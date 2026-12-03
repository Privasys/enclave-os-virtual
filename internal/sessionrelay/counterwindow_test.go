// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0.

package sessionrelay

import (
	"bytes"
	"io"
	"math"
	"math/rand/v2"
	"net/http"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestCounterWindow(t *testing.T) {
	const n, s, o = counterNew, counterSeen, counterStale
	type step struct {
		ctr  uint64
		want counterVerdict
	}
	for name, steps := range map[string][]step{
		"in order":              {{0, n}, {1, n}, {2, n}, {1, s}, {2, s}},
		"reversed":              {{5, n}, {4, n}, {3, n}, {0, n}, {5, s}, {3, s}, {0, s}, {1, n}},
		"a jump of 1023":        {{0, n}, {1023, n}, {0, s}, {1, n}, {1022, n}},
		"a jump of 1024":        {{0, n}, {1024, n}, {0, o}, {1, n}, {1023, n}},
		"a jump of 1025":        {{0, n}, {1, n}, {1026, n}, {1, o}, {2, o}, {3, n}},
		"a jump over a window":  {{7, n}, {7 + 5*1024, n}, {7 + 4*1024, o}, {8 + 4*1024, n}, {6 + 5*1024, n}, {7 + 5*1024, s}},
		"across a word":         {{63, n}, {64, n}, {62, n}, {127, n}, {128, n}, {63, s}, {64, s}, {65, n}, {128, s}},
		"across the ring's end": {{1020, n}, {1030, n}, {1023, n}, {1024, n}, {1020, s}, {1024, s}, {1025, n}},
		"the largest counter":   {{0, n}, {math.MaxUint64, o}, {0, s}, {math.MaxUint64 - 1, n}, {math.MaxUint64 - 1, s}, {math.MaxUint64, o}, {0, o}},
	} {
		w, now := &counterWindow{}, time.Now()
		for i, st := range steps {
			if got := w.take(st.ctr, now); got != st.want {
				t.Errorf("%s, step %d: counter %d = %d, want %d", name, i, st.ctr, got, st.want)
			}
		}
	}
}

// Against the plain definition: a set of accepted counters and the highest.
func TestCounterWindowAgainstASet(t *testing.T) {
	rng := rand.New(rand.NewPCG(1, 2))
	w, now := &counterWindow{}, time.Now()
	seen, high := map[uint64]bool{}, uint64(0)
	for i := range 200_000 {
		ctr := high + uint64(rng.IntN(40))
		if rng.IntN(3) > 0 {
			ctr = high - min(high, uint64(rng.IntN(1100)))
		}
		if rng.IntN(5000) == 0 {
			ctr = high + uint64(rng.IntN(3000))
		}
		want := counterNew
		switch {
		case high >= windowSize && ctr <= high-windowSize:
			want = counterStale
		case seen[ctr]:
			want = counterSeen
		}
		if got := w.take(ctr, now); got != want {
			t.Fatalf("step %d: counter %d with highest %d = %d, want %d", i, ctr, high, got, want)
		}
		seen[ctr] = true
		high = max(high, ctr)
	}
}

// A late counter is good for one to two steps after a higher one passed it.
func TestCounterWindowForgetsLateCounters(t *testing.T) {
	start := time.Now()
	for _, tc := range []struct {
		name       string
		overtaken  time.Duration
		late       time.Duration
		want       counterVerdict
		keepActive bool
	}{
		{"soon", 0, windowStep - 1, counterNew, false},
		{"within two steps", 0, 2*windowStep - 1, counterNew, false},
		{"after two steps", 0, 2 * windowStep, counterStale, false},
		{"after a long silence", 0, 100*windowStep + 7, counterStale, false},
		{"overtaken late in a step, one step later", windowStep - 1, 2*windowStep - 1, counterNew, false},
		{"overtaken late in a step, after two steps", windowStep - 1, 2 * windowStep, counterStale, false},
		{"a step counts from the last one, not from the last request", windowStep + windowStep/2, 3*windowStep - 1, counterNew, false},
		{"and ends on time", windowStep + windowStep/2, 3 * windowStep, counterStale, false},
		{"on a busy session", 0, 2 * windowStep, counterStale, true},
	} {
		w := &counterWindow{}
		w.take(0, start)
		w.take(2, start.Add(tc.overtaken))
		if tc.keepActive {
			for i := range uint64(10) {
				w.take(10+i, start.Add(time.Duration(i)*windowStep/5))
			}
		}
		if got := w.take(1, start.Add(tc.late)); got != tc.want {
			t.Errorf("%s: %d, want %d", tc.name, got, tc.want)
		}
		if got := w.take(1000, start.Add(tc.late)); got != counterNew {
			t.Errorf("%s: the next counter was refused", tc.name)
		}
	}
}

func v1Request(sess *Session, env []byte) *http.Request {
	r := httptest.NewRequest(http.MethodPost, "/a", bytes.NewReader(env))
	r.Header.Set("Content-Type", sealedContentType)
	r.Header.Set("Authorization", authScheme+" "+sess.ID)
	return r
}

// Many requests at once, each sent twice: every one reaches the app exactly
// once, on both versions, and no copy is answered 401, which would make the
// SDK send it again.
func TestParallelRequestsAreEachServedOnce(t *testing.T) {
	for _, wire := range []int{1, 2} {
		const requests = 400
		var served [requests]atomic.Int32
		m := NewManager()
		app := http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
			b, _ := io.ReadAll(r.Body)
			served[int(b[0])<<8|int(b[1])].Add(1)
		})
		var h http.Handler
		var make func(i int) *http.Request
		if wire == 1 {
			sess, seal := testSession(t, m, "user-1")
			h = m.Middleware(app)
			make = func(i int) *http.Request {
				return v1Request(sess, seal(http.MethodPost, "/a", []byte{byte(i >> 8), byte(i)}, uint64(i)))
			}
		} else {
			c := newV2Client(t, m, app)
			h = c.h
			make = func(i int) *http.Request {
				c := *c
				c.ctr = uint64(i)
				r, _ := c.outer(v2Request{Method: "POST", Target: "/a", Body: []byte{byte(i >> 8), byte(i)}})
				return r
			}
		}
		var wg sync.WaitGroup
		var unauthorised atomic.Int32
		for _, i := range rand.Perm(2 * requests) {
			r := make(i % requests)
			wg.Go(func() {
				w := httptest.NewRecorder()
				h.ServeHTTP(w, r)
				if w.Code == http.StatusUnauthorized {
					unauthorised.Add(1)
				}
			})
		}
		wg.Wait()
		for i := range served {
			if n := served[i].Load(); n != 1 {
				t.Fatalf("version %d: request %d reached the app %d times", wire, i, n)
			}
		}
		if unauthorised.Load() != 0 {
			t.Errorf("version %d: %d copies were answered 401", wire, unauthorised.Load())
		}
	}
}

// slowBody lets the test act between the session's lookup and the end of the
// request's body.
type slowBody struct {
	io.Reader
	before func()
}

func (b *slowBody) Read(p []byte) (int, error) {
	if b.before != nil {
		b.before()
		b.before = nil
	}
	return b.Reader.Read(p)
}

// A request whose body ends after its session did is refused, with the 401 of
// an unknown session, and does not bring the session back.
func TestRequestDoesNotOutliveItsSession(t *testing.T) {
	for name, evict := range map[string]bool{"expired": false, "evicted": true} {
		m := NewManager()
		clock := time.Now()
		m.now = func() time.Time { return clock }
		sess, seal := testSession(t, m, "user-1")
		sess.ExpiresAt = clock.Add(m.ttl)
		h := m.Middleware(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { t.Errorf("%s: served", name) }))
		r := v1Request(sess, seal(http.MethodPost, "/a", nil, 0))
		r.Body = io.NopCloser(&slowBody{r.Body, func() {
			if !evict {
				clock = clock.Add(m.ttl + time.Second)
			} else {
				m.mu.Lock()
				m.evictLocked(sess.ID)
				m.mu.Unlock()
			}
		}})
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		if w.Code != http.StatusUnauthorized || sess.window != nil {
			t.Errorf("%s: %d, window %v, expires %v", name, w.Code, sess.window, sess.ExpiresAt)
		}
	}
}

// An envelope that does not open, and a refused counter, change nothing.
func TestRefusedRequestsMoveNothing(t *testing.T) {
	m := NewManager()
	clock := time.Now()
	m.now = func() time.Time { return clock }
	sess, seal := testSession(t, m, "")
	sess.ExpiresAt = clock.Add(m.ttl)
	h := m.Middleware(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	send := func(env []byte) int {
		w := httptest.NewRecorder()
		h.ServeHTTP(w, v1Request(sess, env))
		return w.Code
	}
	if code := send(seal(http.MethodPost, "/a", nil, 3)); code != http.StatusOK {
		t.Fatal(code)
	}
	expires, window := sess.ExpiresAt, *sess.window
	clock = clock.Add(time.Minute)
	if code := send(seal(http.MethodPost, "/another", nil, 900)); code != http.StatusUnauthorized {
		t.Errorf("an envelope that does not open: %d", code)
	}
	if code := send(seal(http.MethodPost, "/a", nil, 3)); code != http.StatusConflict {
		t.Errorf("a replay: %d", code)
	}
	if code := send(seal(http.MethodPost, "/a", nil, math.MaxUint64)); code != http.StatusConflict {
		t.Errorf("the largest counter: %d", code)
	}
	if !sess.ExpiresAt.Equal(expires) || *sess.window != window {
		t.Error("a refused request moved the session")
	}
}
