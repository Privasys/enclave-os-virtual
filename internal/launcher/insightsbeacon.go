package launcher

import (
	"crypto/sha256"
	"strconv"
	"sync"
	"time"

	"github.com/Privasys/enclave-os-virtual/internal/insights"
)

// Page beacons (plan 4d), the launcher's half: what the app vouched for on
// each session, duplicates and rate limits, all in memory only and bounded.

const (
	// vouchWindow is how long a value the app named for a session vouches for
	// that session's beacons.
	vouchWindow = 30 * time.Minute
	// maxVouchedPerDim is the values kept per session and dimension: one
	// person acting under two roles in two tabs counts correctly, and none is
	// ever overwritten (a full set refuses new values: unvouched, fails safe).
	maxVouchedPerDim = 8
	// maxBeaconSessions bounds every per-session map. A full map takes no new
	// session: its beacons count unvouched, and its rate limit is the app's.
	maxBeaconSessions = 20000
	// A session may send about one batch every 5 s, with a burst of 4; the
	// app's pages together at most 10 a second, with a burst of 50.
	sessionBeaconEvery = 5 * time.Second
	sessionBeaconBurst = 4
	appBeaconEvery     = 100 * time.Millisecond
	appBeaconBurst     = 50
	// Duplicates are dropped by (journey, sequence) seen in the last hour.
	dedupWindow = time.Hour
	maxDedup    = 50000
)

type vouch struct {
	value uint8
	at    time.Time
}

// bucket is a token bucket: tokens refill one per every, up to burst.
type bucket struct {
	tokens float64
	at     time.Time
}

func (b *bucket) take(now time.Time, every time.Duration, burst int) bool {
	if b.at.IsZero() {
		b.tokens, b.at = float64(burst), now
	}
	b.tokens += float64(now.Sub(b.at)) / float64(every)
	if b.tokens > float64(burst) {
		b.tokens = float64(burst)
	}
	b.at = now
	if b.tokens < 1 {
		return false
	}
	b.tokens--
	return true
}

// beaconState is one app's in-memory beacon state. Sessions are keyed by the
// SHA-256 of the runtime-asserted subject, never the subject itself.
type beaconState struct {
	mu      sync.Mutex
	vouched map[[32]byte][insights.MaxDimensions][]vouch
	limits  map[[32]byte]*bucket
	app     bucket
	seen    map[string]time.Time
}

func sessionKey(subject string) [32]byte { return sha256.Sum256([]byte(subject)) }

// vouch records the app dimensions an app named for a signed-in person's
// request (4b), so that person's beacons may carry them.
func (s *beaconState) vouch(now time.Time, subject string, dims [insights.MaxDimensions]uint8, v *insights.Vocab) {
	if subject == "" {
		return
	}
	k := sessionKey(subject)
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.vouched == nil {
		s.vouched = map[[32]byte][insights.MaxDimensions][]vouch{}
	}
	set, ok := s.vouched[k]
	if !ok && len(s.vouched) >= maxBeaconSessions {
		s.sweepVouchedLocked(now)
		if len(s.vouched) >= maxBeaconSessions {
			return
		}
	}
	for d, val := range dims {
		if val == 0 || v.IsPageDimension(d) {
			continue
		}
		set[d] = freshVouches(set[d], now)
		found := false
		for i := range set[d] {
			if set[d][i].value == val {
				set[d][i].at, found = now, true
			}
		}
		if !found && len(set[d]) < maxVouchedPerDim {
			set[d] = append(set[d], vouch{value: val, at: now})
		}
	}
	s.vouched[k] = set
}

func freshVouches(vs []vouch, now time.Time) []vouch {
	out := vs[:0]
	for _, x := range vs {
		if now.Sub(x.at) < vouchWindow {
			out = append(out, x)
		}
	}
	return out
}

func (s *beaconState) sweepVouchedLocked(now time.Time) {
	for k, set := range s.vouched {
		empty := true
		for d := range set {
			set[d] = freshVouches(set[d], now)
			empty = empty && len(set[d]) == 0
		}
		if empty {
			delete(s.vouched, k)
		} else {
			s.vouched[k] = set
		}
	}
}

// vouchedFor answers MapBeacon's question for one session.
func (s *beaconState) vouchedFor(now time.Time, subject string) func(d int, value uint8) bool {
	k := sessionKey(subject)
	return func(d int, value uint8) bool {
		s.mu.Lock()
		defer s.mu.Unlock()
		set, ok := s.vouched[k]
		if !ok || d < 0 || d >= len(set) {
			return false
		}
		for _, x := range set[d] {
			if x.value == value && now.Sub(x.at) < vouchWindow {
				return true
			}
		}
		return false
	}
}

// admit applies the rate limits: the session's, then the app's.
func (s *beaconState) admit(now time.Time, subject string) bool {
	k := sessionKey(subject)
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.limits == nil {
		s.limits = map[[32]byte]*bucket{}
	}
	b := s.limits[k]
	if b == nil {
		if len(s.limits) >= maxBeaconSessions {
			for key, old := range s.limits {
				// A bucket idle long enough to be full again holds nothing.
				if now.Sub(old.at) > sessionBeaconEvery*sessionBeaconBurst {
					delete(s.limits, key)
				}
			}
		}
		if len(s.limits) < maxBeaconSessions {
			b = &bucket{}
			s.limits[k] = b
		}
	}
	if b != nil && !b.take(now, sessionBeaconEvery, sessionBeaconBurst) {
		return false
	}
	return s.app.take(now, appBeaconEvery, appBeaconBurst)
}

// duplicate says whether the batch (journey, sequence) was seen in the last
// hour, and remembers it.
func (s *beaconState) duplicate(now time.Time, journey string, sequence int) bool {
	key := journey + ":" + strconv.Itoa(sequence)
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.seen == nil {
		s.seen = map[string]time.Time{}
	}
	if at, ok := s.seen[key]; ok && now.Sub(at) < dedupWindow {
		return true
	}
	if len(s.seen) >= maxDedup {
		for k, at := range s.seen {
			if now.Sub(at) >= dedupWindow {
				delete(s.seen, k)
			}
		}
		if len(s.seen) >= maxDedup {
			s.seen = map[string]time.Time{} // a flood: forget rather than grow
		}
	}
	s.seen[key] = now
	return false
}

// BeaconsOn says whether host's app takes page beacons: insights on, its
// lists known, and the block's beacon switch set.
func (l *Launcher) BeaconsOn(host string) bool {
	l.mu.RLock()
	a := l.insightsApps[l.hostOwnerLocked(stripPort(host))]
	l.mu.RUnlock()
	return a != nil && a.counter != nil && a.vocab != nil && a.vocab.Beacon
}

// NoteBeaconRefused counts a beacon the manager refused before reading it
// (origin, content type, size, not signed in) in host's app health.
func (l *Launcher) NoteBeaconRefused(host string, reason insights.Refusal) {
	l.mu.RLock()
	a := l.insightsApps[l.hostOwnerLocked(stripPort(host))]
	l.mu.RUnlock()
	if a != nil {
		a.noteRefused(time.Now(), reason)
	}
}

// RecordBeacon counts one page batch for host's app, sent by the signed-in
// person subject: rate limited, read strictly, mapped onto the app's lists
// all or nothing, duplicates dropped. It returns why the batch was refused,
// or "" when it was counted (or was a duplicate of one that was).
func (l *Launcher) RecordBeacon(host, subject string, raw []byte) insights.Refusal {
	l.mu.RLock()
	a := l.insightsApps[l.hostOwnerLocked(stripPort(host))]
	l.mu.RUnlock()
	if a == nil || a.counter == nil || a.vocab == nil || !a.vocab.Beacon {
		return insights.RefusedMalformed // the manager checks BeaconsOn first
	}
	now := time.Now()
	refuse := func(r insights.Refusal) insights.Refusal {
		a.noteRefused(now, r)
		return r
	}
	if subject == "" {
		return refuse(insights.RefusedUnsignedIn)
	}
	if !a.beacons.admit(now, subject) {
		return refuse(insights.RefusedRateLimited)
	}
	b, r := insights.DecodeBeacon(raw)
	if r != "" {
		return refuse(r)
	}
	counts, r := a.vocab.MapBeacon(b, a.beacons.vouchedFor(now, subject))
	if r != "" {
		return refuse(r)
	}
	if a.beacons.duplicate(now, b.Journey, b.Sequence) {
		return refuse(insights.RefusedDuplicate)
	}
	for _, c := range counts {
		if err := a.counter.Add(c.Key, c.Counters, subject); err != nil {
			a.noteStoreError(now, err)
			l.log.Warn("insights: a beacon was not counted in full")
			break
		}
	}
	return ""
}
