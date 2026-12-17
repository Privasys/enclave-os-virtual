package launcher

import (
	"encoding/hex"
	"errors"
	"sort"
	"sync"
	"time"

	"github.com/Privasys/enclave-os-virtual/internal/insights"
)

// insightsHour is one hour of an app's request figures, kept in memory for
// the health feed (piece 8). It holds no route, no dimension and no
// identity: only totals the control plane pages on.
type insightsHour struct {
	start       time.Time
	requests    int64
	anonymous   int64
	status      [4]int64 // 2xx, 3xx, 4xx, 5xx
	latency     [5]int64 // lt50, lt200, lt1000, lt5000, ge5000
	overflowAt  uint64   // the counter's overflow total when the hour began
	overflow    int64
	unreadable  bool
	movedAside  int64
	refused     map[insights.Refusal]int64 // beacons refused, by reason
	rateLimited int64
	hasOverflow bool // overflowAt was read
}

// insightsHealth is an app's current and last completed hour.
type insightsHealth struct {
	mu       sync.Mutex
	openedAt time.Time // when the store was opened; zero until then
	cur      insightsHour
	prev     insightsHour
}

// rollLocked moves the hours on to now's hour. An hour with no activity
// in between leaves an empty previous hour.
func (h *insightsHealth) rollLocked(now time.Time, overflowed uint64) {
	start := now.UTC().Truncate(time.Hour)
	if h.cur.start.Equal(start) {
		return
	}
	if !h.cur.start.IsZero() && h.cur.start.Add(time.Hour).Equal(start) {
		h.prev = h.cur
		h.prev.overflow = int64(overflowed - h.cur.overflowAt)
		if !h.cur.hasOverflow {
			h.prev.overflow = 0
		}
	} else {
		h.prev = insightsHour{start: start.Add(-time.Hour)}
	}
	h.cur = insightsHour{start: start, overflowAt: overflowed, hasOverflow: true}
}

func (a *appInsights) overflowed() uint64 {
	if a.counter == nil {
		return 0
	}
	return a.counter.Overflowed()
}

// noteRequest adds one counted request to the current hour.
func (a *appInsights) noteRequest(now time.Time, status int, latency time.Duration, anonymous bool) {
	o := a.overflowed()
	a.health.mu.Lock()
	defer a.health.mu.Unlock()
	a.health.rollLocked(now, o)
	c := &a.health.cur
	c.requests++
	if anonymous {
		c.anonymous++
	}
	if s := insights.StatusClass(status); s >= 2 && s <= 5 {
		c.status[s-2]++
	}
	c.latency[insights.LatencyBucket(latency.Milliseconds())]++
}

// noteStoreError marks the current hour when the store could not be read.
func (a *appInsights) noteStoreError(now time.Time, err error) {
	if !errors.Is(err, insights.ErrUnreadable) {
		return
	}
	o := a.overflowed()
	a.health.mu.Lock()
	defer a.health.mu.Unlock()
	a.health.rollLocked(now, o)
	a.health.cur.unreadable = true
}

// noteOpened records the store's opening and the stores moved aside then.
func (a *appInsights) noteOpened(now time.Time, moved int) {
	o := a.overflowed()
	a.health.mu.Lock()
	defer a.health.mu.Unlock()
	a.health.rollLocked(now, o)
	a.health.openedAt = now
	a.health.cur.movedAside += int64(moved)
}

// InsightsAppHealth is one app's last completed hour, in the shape of
// GET /api/v1/insights-health (Portal's v1 contract).
type InsightsAppHealth struct {
	AppID             string           `json:"app_id"`
	Complete          bool             `json:"complete"`
	Requests          int64            `json:"requests"`
	AnonymousRequests int64            `json:"anonymous_requests"`
	Status            map[string]int64 `json:"status"`
	LatencyBuckets    map[string]int64 `json:"latency_buckets"`
	LatencyMs         map[string]int64 `json:"latency_ms"`
	RefusedBeacons    map[string]int64 `json:"refused_beacons"`
	RateLimited       int64            `json:"rate_limited"`
	OverflowRows      int64            `json:"overflow_rows"`
	StoreUnreadable   bool             `json:"store_unreadable"`
	StoreMovedAside   int64            `json:"store_moved_aside"`
}

var latencyBucketNames = [5]string{"lt50", "lt200", "lt1000", "lt5000", "ge5000"}

// latencyUpperMs are the buckets' upper bounds; -1 is over 5 s.
var latencyUpperMs = [5]int64{50, 200, 1000, 5000, -1}

// percentileBound is the upper bound of the bucket holding the p-th
// percentile; 0 when the hour counted nothing.
func percentileBound(buckets [5]int64, p int64) int64 {
	var total int64
	for _, n := range buckets {
		total += n
	}
	if total == 0 {
		return 0
	}
	rank := (total*p + 99) / 100 // the smallest count covering p percent
	var seen int64
	for i, n := range buckets {
		seen += n
		if seen >= rank {
			return latencyUpperMs[i]
		}
	}
	return -1
}

// InsightsHealth reports the hour before now's hour for every app with
// insights on (zeros when idle), and that hour's start. An app's hour is
// complete only when its store was open before the hour began: a restart
// or a later load leaves a gap.
func (l *Launcher) InsightsHealth(now time.Time) (time.Time, []InsightsAppHealth) {
	hourStart := now.UTC().Truncate(time.Hour).Add(-time.Hour)
	l.mu.RLock()
	type entry struct {
		id []byte
		a  *appInsights
	}
	var apps []entry
	for name, a := range l.insightsApps {
		if a == nil {
			continue
		}
		apps = append(apps, entry{id: l.appIDs[name], a: a})
	}
	l.mu.RUnlock()

	out := []InsightsAppHealth{}
	for _, e := range apps {
		if len(e.id) != 16 {
			continue // an app the control plane named no id for cannot be reported
		}
		o := e.a.overflowed()
		e.a.health.mu.Lock()
		e.a.health.rollLocked(now, o)
		p := e.a.health.prev
		opened := e.a.health.openedAt
		e.a.health.mu.Unlock()

		h := InsightsAppHealth{
			AppID:             hex.EncodeToString(e.id),
			Complete:          !opened.IsZero() && !opened.After(hourStart),
			Requests:          p.requests,
			AnonymousRequests: p.anonymous,
			Status:            map[string]int64{"2xx": p.status[0], "3xx": p.status[1], "4xx": p.status[2], "5xx": p.status[3]},
			LatencyBuckets:    map[string]int64{},
			LatencyMs: map[string]int64{
				"p50": percentileBound(p.latency, 50),
				"p95": percentileBound(p.latency, 95),
				"p99": percentileBound(p.latency, 99),
			},
			RefusedBeacons:  map[string]int64{},
			RateLimited:     p.rateLimited,
			OverflowRows:    p.overflow,
			StoreUnreadable: p.unreadable,
			StoreMovedAside: p.movedAside,
		}
		for r, n := range p.refused {
			h.RefusedBeacons[string(r)] = n
		}
		for i, name := range latencyBucketNames {
			h.LatencyBuckets[name] = p.latency[i]
		}
		out = append(out, h)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].AppID < out[j].AppID })
	return hourStart, out
}

// noteRefused counts a beacon refused for reason in the current hour.
func (a *appInsights) noteRefused(now time.Time, reason insights.Refusal) {
	o := a.overflowed()
	a.health.mu.Lock()
	defer a.health.mu.Unlock()
	a.health.rollLocked(now, o)
	c := &a.health.cur
	if c.refused == nil {
		c.refused = map[insights.Refusal]int64{}
	}
	c.refused[reason]++
	if reason == insights.RefusedRateLimited {
		c.rateLimited++
	}
}
