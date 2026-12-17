package launcher

import (
	"encoding/json"
	"errors"
	"sort"
	"strings"
	"testing"
	"time"

	"go.uber.org/zap"

	"github.com/Privasys/enclave-os-virtual/internal/insights"
)

// The health feed reports the last completed hour: totals only, complete
// only when the store was open before the hour began, every app with
// insights on listed (zeros when idle or still waiting for its lists).
func TestInsightsHealth(t *testing.T) {
	l := New(Config{}, zap.NewNop())
	H := time.Date(2026, 12, 17, 10, 0, 0, 0, time.UTC)
	id := []byte{0xab, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15}
	a := &appInsights{}
	waiting := &appInsights{} // lists from the configuration, not yet known
	l.insightsApps["app"], l.appIDs["app"] = a, id
	l.insightsApps["waiting"], l.appIDs["waiting"] = waiting, make([]byte, 16)
	l.insightsApps["noid"] = &appInsights{}

	a.noteOpened(H.Add(-10*time.Minute), 1)
	a.noteRequest(H.Add(1*time.Minute), 200, 10*time.Millisecond, true)
	a.noteRequest(H.Add(2*time.Minute), 404, 300*time.Millisecond, false)
	a.noteRequest(H.Add(3*time.Minute), 503, 6*time.Second, false)
	a.noteStoreError(H.Add(4*time.Minute), errors.New("disk busy")) // not an unreadable store

	// During hour H, the report is hour H-1: the store moved aside then, and
	// the store opened after it began, so it is not complete.
	start, apps := l.InsightsHealth(H.Add(30 * time.Minute))
	if !start.Equal(H.Add(-time.Hour)) || len(apps) != 2 {
		t.Fatalf("H-1: %v %d", start, len(apps))
	}
	got := byID(apps)
	p := got["ab0102030405060708090a0b0c0d0e0f"]
	if p.Complete || p.StoreMovedAside != 1 || p.Requests != 0 || p.StoreUnreadable {
		t.Fatalf("H-1: %+v", p)
	}
	if w := got[strings.Repeat("0", 32)]; w.Complete || w.Requests != 0 || w.Status["2xx"] != 0 {
		t.Fatalf("waiting app: %+v", w)
	}

	a.noteStoreError(H.Add(40*time.Minute), insights.ErrUnreadable)
	start, apps = l.InsightsHealth(H.Add(time.Hour + 5*time.Minute))
	p = byID(apps)["ab0102030405060708090a0b0c0d0e0f"]
	if !start.Equal(H) || !p.Complete || p.Requests != 3 || p.AnonymousRequests != 1 || !p.StoreUnreadable || p.StoreMovedAside != 0 {
		t.Fatalf("H: %v %+v", start, p)
	}
	if p.Status["2xx"] != 1 || p.Status["3xx"] != 0 || p.Status["4xx"] != 1 || p.Status["5xx"] != 1 {
		t.Fatalf("status %v", p.Status)
	}
	if p.LatencyBuckets["lt50"] != 1 || p.LatencyBuckets["lt1000"] != 1 || p.LatencyBuckets["ge5000"] != 1 || p.LatencyBuckets["lt200"] != 0 {
		t.Fatalf("buckets %v", p.LatencyBuckets)
	}
	if p.LatencyMs["p50"] != 1000 || p.LatencyMs["p95"] != -1 || p.LatencyMs["p99"] != -1 {
		t.Fatalf("percentiles %v", p.LatencyMs)
	}

	// Hours later with nothing in between: an empty hour, still complete.
	_, apps = l.InsightsHealth(H.Add(3 * time.Hour))
	p = byID(apps)["ab0102030405060708090a0b0c0d0e0f"]
	if !p.Complete || p.Requests != 0 || p.StoreUnreadable || p.LatencyMs["p50"] != 0 {
		t.Fatalf("idle hour: %+v", p)
	}
}

func byID(apps []InsightsAppHealth) map[string]InsightsAppHealth {
	m := map[string]InsightsAppHealth{}
	for _, a := range apps {
		m[a.AppID] = a
	}
	return m
}

// The overflow of an hour is the counter's overflow during that hour.
func TestInsightsHealthOverflow(t *testing.T) {
	H := time.Date(2026, 12, 17, 10, 0, 0, 0, time.UTC)
	var h insightsHealth
	h.rollLocked(H, 5)
	h.rollLocked(H.Add(time.Hour), 8)
	if h.prev.overflow != 3 {
		t.Fatalf("overflow %d", h.prev.overflow)
	}
	h.rollLocked(H.Add(3*time.Hour), 9) // a gap: the hour before is empty
	if h.prev.overflow != 0 || !h.prev.start.Equal(H.Add(2*time.Hour)) {
		t.Fatalf("gap: %+v", h.prev)
	}
}

// The JSON is Portal's strict v1 shape: these members, no nulls.
func TestInsightsHealthShape(t *testing.T) {
	l := New(Config{}, zap.NewNop())
	l.insightsApps["app"], l.appIDs["app"] = &appInsights{}, make([]byte, 16)
	_, apps := l.InsightsHealth(time.Now())
	b, _ := json.Marshal(apps[0])
	if strings.Contains(string(b), "null") {
		t.Fatalf("null in %s", b)
	}
	var m map[string]json.RawMessage
	_ = json.Unmarshal(b, &m)
	var keys []string
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	want := "anonymous_requests app_id complete latency_buckets latency_ms overflow_rows rate_limited refused_beacons requests status store_moved_aside store_unreadable"
	if strings.Join(keys, " ") != want {
		t.Fatalf("members %v", keys)
	}
	var none []InsightsAppHealth
	if _, none = New(Config{}, zap.NewNop()).InsightsHealth(time.Now()); none == nil || len(none) != 0 {
		t.Fatal("no apps must be [], never null")
	}
}
