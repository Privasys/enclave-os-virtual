package launcher

import (
	"errors"
	"fmt"
	"os"
	"strings"
	"time"

	"go.uber.org/zap"

	"github.com/Privasys/enclave-os-virtual/internal/appmanifest"
	"github.com/Privasys/enclave-os-virtual/internal/insights"
)

// appInsights is one app's usage insights (eov-usage-insights.md): the
// block from its measured manifest label, and, once its lists are known and
// its volume is open, the store on that volume and the in-memory counter.
type appInsights struct {
	block   *insights.Block
	vocab   *insights.Vocab // nil until the lists are known
	file    *os.File
	store   *insights.Store
	counter *insights.Counter
	stop    chan struct{}
	done    chan struct{}
}

func (a *appInsights) close() {
	if a == nil {
		return
	}
	if a.stop != nil {
		close(a.stop)
		<-a.done // the flush loop has stopped before the file closes
		a.stop, a.done = nil, nil
	}
	if a.counter != nil {
		_ = a.counter.Flush()
	}
	if a.file != nil {
		_ = a.file.Close()
	}
}

// insightsBlockFromLabel reads the insights block from the image's manifest
// label (measured with the image). Absent: nil, insights off. A block that is
// present but malformed refuses the load: the app's own measured manifest
// says something the runtime cannot honour, and running without the
// insights it declared would be silent. Lists the block defers to the
// frozen configuration are checked at configure-complete instead.
func insightsBlockFromLabel(raw string) (*insights.Block, *insights.Vocab, error) {
	if raw == "" {
		return nil, nil, nil
	}
	doc, err := appmanifest.Decode(raw)
	if err != nil || len(doc.Insights) == 0 || string(doc.Insights) == "null" {
		return nil, nil, nil // other readers of the label report a bad label
	}
	b, err := insights.ParseBlock(doc.Insights)
	if err != nil {
		return nil, nil, err
	}
	if b.FromConfiguration() {
		if len(b.Routes) > 0 || len(b.Dimensions) > 0 || b.Events != nil || b.RowsPerSlot != 0 || b.Vocabulary != 0 {
			return nil, nil, errors.New("insights: a block that defers its lists to the configuration names no lists itself")
		}
		return b, nil, nil
	}
	if b.Lists != "" {
		return nil, nil, fmt.Errorf("insights: lists %q: only \"configuration\" defers them", b.Lists)
	}
	v, err := insights.Compile(b)
	if err != nil {
		return nil, nil, err
	}
	return b, v, nil
}

// insightsOpen is replaced in tests.
var (
	insightsOpen       = insights.OpenOnVolume
	insightsPrepareDir = insights.PrepareDir
)

// openInsightsStore opens (or reserves) the store on the app's mounted
// volume and starts its counter. The deploy is refused when the volume cannot
// hold the reserved store (§6). Stores moved aside are logged, never merged.
func (l *Launcher) openInsightsStore(name, mountPath string, a *appInsights) error {
	rows := a.block.RowsPerSlot
	if rows == 0 {
		rows = insights.DefaultRowsPerSlot
	}
	f, s, moved, err := insightsOpen(mountPath, rows)
	for _, m := range moved {
		l.log.Warn("insights store moved aside", zap.String("container", name), zap.String("why", m))
	}
	if errors.Is(err, insights.ErrNoRoom) {
		return fmt.Errorf("launcher: %s: insights needs %d bytes on the app's volume for its store, which the volume cannot hold: grow the volume or lower rows_per_slot",
			name, insights.FileSize(rows))
	}
	if err != nil {
		return fmt.Errorf("launcher: %s: insights store: %w", name, err)
	}
	c, err := insights.NewCounter(s, a.vocab, time.Now)
	if err != nil {
		f.Close()
		return fmt.Errorf("launcher: %s: insights counter: %w", name, err)
	}
	a.file, a.store, a.counter = f, s, c
	a.stop, a.done = make(chan struct{}), make(chan struct{})
	go flushLoop(c, a.stop, a.done, l.log, name)
	return nil
}

// insightsVolumeOK says whether an app can have insights: only on its own
// vault-backed encrypted volume (§6: apps without a volume get no insights).
func insightsVolumeOK(req LoadRequest) bool {
	return req.Storage != "" && req.KeyHandle != ""
}

// RecordRequest counts one request an app answered (§4a, §4b): its route
// pattern, status class, latency bucket, whether it was signed in, and the
// dimensions the app named for it in its response. host is the request's
// Host, subject the runtime-asserted X-Privasys-Sub ("" for an anonymous
// request). Distinct senders are counted by subject, the person, so a row
// names at least the threshold of different people, however many sessions
// each opened; an anonymous request adds no sender and its row stays held
// (§5). Only for an app whose insights store is open; otherwise a no-op.
func (l *Launcher) RecordRequest(host, path string, status int, latency time.Duration, subject, dims string) {
	l.mu.RLock()
	a := l.insightsApps[l.hostOwnerLocked(stripPort(host))]
	l.mu.RUnlock()
	if a == nil || a.counter == nil || a.vocab == nil {
		return
	}
	k := insights.Key{
		Source:   insights.SourceRequest,
		Route:    a.vocab.MatchRoute(path),
		Status:   insights.StatusClass(status),
		Latency:  insights.LatencyBucket(latency.Milliseconds()),
		SignedIn: subject != "",
	}
	if dims != "" {
		// A header naming values outside the lists counts the request under
		// no dimension, never a guessed one.
		if d, ok := a.vocab.ParseDimensionsHeader(dims); ok {
			k.Dims = d
		}
	}
	if err := a.counter.Add(k, insights.Counters{Count: 1}, subject); err != nil {
		l.log.Warn("insights: a request was not counted", zap.Error(err))
	}
}

func stripPort(host string) string {
	if i := strings.LastIndexByte(host, ':'); i > 0 && !strings.Contains(host[i:], "]") {
		return host[:i]
	}
	return host
}

// insightsFlushEvery is how often an app's day is written to its store.
const insightsFlushEvery = 5 * time.Minute

// flushLoop writes the app's counts to its store every insightsFlushEvery,
// until stop is closed (close flushes once more).
func flushLoop(c *insights.Counter, stop <-chan struct{}, done chan<- struct{}, log *zap.Logger, name string) {
	defer close(done)
	t := time.NewTicker(insightsFlushEvery)
	defer t.Stop()
	for {
		select {
		case <-stop:
			return
		case <-t.C:
			if err := c.Flush(); err != nil {
				log.Warn("insights: the store was not written", zap.String("container", name), zap.Error(err))
			}
		}
	}
}
