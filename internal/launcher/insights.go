package launcher

import (
	"errors"
	"fmt"
	"os"
	"strings"
	"time"

	"go.uber.org/zap"

	"github.com/Privasys/enclave-os-virtual/internal/appmanifest"
	"github.com/Privasys/enclave-os-virtual/internal/holders"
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

	health  insightsHealth // the hourly figures of the health feed
	beacons beaconState    // page beacons: vouched values, limits, duplicates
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
		if len(b.Routes) > 0 || len(b.Dimensions) > 0 || len(b.PageDimensions) > 0 || b.Events != nil || b.RowsPerSlot != 0 || b.Vocabulary != 0 {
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
	// volumeRootMutable runs a step that creates or renames an entry at a
	// volume's root. For an app with holder folders the runtime keeps that
	// root immutable (holders.go), and the flag stays on the volume across
	// loads: without lifting it, the mkdir of /data/.privasys fails with EPERM
	// and the app does not load (m1, tdx-v0.2.183, 2026-12-17). Only called
	// before the app's container starts; the flag is restored on every path.
	volumeRootMutable = holders.WithMutableRoot
)

// openInsightsStore opens (or reserves) the store on the app's mounted
// volume and starts its counter. The deploy is refused when the volume cannot
// hold the reserved store (§6). Stores moved aside are logged, never merged.
func (l *Launcher) openInsightsStore(name, mountPath string, a *appInsights) error {
	rows := a.block.RowsPerSlot
	if rows == 0 {
		rows = insights.DefaultRowsPerSlot
	}
	var f *os.File
	var s *insights.Store
	var moved []string
	err := volumeRootMutable(mountPath, func() error {
		var oerr error
		f, s, moved, oerr = insightsOpen(mountPath, rows)
		return oerr
	})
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
	a.noteOpened(time.Now(), len(moved))
	a.stop, a.done = make(chan struct{}), make(chan struct{})
	go flushLoop(a, a.stop, a.done, l.log, name)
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
			// What the app named for a signed-in person vouches for that
			// person's page beacons for a while (4d).
			a.beacons.vouch(time.Now(), subject, d, a.vocab)
		}
	}
	if err := a.counter.Add(k, insights.Counters{Count: 1}, subject); err != nil {
		a.noteStoreError(time.Now(), err)
		l.log.Warn("insights: a request was not counted", zap.Error(err))
		return
	}
	a.noteRequest(time.Now(), status, latency, subject == "")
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
func flushLoop(a *appInsights, stop <-chan struct{}, done chan<- struct{}, log *zap.Logger, name string) {
	defer close(done)
	t := time.NewTicker(insightsFlushEvery)
	defer t.Stop()
	for {
		select {
		case <-stop:
			return
		case <-t.C:
			if err := a.counter.Flush(); err != nil {
				a.noteStoreError(time.Now(), err)
				log.Warn("insights: the store was not written", zap.String("container", name), zap.Error(err))
			}
		}
	}
}

// AppCount is one of an app's own counts (§4c): an event the app saw, which
// the runtime cannot, with the app's figure of how many distinct people it
// rests on.
type AppCount struct {
	Kind         string            `json:"kind"`
	Action       string            `json:"action,omitempty"`
	Outcome      string            `json:"outcome,omitempty"`
	Bucket       *int              `json:"bucket,omitempty"` // a latency bucket, 0 to 4
	Count        uint32            `json:"count"`
	Contributors uint32            `json:"contributors"`
	Dimensions   map[string]string `json:"dimensions,omitempty"`
}

// MaxAppCounts bounds one report of an app's own counts.
const MaxAppCounts = 100

var (
	// ErrInsightsOff is an app without usage insights (or whose lists are
	// not known yet): its counts have nowhere to go.
	ErrInsightsOff = errors.New("insights: this app has no usage insights")
	// ErrInsightsVocabulary is a report for another vocabulary version.
	ErrInsightsVocabulary = errors.New("insights: the report is for another vocabulary")
)

// RecordAppCounts counts an app's own report (§4c), all or nothing: every
// value must be in the app's lists and every count must name its
// contributors, or the whole report is refused and nothing is counted. The
// threshold applies to the contributors figure, which rests on the app's
// word; the app holds the underlying data anyway, so it can show no more
// than it already could [S1].
func (l *Launcher) RecordAppCounts(name string, vocabulary uint32, counts []AppCount) error {
	l.mu.RLock()
	a := l.insightsApps[name]
	l.mu.RUnlock()
	if a == nil || a.counter == nil || a.vocab == nil {
		return ErrInsightsOff
	}
	if vocabulary != a.vocab.Version {
		return fmt.Errorf("%w: %d, the app runs %d", ErrInsightsVocabulary, vocabulary, a.vocab.Version)
	}
	if len(counts) == 0 || len(counts) > MaxAppCounts {
		return fmt.Errorf("insights: a report holds 1 to %d counts", MaxAppCounts)
	}
	keys := make([]insights.Key, len(counts))
	for i, c := range counts {
		if c.Count == 0 || c.Contributors == 0 {
			return fmt.Errorf("insights: count %d: count and contributors are required", i)
		}
		k := insights.Key{Source: insights.SourceApp}
		var ok bool
		if k.Kind, ok = listed(a.vocab.Kind, c.Kind, false); !ok {
			return fmt.Errorf("insights: count %d: kind %q is not in the lists", i, c.Kind)
		}
		if k.Action, ok = listed(a.vocab.Action, c.Action, true); !ok {
			return fmt.Errorf("insights: count %d: action %q is not in the lists", i, c.Action)
		}
		if k.Outcome, ok = listed(a.vocab.Outcome, c.Outcome, true); !ok {
			return fmt.Errorf("insights: count %d: outcome %q is not in the lists", i, c.Outcome)
		}
		if c.Bucket != nil {
			if *c.Bucket < 0 || *c.Bucket > 4 {
				return fmt.Errorf("insights: count %d: bucket %d is not 0 to 4", i, *c.Bucket)
			}
			k.Latency = uint8(*c.Bucket)
		}
		for dim, val := range c.Dimensions {
			d := a.vocab.DimIndex(dim)
			if d < 0 {
				return fmt.Errorf("insights: count %d: dimension %q is not in the lists", i, dim)
			}
			v := a.vocab.DimValue(d, val)
			if v == 0 {
				return fmt.Errorf("insights: count %d: %s %q is not in the lists", i, dim, val)
			}
			k.Dims[d] = v
		}
		keys[i] = k
	}
	for i, c := range counts {
		if err := a.counter.AddContributors(keys[i], c.Count, c.Contributors); err != nil {
			return fmt.Errorf("insights: %w", err)
		}
	}
	return nil
}

// listed looks a value up in one of the event lists: index 0 is never a
// declared value, so 0 means not listed. An empty value is allowed where
// optional (no action, no outcome) and is index 0, "none".
func listed(lookup func(string) uint8, v string, optional bool) (uint8, bool) {
	if v == "" {
		return 0, optional
	}
	i := lookup(v)
	return i, i != 0
}
