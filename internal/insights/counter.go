package insights

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"sort"
	"sync"
	"time"
)

// Threshold is the fewest distinct senders a figure may rest on (plan
// section 5).
const Threshold = 5

// maxTrackedSenders bounds each row's in-memory sender set. Beyond it the
// row's sender count stops growing: it is already far above the threshold,
// so nothing is shown that should be held.
const maxTrackedSenders = 1024

// Counter folds one app's signals into today's table and writes it to the
// store. Sender ids are hashed with a random key made for the day; the
// hashes and the key live only in memory and are discarded at day end.
type Counter struct {
	mu    sync.Mutex
	store *Store
	vocab *Vocab
	now   func() time.Time

	day     uint32
	today   *table
	base    map[Key]uint32 // senders already stored for today before a restart
	senders map[Key]map[[16]byte]struct{}
	dayKey  [32]byte
	dirty   bool

	overflowed uint64 // signals counted in an overflow row since the start
}

// NewCounter starts counting for v on s. Today's stored rows are kept: their
// counts carry on, and their sender figures are only ever raised, never
// added to, so a restart makes rows count fewer senders (fails safe).
func NewCounter(s *Store, v *Vocab, now func() time.Time) (*Counter, error) {
	if now == nil {
		now = time.Now
	}
	c := &Counter{store: s, vocab: v, now: now}
	if err := c.startDay(dayOf(now())); err != nil {
		return nil, err
	}
	return c, nil
}

func dayOf(t time.Time) uint32 { return uint32(t.UTC().Unix() / 86400) }

func (c *Counter) startDay(day uint32) error {
	t, err := c.store.Day(day)
	if err != nil {
		return err
	}
	c.day, c.today = day, t
	c.base = make(map[Key]uint32, len(t.keys))
	for i, k := range t.keys {
		c.base[k] = t.counters[i].Senders
	}
	c.senders = map[Key]map[[16]byte]struct{}{}
	if _, err := rand.Read(c.dayKey[:]); err != nil {
		return err
	}
	c.dirty = false
	return nil
}

// roll moves to the current day, writing the previous one first.
func (c *Counter) rollLocked() error {
	day := dayOf(c.now())
	if day == c.day {
		return nil
	}
	if err := c.flushLocked(); err != nil {
		return err
	}
	return c.startDay(day)
}

// Add counts one signal. sender is the session or subject the signal came
// from ("" for none: the row then gains no sender and stays held); for app
// counts, contributors is the app's own figure and sender is "".
func (c *Counter) Add(k Key, n Counters, sender string) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if err := c.rollLocked(); err != nil {
		return err
	}
	k.Vocab = uint16(c.vocab.Version)
	n.Senders = 0
	if !c.today.add(k, n) {
		c.overflowed++
		c.dirty = true
		return nil
	}
	if sender != "" {
		set := c.senders[k]
		if set == nil {
			set = map[[16]byte]struct{}{}
			c.senders[k] = set
		}
		if len(set) < maxTrackedSenders {
			m := hmac.New(sha256.New, c.dayKey[:])
			m.Write([]byte(sender))
			var h [16]byte
			copy(h[:], m.Sum(nil))
			set[h] = struct{}{}
		}
		c.raiseSenders(k, uint32(len(set)))
	}
	c.dirty = true
	return nil
}

// AddContributors counts an app's own figure (4c): count and contributors
// as the app states them. Contributors from several reports of a day are
// not added up (the same people may be in each); the highest is kept.
func (c *Counter) AddContributors(k Key, count, contributors uint32) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if err := c.rollLocked(); err != nil {
		return err
	}
	k.Vocab = uint16(c.vocab.Version)
	if !c.today.add(k, Counters{Count: count}) {
		c.overflowed++
		c.dirty = true
		return nil
	}
	c.raiseSenders(k, contributors)
	c.dirty = true
	return nil
}

func (c *Counter) raiseSenders(k Key, n uint32) {
	i := c.today.index[k]
	if b := c.base[k]; b > n {
		n = b
	}
	if n > c.today.counters[i].Senders {
		c.today.counters[i].Senders = n
	}
}

// Flush writes today's table if it changed.
func (c *Counter) Flush() error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if err := c.rollLocked(); err != nil {
		return err
	}
	return c.flushLocked()
}

func (c *Counter) flushLocked() error {
	if !c.dirty {
		return nil
	}
	if err := c.store.PutDay(c.day, c.today, Threshold); err != nil {
		return err
	}
	c.dirty = false
	return nil
}

// Row is one row of a read, with labels resolved from the vocabulary.
type Row struct {
	Day      uint32            `json:"day,omitempty"`  // daily rows
	Week     uint32            `json:"week,omitempty"` // weekly rows
	Source   string            `json:"source"`
	Route    string            `json:"route,omitempty"`
	Status   uint8             `json:"status,omitempty"`
	Latency  uint8             `json:"latency,omitempty"`
	SignedIn bool              `json:"signed_in,omitempty"`
	Dims     map[string]string `json:"dimensions,omitempty"`
	Kind     string            `json:"kind,omitempty"`
	Action   string            `json:"action,omitempty"`
	Outcome  string            `json:"outcome,omitempty"`
	From     string            `json:"from,omitempty"` // beacon moves: regions
	To       string            `json:"to,omitempty"`
	Via      string            `json:"via,omitempty"` // beacon returns: the route come back from
	Count    uint32            `json:"count"`
	Senders  uint32            `json:"senders"`
	Visible  uint32            `json:"visible_seconds,omitempty"`
	Active   uint32            `json:"active_seconds,omitempty"`
}

// Quality reports what a read left out (plan section 7).
type Quality struct {
	Held     uint32 `json:"held"`     // day-rows under the threshold, left out
	Overflow uint32 `json:"overflow"` // signals that went to an overflow row
	Other    uint32 `json:"other_vocabulary"`
}

// Read returns the passing rows of the last days days (1 to 90 from the
// daily slots; with weeks > 0 also that many weeks from the weekly slots,
// which hold only days older than the daily ring). Held day-rows are counted
// in Quality and never appear in, or feed, any row. Rows of another
// vocabulary version are left out and counted.
func (c *Counter) Read(days int, weeks int) ([]Row, Quality, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if err := c.rollLocked(); err != nil {
		return nil, Quality{}, err
	}
	if err := c.flushLocked(); err != nil {
		return nil, Quality{}, err
	}
	if days > DailySlots {
		days = DailySlots
	}
	var rows []Row
	var q Quality
	ver := uint16(c.vocab.Version)
	for d := 0; d < days; d++ {
		day := c.day - uint32(d)
		t, err := c.store.Day(day)
		if err != nil {
			return nil, q, err
		}
		q.Overflow = satAdd(q.Overflow, t.overflow.Count)
		for i, k := range t.keys {
			n := t.counters[i]
			switch {
			case k.Vocab != ver:
				q.Other++
			case n.Senders < Threshold:
				q.Held++
			default:
				rows = append(rows, c.label(k, n, day, 0))
			}
		}
	}
	for w := 0; w < weeks && w < WeeklySlots; w++ {
		week := WeekOf(c.day) - uint32(w)
		wi := WeeklySlot(week)
		if c.store.Stamp(wi) != week+1 {
			continue
		}
		t, err := c.store.readSlot(wi)
		if err != nil {
			return nil, q, err
		}
		q.Overflow = satAdd(q.Overflow, t.overflow.Count)
		for i, k := range t.keys {
			if k.Vocab != ver {
				q.Other++
				continue
			}
			rows = append(rows, c.label(k, t.counters[i], 0, week))
		}
	}
	sort.SliceStable(rows, func(i, j int) bool { return rows[i].Day+rows[i].Week*7 > rows[j].Day+rows[j].Week*7 })
	return rows, q, nil
}

var sourceNames = map[Source]string{SourceRequest: "request", SourceApp: "app", SourceBeacon: "beacon"}

func (c *Counter) label(k Key, n Counters, day, week uint32) Row {
	r := Row{Day: day, Week: week, Source: sourceNames[k.Source], Count: n.Count, Senders: n.Senders,
		Visible: n.Visible, Active: n.Active, Status: k.Status, Latency: k.Latency, SignedIn: k.SignedIn}
	if k.Source == SourceRequest || k.Source == SourceBeacon {
		r.Route = c.vocab.RouteName(k.Route)
	}
	switch k.Source {
	case SourceApp:
		r.Kind, r.Action, r.Outcome = c.vocab.KindName(k.Kind), c.vocab.ActionName(k.Action), c.vocab.OutcomeName(k.Outcome)
	case SourceBeacon:
		// On a beacon row 0 is "none": the seconds row has no kind, and a
		// signal may name no action, outcome or region.
		none := func(i uint8, name func(uint8) string) string {
			if i == 0 {
				return "none"
			}
			return name(i)
		}
		r.Kind = none(k.Kind, c.vocab.KindName)
		r.Action = none(k.Action, c.vocab.ActionName)
		r.Outcome = none(k.Outcome, c.vocab.OutcomeName)
		r.From, r.To, r.Via = c.vocab.RegionName(k.From), c.vocab.RegionName(k.To), c.vocab.ViaName(k.Via)
	}
	for d, name := range c.vocab.DimNames {
		if k.Dims[d] != 0 {
			if r.Dims == nil {
				r.Dims = map[string]string{}
			}
			r.Dims[name] = c.vocab.DimValueName(d, k.Dims[d])
		}
	}
	return r
}

// Overflowed is how many signals went to an overflow row, because the day's
// table was full, since the counter started.
func (c *Counter) Overflowed() uint64 {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.overflowed
}
