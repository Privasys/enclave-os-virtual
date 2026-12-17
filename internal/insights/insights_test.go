package insights

import (
	"errors"
	"strings"
	"sync"
	"testing"
	"time"
)

// memFile is an in-memory File that can be told to fail after n writes, to
// simulate a crash in the middle of a slot write.
type memFile struct {
	mu        sync.Mutex
	b         []byte
	failAfter int // writes left before failing; -1 never
}

func newMemFile(size int64) *memFile { return &memFile{b: make([]byte, size), failAfter: -1} }

var errCrash = errors.New("crash")

func (m *memFile) ReadAt(p []byte, off int64) (int, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	return copy(p, m.b[off:off+int64(len(p))]), nil
}

func (m *memFile) WriteAt(p []byte, off int64) (int, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.failAfter == 0 {
		return 0, errCrash
	}
	if m.failAfter > 0 {
		m.failAfter--
	}
	if off+int64(len(p)) > int64(len(m.b)) {
		return 0, errors.New("write past the reserved size")
	}
	return copy(m.b[off:], p), nil
}

func (m *memFile) Sync() error { return nil }

func testVocab(t *testing.T, rows int) *Vocab {
	t.Helper()
	b, err := ParseBlock([]byte(`{"vocabulary":3,"routes":["/","/documents/:id","/reports"],
		"dimensions":{"role":["viewer","editor","auditor"],"plan":["free","team"]},
		"events":{"kinds":["open","export"],"actions":["csv","pdf"],"outcomes":["done","failed"]},
		"beacon":true,"rows_per_slot":` + itoa(rows) + `}`))
	if err != nil {
		t.Fatal(err)
	}
	v, err := Compile(b)
	if err != nil {
		t.Fatal(err)
	}
	return v
}

func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	s := ""
	for n > 0 {
		s = string(rune('0'+n%10)) + s
		n /= 10
	}
	return s
}

func TestCompileRefusesBadBlocks(t *testing.T) {
	bad := map[string]string{
		"value breaks the word rule":     `{"vocabulary":1,"dimensions":{"role":["Admin"]}}`,
		"email as a value":               `{"vocabulary":1,"dimensions":{"role":["a@b.c"]}}`,
		"route with a dot":               `{"vocabulary":1,"routes":["/a.html"]}`,
		"duplicate value":                `{"vocabulary":1,"events":{"kinds":["open","open"]}}`,
		"five dimensions":                `{"vocabulary":1,"dimensions":{"a":["x"],"b":["x"],"c":["x"],"d":["x"],"e":["x"]}}`,
		"rows too many":                  `{"vocabulary":1,"rows_per_slot":20001}`,
		"lists other than configuration": `{"lists":"elsewhere","vocabulary":1}`,
	}
	for name, raw := range bad {
		b, err := ParseBlock([]byte(raw))
		if err == nil {
			_, err = Compile(b)
		}
		if err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	if _, err := ParseBlock([]byte(`{"vocabulary":1,"surprise":true}`)); err == nil {
		t.Error("an unknown field was accepted")
	}
	b, _ := ParseBlock([]byte(`{"lists":"configuration"}`))
	if !b.FromConfiguration() {
		t.Error("lists: configuration not recognised")
	}
	// The error never repeats the offending value.
	b, _ = ParseBlock([]byte(`{"vocabulary":1,"dimensions":{"role":["someone@example.com"]}}`))
	if _, err := Compile(b); err == nil || strings.Contains(err.Error(), "example") {
		t.Errorf("error leaks the value or is missing: %v", err)
	}
}

func TestRoutesAndHeader(t *testing.T) {
	v := testVocab(t, 100)
	cases := map[string]string{
		"/":                  "/",
		"/documents/42":      "/documents/:id",
		"/documents/42/":     "/documents/:id",
		"/documents/42?x=1":  "/documents/:id",
		"/documents":         "other",
		"/documents/42/edit": "other",
		"/reports":           "/reports",
		"/settings":          "other",
	}
	for path, want := range cases {
		if got := v.RouteName(v.MatchRoute(path)); got != want {
			t.Errorf("%s: %s, want %s", path, got, want)
		}
	}
	dims, ok := v.ParseDimensionsHeader("role=auditor; plan=team")
	if !ok || v.DimValueName(v.DimIndex("role"), dims[v.DimIndex("role")]) != "auditor" || v.DimValueName(v.DimIndex("plan"), dims[v.DimIndex("plan")]) != "team" {
		t.Fatalf("header not read: %v %v", dims, ok)
	}
	for _, h := range []string{"role=admin", "colour=red", "role=viewer; role=editor", "role", strings.Repeat("x", 600)} {
		if _, ok := v.ParseDimensionsHeader(h); ok {
			t.Errorf("%q accepted", h)
		}
	}
}

func TestFixedSizeAndOverflow(t *testing.T) {
	v := testVocab(t, 4)
	f := newMemFile(FileSize(4))
	s, err := Format(f, 4)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 12, 15, 10, 0, 0, 0, time.UTC)
	c, _ := NewCounter(s, v, func() time.Time { return now })
	for r := uint8(1); r <= 3; r++ {
		for i := 0; i < 6; i++ {
			c.Add(Key{Source: SourceRequest, Route: r, Status: 2}, Counters{Count: 1}, "s"+itoa(i))
		}
	}
	// The table holds rows-1 = 3 keys; a fourth goes to the overflow row.
	c.Add(Key{Source: SourceRequest, Route: 0, Status: 5}, Counters{Count: 1}, "x")
	if err := c.Flush(); err != nil {
		t.Fatal(err)
	}
	if int64(len(f.b)) != FileSize(4) {
		t.Fatal("the store grew")
	}
	rows, q, err := c.Read(1, 0)
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) != 3 || q.Overflow != 1 || c.Overflowed() != 1 {
		t.Fatalf("rows %d overflow %d", len(rows), q.Overflow)
	}
	if FileSize(1000) > 7_000_000 || FileSize(20000) > 125_000_000 {
		t.Errorf("sizes beyond the plan: %d, %d", FileSize(1000), FileSize(20000))
	}
}

func TestThresholdHoldsAndNeverFeedsTotals(t *testing.T) {
	v := testVocab(t, 100)
	f := newMemFile(FileSize(100))
	s, _ := Format(f, 100)
	day0 := time.Date(2026, 1, 1, 12, 0, 0, 0, time.UTC)
	now := day0
	c, _ := NewCounter(s, v, func() time.Time { return now })
	pass := Key{Source: SourceRequest, Route: 1, Status: 2}
	held := Key{Source: SourceRequest, Route: 2, Status: 2}
	for i := 0; i < 5; i++ {
		c.Add(pass, Counters{Count: 2}, "p"+itoa(i))
	}
	for i := 0; i < 4; i++ {
		c.Add(held, Counters{Count: 100}, "h"+itoa(i))
	}
	// The same sender many times counts once.
	for i := 0; i < 50; i++ {
		c.Add(held, Counters{Count: 1}, "h0")
	}
	rows, q, _ := c.Read(1, 0)
	if len(rows) != 1 || rows[0].Route != "/" || rows[0].Senders != 5 || q.Held != 1 {
		t.Fatalf("rows %+v quality %+v", rows, q)
	}
	// 90 days later the day is folded into its week: the held row must not
	// reach the weekly slot.
	now = day0.Add(90 * 24 * time.Hour)
	c.Add(pass, Counters{Count: 1}, "later")
	c.Flush()
	week := WeekOf(dayOf(day0))
	wt, err := s.readSlot(WeeklySlot(week))
	if err != nil {
		t.Fatal(err)
	}
	if len(wt.keys) != 1 || wt.keys[0].Route != 1 || wt.counters[0].Count != 10 {
		t.Fatalf("weekly slot %+v %+v", wt.keys, wt.counters)
	}
}

func TestRestartFailsSafe(t *testing.T) {
	v := testVocab(t, 100)
	f := newMemFile(FileSize(100))
	s, _ := Format(f, 100)
	now := time.Date(2026, 3, 3, 9, 0, 0, 0, time.UTC)
	clock := func() time.Time { return now }
	c, _ := NewCounter(s, v, clock)
	k := Key{Source: SourceRequest, Route: 1, Status: 2}
	for i := 0; i < 3; i++ {
		c.Add(k, Counters{Count: 1}, "a"+itoa(i))
	}
	c.Flush()
	s2, err := Open(f, 100)
	if err != nil {
		t.Fatal(err)
	}
	c2, _ := NewCounter(s2, v, clock)
	// Two new senders after the restart: the union could be 5, but the sets
	// were lost, so the row must not pass on a sum.
	for i := 0; i < 2; i++ {
		c2.Add(k, Counters{Count: 1}, "b"+itoa(i))
	}
	rows, q, _ := c2.Read(1, 0)
	if len(rows) != 0 || q.Held != 1 {
		t.Fatalf("a restart let a row pass: %+v %+v", rows, q)
	}
	_, _, _ = rows, q, c2
}

func TestCrashDuringSlotWrite(t *testing.T) {
	v := testVocab(t, 50)
	now := time.Date(2026, 5, 5, 5, 0, 0, 0, time.UTC)
	clock := func() time.Time { return now }
	k := Key{Source: SourceRequest, Route: 1, Status: 2}
	// Fail at every write position of a flush; the store must reopen to
	// either the old day or the new one.
	for crashAt := 0; crashAt < 6; crashAt++ {
		f := newMemFile(FileSize(50))
		s, _ := Format(f, 50)
		c, _ := NewCounter(s, v, clock)
		for i := 0; i < 5; i++ {
			c.Add(k, Counters{Count: 1}, "s"+itoa(i))
		}
		c.Flush()
		c.Add(k, Counters{Count: 1}, "s9")
		f.failAfter = crashAt
		_ = c.Flush()
		f.failAfter = -1
		s2, err := Open(f, 50)
		if err != nil {
			t.Fatalf("crash at %d: reopen: %v", crashAt, err)
		}
		tb, err := s2.Day(dayOf(now))
		if err != nil {
			t.Fatalf("crash at %d: %v", crashAt, err)
		}
		if len(tb.keys) != 1 || (tb.counters[0].Count != 5 && tb.counters[0].Count != 6) {
			t.Fatalf("crash at %d: torn slot %+v", crashAt, tb.counters)
		}
	}
}

func TestOtherVocabularyNeverMerged(t *testing.T) {
	v := testVocab(t, 100)
	f := newMemFile(FileSize(100))
	s, _ := Format(f, 100)
	now := time.Date(2026, 7, 1, 0, 0, 1, 0, time.UTC)
	c, _ := NewCounter(s, v, func() time.Time { return now })
	k := Key{Source: SourceRequest, Route: 1, Status: 2}
	for i := 0; i < 5; i++ {
		c.Add(k, Counters{Count: 1}, "s"+itoa(i))
	}
	c.Flush()
	v2 := *v
	v2.Version = 4
	c2, _ := NewCounter(s, &v2, func() time.Time { return now })
	rows, q, _ := c2.Read(1, 0)
	if len(rows) != 0 || q.Other != 1 {
		t.Fatalf("rows of another vocabulary were shown: %+v %+v", rows, q)
	}
}

func TestUnreadableStore(t *testing.T) {
	f := newMemFile(FileSize(10))
	if _, err := Open(f, 10); !errors.Is(err, ErrUnreadable) {
		t.Fatalf("a blank file opened: %v", err)
	}
	Format(f, 10)
	if _, err := Open(f, 20); !errors.Is(err, ErrUnreadable) {
		t.Fatalf("a store of another geometry opened: %v", err)
	}
}
