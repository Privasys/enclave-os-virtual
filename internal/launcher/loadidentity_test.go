package launcher

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"go.uber.org/zap"

	"github.com/Privasys/enclave-os-virtual/internal/container"
)

func entryOf(t *testing.T, l *Launcher, name string) ContainerStatus {
	t.Helper()
	for _, cs := range l.StatusReport() {
		if cs.Name == name {
			return cs
		}
	}
	t.Fatalf("%s: not in the status report", name)
	return ContainerStatus{}
}

// Every load gets its own id under this boot, and the status says which load
// each entry describes: the one on its way, the one that failed, the one
// that loaded. A later load of the same name never reports an earlier id.
func TestLoadIdentityInStatus(t *testing.T) {
	l := New(Config{}, zap.NewNop())
	boot := BootID()
	if len(boot) != 32 || BootID() != boot {
		t.Fatalf("boot id %q", boot)
	}

	ctx1, done1 := l.AnnounceLoad("app", "img@sha256:1")
	id1 := LoadIDFrom(ctx1)
	if !strings.HasPrefix(id1, boot+"-") {
		t.Fatalf("load id %q", id1)
	}
	if e := entryOf(t, l, "app"); e.Status != "pulling" || e.LoadID != id1 || e.BootID != boot {
		t.Fatalf("pending entry %+v", e)
	}

	// The load fails (a boot replay or a sent load alike): reported failed,
	// with the reason, under its id.
	l.MarkLoadFailed(ctx1, "app", "launcher: app: mkdir: operation not permitted")
	done1()
	e := entryOf(t, l, "app")
	if e.Status != "failed" || e.LoadID != id1 || e.FailedAt == "" || !strings.Contains(e.Error, "operation not permitted") {
		t.Fatalf("failed entry %+v", e)
	}

	// The next load has a new id; while it is on its way, the report names
	// it, never the failed one.
	ctx2, done2 := l.AnnounceLoad("app", "img@sha256:1")
	defer done2()
	id2 := LoadIDFrom(ctx2)
	if id2 == id1 || !strings.HasPrefix(id2, boot+"-") {
		t.Fatalf("second id %q after %q", id2, id1)
	}

	// Once loaded, a container's entry carries the load that loaded it.
	l.failMu.Lock()
	l.noteLoadedLocked("app", id2)
	cs := ContainerStatus{Name: "app", Status: string(container.StatusHealthy)}
	l.markEntryLocked(&cs, "app")
	l.failMu.Unlock()
	if cs.LoadID != id2 || cs.LoadedAt == "" || cs.FailedAt != "" {
		t.Fatalf("loaded entry %+v", cs)
	}
	if e := entryOf(t, l, "app"); e.Status == "failed" {
		t.Fatalf("a load that succeeded still reports the failure: %+v", e)
	}

	// An unload forgets both.
	l.clearFailure("app")
	l.failMu.Lock()
	_, loaded := l.loadedMarks["app"]
	_, failed := l.failMarks["app"]
	l.failMu.Unlock()
	if loaded || failed {
		t.Fatal("an unloaded container keeps its load marks")
	}
}

// A load with no announced id (an old caller) still reports, without an id.
func TestMarkLoadFailedWithoutAnID(t *testing.T) {
	l := New(Config{}, zap.NewNop())
	l.MarkLoadFailed(context.Background(), "x", errors.New("boom").Error())
	if e := entryOf(t, l, "x"); e.Status != "failed" || e.LoadID != "" || e.Error != "boom" {
		t.Fatalf("%+v", e)
	}
}

// A volume that got an empty filesystem says so in every state of its
// container, a failed load included, and a later load that only attaches the
// volume does not hide it.
func TestVolumeFormattedAtInStatus(t *testing.T) {
	l := &Launcher{}
	entry := func(name, status string) string {
		cs := ContainerStatus{Name: name, Status: status}
		l.failMu.Lock()
		defer l.failMu.Unlock()
		l.markEntryLocked(&cs, name)
		return cs.VolumeFormattedAt
	}
	at := time.Date(2026, 12, 30, 20, 0, 0, 0, time.UTC)
	l.noteVolumeFormatted("app", at)
	l.noteVolumeFormatted("app", time.Time{})
	l.noteVolumeFormatted("other", time.Time{})
	for _, s := range []string{"running", "failed", "pulling"} {
		if got := entry("app", s); got != "2026-12-30T20:00:00Z" {
			t.Errorf("%s: %q", s, got)
		}
		if got := entry("other", s); got != "" {
			t.Errorf("an attached volume, %s: %q", s, got)
		}
	}
}
