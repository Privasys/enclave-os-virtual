package launcher

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"strconv"
	"sync"
	"time"

	"github.com/Privasys/enclave-os-virtual/internal/container"
)

// Load identity: every load the manager starts, sent by the control plane or
// replayed at boot, gets an id "<boot_id>-<n>", and every status entry says
// which load it describes. The control plane then graduates or fails exactly
// the load it sent, never on a stale entry from the instance before it or
// from the host before a reboot (m1, 2026-12-17). Ids are not secrets; the
// status is read over the attested dial.

// loadMark is the load an entry describes and when it reached that state.
type loadMark struct {
	id string
	at time.Time
}

type loadIDKey struct{}

var (
	bootIDOnce sync.Once
	bootID     string
)

// BootID is this manager's start: 16 random bytes in hex, new at every start,
// so a load id from an earlier boot can never match one from this boot.
func BootID() string {
	bootIDOnce.Do(func() {
		b := make([]byte, 16)
		if _, err := rand.Read(b); err != nil {
			panic("launcher: no randomness for the boot id: " + err.Error())
		}
		bootID = hex.EncodeToString(b)
	})
	return bootID
}

// nextLoadIDLocked returns the next load id of this boot. Caller holds failMu.
func (l *Launcher) nextLoadIDLocked() string {
	l.loadCounter++
	return BootID() + "-" + strconv.FormatUint(l.loadCounter, 10)
}

// LoadIDFrom is the id of the load ctx belongs to (AnnounceLoad), or "".
func LoadIDFrom(ctx context.Context) string {
	if ctx == nil {
		return ""
	}
	id, _ := ctx.Value(loadIDKey{}).(string)
	return id
}

// noteLoadedLocked records that the load id loaded name, and clears any
// failure recorded for it. Caller holds failMu.
func (l *Launcher) noteLoadedLocked(name, id string) {
	delete(l.failures, name)
	delete(l.failMarks, name)
	if l.loadedMarks == nil {
		l.loadedMarks = make(map[string]loadMark)
	}
	l.loadedMarks[name] = loadMark{id: id, at: time.Now().UTC()}
}

// MarkLoadFailed is MarkFailed for the load ctx belongs to: the failure is
// reported under that load's id.
func (l *Launcher) MarkLoadFailed(ctx context.Context, name, reason string) {
	l.failMu.Lock()
	if l.failMarks == nil {
		l.failMarks = make(map[string]loadMark)
	}
	l.failMarks[name] = loadMark{id: LoadIDFrom(ctx), at: time.Now().UTC()}
	l.failMu.Unlock()
	l.MarkFailed(name, reason)
}

func rfc3339(t time.Time) string {
	if t.IsZero() {
		return ""
	}
	return t.UTC().Format(time.RFC3339Nano)
}

// markEntryLocked sets which load a container's status entry describes:
// a failed entry, the load that failed; a pulling or pending one, the load on
// its way; otherwise the load that loaded it. Caller holds failMu.
func (l *Launcher) markEntryLocked(cs *ContainerStatus, name string) {
	switch cs.Status {
	case string(container.StatusFailed):
		if m, ok := l.failMarks[name]; ok {
			cs.LoadID, cs.FailedAt = m.id, rfc3339(m.at)
			return
		}
	case string(container.StatusPulling), string(container.StatusPending):
		if p := l.loading[name]; p != nil {
			cs.LoadID = p.loadID
			return
		}
	}
	if m, ok := l.loadedMarks[name]; ok {
		cs.LoadID, cs.LoadedAt = m.id, rfc3339(m.at)
	}
}

func (l *Launcher) markShuttingDown() {
	l.shuttingDownSince.CompareAndSwap(0, time.Now().UnixNano())
}

// ShuttingDown reports whether the manager is stopping its containers for a
// shutdown, and since when. While it is, the manager answers its status and
// any new load with 503: the containers it stops are not missing apps.
func (l *Launcher) ShuttingDown() (bool, time.Time) {
	n := l.shuttingDownSince.Load()
	if n == 0 {
		return false, time.Time{}
	}
	return true, time.Unix(0, n).UTC()
}

// MarkShuttingDownForTest sets the shutdown flag as SIGTERM would. Tests only.
func MarkShuttingDownForTest(l *Launcher) { l.markShuttingDown() }
