package launcher

import (
	"context"
	"path/filepath"
	"testing"
	"time"

	"github.com/Privasys/enclave-os-virtual/internal/vaultkey"
	"go.uber.org/zap"
)

func keyExportableTestLauncher(t *testing.T) (*Launcher, chan string) {
	t.Helper()
	prevPath, prevRead, prevHook := keyPredecessorPath, keyExportableRead, keyExportableApplied
	keyPredecessorPath = filepath.Join(t.TempDir(), "pred.json")
	applied := make(chan string, 8)
	keyExportableApplied = func(name string) { applied <- name }
	t.Cleanup(func() { keyPredecessorPath, keyExportableRead, keyExportableApplied = prevPath, prevRead, prevHook })
	return &Launcher{
		log:               zap.NewNop(),
		keyExportable:     make(map[string]*bool),
		exportablePending: make(map[string]uint64),
	}, applied
}

func waitApplied(t *testing.T, applied chan string) {
	t.Helper()
	select {
	case <-applied:
	case <-time.After(5 * time.Second):
		t.Fatal("the 6.2 read was never applied")
	}
}

var exportTestAppID = []byte{0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef, 0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef}

// A slow 6.2 read does not hold the launcher lock, 6.2 is left out while it
// runs, and its answer is applied once it comes.
func TestKeyExportableReadDoesNotHoldTheLock(t *testing.T) {
	l, applied := keyExportableTestLauncher(t)
	release := make(chan struct{})
	keyExportableRead = func(context.Context, *zap.Logger, vaultkey.Config, string, []byte, []byte, []vaultkey.Predecessor, time.Time) (bool, error) {
		<-release
		return false, nil
	}
	yes := true
	l.keyExportable["c"] = &yes // an earlier generation's value

	l.mu.Lock()
	l.refreshKeyExportable("c", vaultkey.Config{}, "h/v2", nil, exportTestAppID)
	l.mu.Unlock()

	locked := make(chan struct{})
	go func() { l.mu.Lock(); l.mu.Unlock(); close(locked) }()
	select {
	case <-locked:
	case <-time.After(2 * time.Second):
		t.Fatal("the launcher lock is held during the 6.2 read")
	}
	l.mu.Lock()
	_, present := l.keyExportable["c"]
	l.mu.Unlock()
	if present {
		t.Fatal("6.2 kept the earlier generation's value while the new one was read")
	}

	close(release)
	waitApplied(t, applied)
	l.mu.Lock()
	defer l.mu.Unlock()
	if v := l.keyExportable["c"]; v == nil || *v {
		t.Fatalf("6.2 = %v, want false", v)
	}
}

// When a newer generation's read starts before an older one answers, only the
// newer answer is applied; an unload drops a read in flight.
func TestKeyExportableNewerReadWins(t *testing.T) {
	l, applied := keyExportableTestLauncher(t)
	release := map[string]chan struct{}{"h/v2": make(chan struct{}), "h/v3": make(chan struct{})}
	keyExportableRead = func(_ context.Context, _ *zap.Logger, _ vaultkey.Config, handle string, _ []byte, _ []byte, _ []vaultkey.Predecessor, _ time.Time) (bool, error) {
		<-release[handle]
		return handle == "h/v2", nil // the old generation says exportable
	}

	l.mu.Lock()
	l.refreshKeyExportable("c", vaultkey.Config{}, "h/v2", nil, exportTestAppID)
	l.refreshKeyExportable("c", vaultkey.Config{}, "h/v3", nil, exportTestAppID)
	l.mu.Unlock()

	close(release["h/v3"])
	waitApplied(t, applied)
	close(release["h/v2"])
	waitApplied(t, applied)
	l.mu.Lock()
	if v := l.keyExportable["c"]; v == nil || *v {
		t.Fatalf("6.2 = %v, want the newer generation's false", v)
	}
	l.mu.Unlock()

	// An unload while a read is in flight: nothing is applied after it.
	gate := make(chan struct{})
	release["h/v4"] = gate
	l.mu.Lock()
	l.refreshKeyExportable("c", vaultkey.Config{}, "h/v4", nil, exportTestAppID)
	delete(l.keyExportable, "c")
	delete(l.exportablePending, "c")
	l.mu.Unlock()
	close(gate)
	waitApplied(t, applied)
	l.mu.Lock()
	defer l.mu.Unlock()
	if _, ok := l.keyExportable["c"]; ok {
		t.Fatal("a read for an unloaded container was applied")
	}
}
