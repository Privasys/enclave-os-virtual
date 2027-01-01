package launcher

import (
	"context"
	"errors"
	"slices"
	"sync"
	"testing"
	"time"

	"go.uber.org/zap"

	"github.com/Privasys/enclave-os-virtual/internal/volume"
)

// fakeVolumes stands in for the volume manager and records each call.
type fakeVolumes struct {
	mu      sync.Mutex
	calls   []string
	opening int
	most    int // the most volumes opening at once
	info    volume.VolumeInfo
	err     error
	prepErr error
	entered chan string   // each open says it began
	release chan struct{} // and waits here, when set
}

func (f *fakeVolumes) note(call string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls = append(f.calls, call)
}

func (f *fakeVolumes) seen() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return slices.Clone(f.calls)
}

func volumeTestLauncher(t *testing.T, f *fakeVolumes) *Launcher {
	t.Helper()
	c, r, rel, res, cl, p := createVolume, removeVolume, releaseVolume, resizeVolume, closeVolume, prepareLoadVolume
	t.Cleanup(func() {
		createVolume, removeVolume, releaseVolume, resizeVolume, closeVolume, prepareLoadVolume = c, r, rel, res, cl, p
	})
	createVolume = func(_ *Launcher, name, _, _ string, _, _ bool) (*volume.VolumeInfo, error) {
		f.mu.Lock()
		f.calls = append(f.calls, "open "+name)
		f.opening++
		f.most = max(f.most, f.opening)
		f.mu.Unlock()
		if f.entered != nil {
			f.entered <- name
		}
		if f.release != nil {
			<-f.release
		}
		f.mu.Lock()
		defer f.mu.Unlock()
		f.opening--
		if f.err != nil {
			return nil, f.err
		}
		vi := f.info
		return &vi, nil
	}
	removeVolume = func(_ *Launcher, name string) error { f.note("remove " + name); return nil }
	releaseVolume = func(_ *Launcher, name string) error { f.note("release " + name); return nil }
	resizeVolume = func(_ *Launcher, name, _ string) error { f.note("resize " + name); return nil }
	closeVolume = func(_ *Launcher, name string) error { f.note("close " + name); return nil }
	prepareLoadVolume = func(*Launcher, LoadRequest, volumeKey, *appInsights, *loadVolume) error { return f.prepErr }
	l := New(Config{}, zap.NewNop())
	l.volMgr = &volume.Manager{}
	return l
}

func keyedLoad(name string) (LoadRequest, volumeKey) {
	return LoadRequest{Name: name, Storage: "1G", KeyHandle: name + "/v1"}, volumeKey{key: "aa11", reconstructed: true, proven: true}
}

// returnsSoon fails the test when f has not returned after a few seconds.
func returnsSoon(t *testing.T, what string, f func()) {
	t.Helper()
	done := make(chan struct{})
	go func() { f(); close(done) }()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal(what)
	}
}

// While volumes open, the launcher lock is free, and they open one at a time.
func TestVolumesOpenOneAtATimeWithTheLockFree(t *testing.T) {
	f := &fakeVolumes{entered: make(chan string, 3), release: make(chan struct{})}
	l := volumeTestLauncher(t, f)
	errs := make(chan error, 3)
	for _, name := range []string{"a", "b", "c"} {
		go func() {
			req, vk := keyedLoad(name)
			_, err := l.openLoadVolume(context.Background(), req, vk, nil)
			errs <- err
		}()
	}
	for range 3 {
		<-f.entered
		returnsSoon(t, "the launcher lock is held while a volume opens", func() { l.mu.Lock(); l.mu.Unlock() })
		select {
		case name := <-f.entered:
			t.Fatalf("%s began to open beside another volume", name)
		case <-time.After(50 * time.Millisecond):
		}
		f.release <- struct{}{}
	}
	for range 3 {
		if err := <-errs; err != nil {
			t.Fatal(err)
		}
	}
	if f.most != 1 {
		t.Fatalf("%d volumes opened at once", f.most)
	}
}

// A load cancelled while it waits for its turn opens nothing, and neither does
// one on a host that is shutting down.
func TestNoOpenAfterACancelOrAShutdown(t *testing.T) {
	f := &fakeVolumes{}
	l := volumeTestLauncher(t, f)
	req, vk := keyedLoad("app")
	ctx, cancel := context.WithCancelCause(context.Background())
	l.volumeOpenMu.Lock()
	got := make(chan error, 1)
	go func() { _, err := l.openLoadVolume(ctx, req, vk, nil); got <- err }()
	cancel(ErrLoadCancelled)
	l.volumeOpenMu.Unlock()
	if err := <-got; !errors.Is(err, ErrLoadCancelled) {
		t.Fatalf("a cancelled load: %v", err)
	}
	l.markShuttingDown()
	if _, err := l.openLoadVolume(context.Background(), req, vk, nil); err == nil {
		t.Fatal("a volume opened on a host that is shutting down")
	}
	if calls := f.seen(); len(calls) != 0 {
		t.Fatalf("calls %v", calls)
	}
}

// What a load opened is closed when the load fails; data under a vault key is
// never removed, and a volume open before the load stays open.
func TestAFailedLoadClosesWhatItOpened(t *testing.T) {
	for name, tc := range map[string]struct {
		info   volume.VolumeInfo
		handle string
		want   []string
	}{
		"opened by this load":     {handle: "app/v1", want: []string{"open app", "close app"}},
		"open before this load":   {handle: "app/v1", info: volume.VolumeInfo{WasOpen: true}, want: []string{"open app", "release app"}},
		"in use before this load": {handle: "app/v1", info: volume.VolumeInfo{WasOpen: true, WasMounted: true}, want: []string{"open app"}},
		"throwaway key":           {want: []string{"open app", "remove app"}},
	} {
		t.Run(name, func(t *testing.T) {
			req, vk := keyedLoad("app")
			req.KeyHandle = tc.handle

			// A failure after the volume was opened, in the rest of the load.
			f := &fakeVolumes{info: tc.info}
			l := volumeTestLauncher(t, f)
			v, err := l.openLoadVolume(context.Background(), req, vk, nil)
			if err != nil {
				t.Fatal(err)
			}
			l.closeLoadVolume(req, v.info, nil)
			if got := f.seen(); !slices.Equal(got, tc.want) {
				t.Errorf("later failure: %v, want %v", got, tc.want)
			}

			// A failure while the runtime prepares the volume.
			f = &fakeVolumes{info: tc.info, prepErr: errors.New("no room")}
			l = volumeTestLauncher(t, f)
			if _, err := l.openLoadVolume(context.Background(), req, vk, nil); err == nil {
				t.Fatal("the failure was lost")
			}
			if got := f.seen(); !slices.Equal(got, tc.want) {
				t.Errorf("failed preparation: %v, want %v", got, tc.want)
			}
			returnsSoon(t, "a failed load kept the volume's lock", l.lockVolume("app"))
		})
	}
}

// An open that fails, and a restore that fails, leave nothing open.
func TestAFailedOpenOrRestoreLeavesNothing(t *testing.T) {
	req, vk := keyedLoad("app")
	f := &fakeVolumes{err: errors.New("luksOpen failed")}
	l := volumeTestLauncher(t, f)
	if _, err := l.openLoadVolume(context.Background(), req, vk, nil); err == nil {
		t.Fatal("the failure was lost")
	}
	if got := f.seen(); !slices.Equal(got, []string{"open app"}) {
		t.Fatalf("a failed open: %v", got)
	}
	f = &fakeVolumes{}
	l = volumeTestLauncher(t, f)
	req.Restore = &RestoreSpec{} // no snapshot id: refused
	if _, err := l.openLoadVolume(context.Background(), req, vk, nil); err == nil {
		t.Fatal("the failed restore was lost")
	}
	if got := f.seen(); !slices.Equal(got, []string{"open app", "remove app"}) {
		t.Fatalf("a failed restore: %v", got)
	}
}

// A volume is not deleted while a load of its app is on its way; once that
// load is cancelled, the deletion waits for it to close what it opened.
func TestDeleteAndResizeWaitForALoad(t *testing.T) {
	f := &fakeVolumes{entered: make(chan string, 1), release: make(chan struct{})}
	l := volumeTestLauncher(t, f)
	req, vk := keyedLoad("app")
	ctx, cancel := context.WithCancelCause(context.Background())
	l.mu.Lock()
	if err := l.reserveLoadLocked("app", loadReservation{ctx: ctx}); err != nil {
		t.Fatal(err)
	}
	l.mu.Unlock()
	loaded := make(chan struct{})
	go func() {
		defer close(loaded)
		defer l.releaseLoad("app")
		v, err := l.openLoadVolume(ctx, req, vk, nil)
		if err != nil {
			t.Error(err)
			return
		}
		l.closeLoadVolume(req, v.info, nil)
	}()
	<-f.entered
	returnsSoon(t, "a deletion waited for a load nobody cancelled", func() {
		if err := l.VolumeDelete("app"); !errors.Is(err, ErrVolumeBusy) {
			t.Errorf("a deletion during a load: %v", err)
		}
	})
	cancel(ErrLoadCancelled)
	done := make(chan error, 2)
	go func() { done <- l.VolumeResize("app", "2G") }()
	go func() { done <- l.VolumeDelete("app") }()
	select {
	case err := <-done:
		t.Fatalf("a resize or deletion did not wait for the open: %v, calls %v", err, f.seen())
	case <-time.After(100 * time.Millisecond):
	}
	close(f.release)
	<-loaded
	for range 2 {
		if err := <-done; err != nil {
			t.Fatal(err)
		}
	}
	got := f.seen()
	if got[0] != "open app" || slices.Index(got, "remove app") < slices.Index(got, "close app") {
		t.Fatalf("calls %v; want the deletion after the close", got)
	}

	// A cancelled load that does not end in time is still refused.
	prev := cancelledLoadWait
	if prev > 10*time.Second {
		t.Errorf("a deletion waits %s; the control plane gives up after 15 s", prev)
	}
	cancelledLoadWait = 0
	t.Cleanup(func() { cancelledLoadWait = prev })
	l.mu.Lock()
	l.reserved["app"] = loadReservation{ctx: ctx}
	l.mu.Unlock()
	if err := l.VolumeDelete("app"); !errors.Is(err, ErrVolumeBusy) {
		t.Fatalf("a deletion beside a load that has not ended: %v", err)
	}
}
