package launcher

// Opening a load's volume without the launcher lock.
//
// An open takes seconds (a memory-hard key derivation, sometimes a format or
// a restore), and every app's call to the manager reads launcher state under
// l.mu. So Load opens the volume before it takes l.mu, and these take its
// place for the volume alone:
//
//   - the load's reservation (loadreserve.go): one load per name, and no
//     deletion of a volume while a load of its app is on its way;
//   - lockVolume, one lock per volume name: an open, the undoing of one, a
//     resize and a deletion never touch the same volume at once;
//   - volumeOpenMu: one volume opens at a time on the host, for the memory
//     each key derivation takes.
//
// Order: lockVolume, then volumeOpenMu or l.mu. Nothing takes lockVolume while
// it holds l.mu.

import (
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"sync"
	"time"

	"go.uber.org/zap"

	"github.com/Privasys/enclave-os-virtual/internal/oids"
	"github.com/Privasys/enclave-os-virtual/internal/volume"
)

// The volume manager's calls; tests replace them (the real ones run
// cryptsetup and LVM). closeVolume is in egressplan.go.
var (
	createVolume = func(l *Launcher, name, size, key string, expectExisting, keyProven bool) (*volume.VolumeInfo, error) {
		return l.volMgr.Create(name, size, key, expectExisting, keyProven)
	}
	removeVolume  = func(l *Launcher, name string) error { return l.volMgr.Remove(name) }
	releaseVolume = func(l *Launcher, name string) error { return l.volMgr.Release(name) }
	resizeVolume  = func(l *Launcher, name, size string) error { return l.volMgr.Resize(name, size) }
)

// ErrVolumeBusy reports that a load of the volume's app is on its way.
var ErrVolumeBusy = errors.New("a load of this container is on its way")

// cancelledLoadWait bounds how long a deletion waits for a load that was
// cancelled to close what it opened. The control plane waits 15 s for the
// whole deletion and then takes the host for gone, so this leaves time for the
// refusal, or the removal itself, to reach it.
var cancelledLoadWait = 10 * time.Second

// lockVolume takes the lock of one volume name and returns its release.
func (l *Launcher) lockVolume(name string) (release func()) {
	l.volumeLocksMu.Lock()
	if l.volumeLocks == nil {
		l.volumeLocks = make(map[string]*sync.Mutex)
	}
	m := l.volumeLocks[name]
	if m == nil {
		m = &sync.Mutex{}
		l.volumeLocks[name] = m
	}
	l.volumeLocksMu.Unlock()
	m.Lock()
	return m.Unlock
}

// loadVolume is the volume a load opened, and what was prepared on it.
type loadVolume struct {
	info       *volume.VolumeInfo
	holderWrap []byte
}

// openLoadVolume opens (or creates, or restores) req's volume and prepares the
// runtime's directories on it. Called without l.mu, by the load that holds the
// name's reservation. On an error nothing it opened stays open.
func (l *Launcher) openLoadVolume(ctx context.Context, req LoadRequest, vk volumeKey, appIns *appInsights) (*loadVolume, error) {
	defer l.lockVolume(req.Name)()
	// A restore creates the volume afresh with the app's existing key: the
	// data the key implies is about to come from the backup, not the disk.
	// So does a first deploy on an owner-created key (NewVolume).
	vi, err := l.createInTurn(ctx, req, vk.key, vk.reconstructed && req.Restore == nil && !req.NewVolume, vk.key == "" || vk.proven)
	if err != nil {
		return nil, err
	}
	// Before anything else can fail: a volume that was given an empty
	// filesystem says so in the status, whatever becomes of this load.
	l.noteVolumeFormatted(req.Name, vi.FormattedAt)
	v := &loadVolume{info: vi}
	if req.Restore != nil {
		if err := l.restoreVolume(ctx, req, vk.key, vi.MountPath); err != nil {
			// The volume was created for this restore and holds nothing
			// else: remove it, so a retry starts from an absent volume.
			if rerr := removeVolume(l, req.Name); rerr != nil {
				l.log.Error("restore failed and its fresh volume could not be removed",
					zap.String("container", req.Name), zap.Error(rerr))
			}
			return nil, err
		}
	}
	if err := prepareLoadVolume(l, req, vk, appIns, v); err != nil {
		l.closeLoadVolumeLocked(req, vi, appIns)
		return nil, err
	}
	return v, nil
}

// createInTurn opens the volume once no other one is being opened, unless the
// load was cancelled or the host began to shut down meanwhile.
func (l *Launcher) createInTurn(ctx context.Context, req LoadRequest, key string, expectExisting, keyProven bool) (*volume.VolumeInfo, error) {
	l.volumeOpenMu.Lock()
	defer l.volumeOpenMu.Unlock()
	if ctx.Err() != nil {
		return nil, fmt.Errorf("launcher: %s: %w", req.Name, context.Cause(ctx))
	}
	if down, _ := l.ShuttingDown(); down {
		return nil, fmt.Errorf("launcher: %s: the host is shutting down; its volume was not opened", req.Name)
	}
	vi, err := createVolume(l, req.Name, req.Storage, key, expectExisting, keyProven)
	if err != nil {
		return nil, fmt.Errorf("launcher: failed to create encrypted volume: %w", err)
	}
	return vi, nil
}

// prepareLoadVolume is prepareVolumeDirs; tests replace it (the real one needs
// a mounted ext4 volume).
var prepareLoadVolume = (*Launcher).prepareVolumeDirs

// prepareVolumeDirs makes what the runtime keeps on an open volume.
func (l *Launcher) prepareVolumeDirs(req LoadRequest, vk volumeKey, appIns *appInsights, v *loadVolume) error {
	mount := v.info.MountPath
	// The runtime's directory on the volume, for every app with one: the
	// container masks it (container.MaskedDataStore), and the mask covers
	// only a directory that exists, so it is made (or set right) first.
	var moved []string
	if err := volumeRootMutable(mount, func() error {
		var perr error
		moved, perr = insightsPrepareDir(mount)
		return perr
	}); err != nil {
		return fmt.Errorf("launcher: %s: the runtime directory on the volume: %w", req.Name, err)
	}
	for _, m := range moved {
		l.log.Warn("runtime directory on the volume moved aside", zap.String("container", req.Name), zap.String("why", m))
	}
	// The insights store, on the volume just opened, for lists the
	// manifest names; lists from the configuration wait for it (§3).
	if appIns != nil && appIns.vocab != nil {
		if err := l.openInsightsStore(req.Name, mount, appIns); err != nil {
			return err
		}
	}
	// Holder folders (holderfolders.go): the layout an app_storage
	// declaration needs, or a failed load.
	var err error
	v.holderWrap, err = l.enableHolderFolders(req.Name, req.ResourceDecls, vk.holder, hex.EncodeToString(oids.IDBytes(req.AppId)))
	return err
}

// closeLoadVolume closes what a load that failed or was cancelled had opened.
// Called without l.mu, while the name is still reserved to that load.
func (l *Launcher) closeLoadVolume(req LoadRequest, vi *volume.VolumeInfo, appIns *appInsights) {
	defer l.lockVolume(req.Name)()
	l.closeLoadVolumeLocked(req, vi, appIns)
}

// closeLoadVolumeLocked is closeLoadVolume with the volume's lock held. Data
// under a vault key is never removed, and a volume that was open before this
// load stays open: it may have been left so because its key could not be
// rebuilt (keepvolume.go). A volume with a throwaway key goes with the load,
// since nothing can open it again.
func (l *Launcher) closeLoadVolumeLocked(req LoadRequest, vi *volume.VolumeInfo, appIns *appInsights) {
	appIns.close() // an open file keeps the filesystem busy
	var err error
	switch {
	case req.KeyHandle == "":
		err = removeVolume(l, req.Name)
	case vi.WasMounted:
		return
	case vi.WasOpen:
		err = releaseVolume(l, req.Name)
	default:
		err = closeVolume(l, req.Name)
	}
	if err != nil {
		l.log.Error("the volume of a load that did not finish could not be closed",
			zap.String("container", req.Name), zap.Error(err))
	}
}

// waitForCancelledLoad returns once no load of name is on its way. It waits
// only for a load that was already cancelled; any other is ErrVolumeBusy.
func (l *Launcher) waitForCancelledLoad(name string) error {
	deadline := time.Now().Add(cancelledLoadWait)
	for {
		l.mu.RLock()
		r, reserved := l.reserved[name]
		l.mu.RUnlock()
		if !reserved {
			return nil
		}
		if r.ctx == nil || r.ctx.Err() == nil || time.Now().After(deadline) {
			return fmt.Errorf("launcher: container %q: %w; stop it, or retry once the load has ended", name, ErrVolumeBusy)
		}
		time.Sleep(50 * time.Millisecond)
	}
}
