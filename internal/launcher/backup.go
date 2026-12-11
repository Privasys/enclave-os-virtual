package launcher

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"time"

	"go.uber.org/zap"

	"github.com/Privasys/enclave-os-virtual/internal/backup"
	"github.com/Privasys/enclave-os-virtual/internal/oids"
	"github.com/Privasys/enclave-os-virtual/internal/vaultkey"
)

// backupTimeout bounds one backup job end to end (snapshot, upload,
// maintenance). The snapshot's copy-on-write area also bounds how long a
// backup can safely read a busy volume.
const backupTimeout = 6 * time.Hour

// BackupRequest asks for a content backup of a running, vault-backed
// container's volume, or for its list of backups. The vault addressing fields
// mirror RotateRequest's: deployment plumbing the platform re-supplies,
// untrusted (each vault is verified by attestation at dial time), never secret.
// The target's bucket credentials are secret and live only in this request and
// the job that uses them.
type BackupRequest struct {
	Name  string `json:"name"`
	AppId string `json:"app_id,omitempty"`

	// KeyHandle is the volume's current vault key handle: the owner's key, which
	// opens the volume and from which the repository password is derived
	// (backup.RepositoryPassword). One key per app for both.
	KeyHandle string `json:"key_handle"`

	VaultEndpoints         []string `json:"vault_endpoints,omitempty"`
	VaultMrenclave         string   `json:"vault_mrenclave,omitempty"`
	VaultAttestationServer string   `json:"vault_attestation_server,omitempty"`

	Target    backup.Target    `json:"target"`
	Retention backup.Retention `json:"retention,omitempty"`
	// Description is recorded on the snapshot (e.g. "scheduled", "manual").
	Description string `json:"description,omitempty"`
}

// RestoreSpec names the backup a load fills the app's volume from. The
// repository is the app's own: its password derives from the app's key, so
// only this app's approved measurements (or the owner, holding the key) can
// read it.
type RestoreSpec struct {
	// SnapshotID is the snapshot to restore, or "latest".
	SnapshotID string        `json:"snapshot_id"`
	Target     backup.Target `json:"target"`
}

// restoreVolume fills the freshly created, mounted volume from the backup the
// request names. Runs inside Load, before the container starts, so the app
// never sees a half-restored volume. volumeKey is the key Load just opened the
// volume with.
func (l *Launcher) restoreVolume(ctx context.Context, req LoadRequest, volumeKey, mountPath string) error {
	rs := req.Restore
	if rs.SnapshotID == "" {
		return fmt.Errorf("launcher: restore: snapshot_id is required")
	}
	password, err := backup.RepositoryPassword(volumeKey)
	if err != nil {
		return fmt.Errorf("launcher: restore: %w", err)
	}
	// Not serialised with backups (backupRun): Load holds the launcher lock,
	// so waiting here for another app's long backup would stall every load on
	// the host. A restore and a backup never touch the same volume (a restore
	// needs it absent, a backup needs the app loaded).
	snap, err := l.backupRunner.Restore(ctx, req.Name, password, rs.Target, rs.SnapshotID, mountPath)
	if err != nil {
		return fmt.Errorf("launcher: restore: %w", err)
	}
	l.log.Info("volume restored from backup", zap.String("container", req.Name),
		zap.String("snapshot", snap.ID), zap.Time("taken_at", snap.StartTime),
		zap.Int64("size_bytes", snap.SizeBytes), zap.Int64("files", snap.Files))
	return nil
}

// BackupPolicy is an app's backup schedule.
type BackupPolicy struct {
	// IntervalMinutes between scheduled backups (e.g. 60 hourly, 1440 daily).
	IntervalMinutes int              `json:"interval_minutes"`
	Retention       backup.Retention `json:"retention,omitempty"`
	Target          backup.Target    `json:"target"`
}

// minBackupInterval keeps a mistyped schedule from turning into a backup loop.
const minBackupInterval = 15 * time.Minute

// scheduledBackup is one app's schedule, with what a job needs from its load.
type scheduledBackup struct {
	policy  BackupPolicy
	req     BackupRequest
	nextRun time.Time
}

// backupRequestFor builds the job request a schedule runs, from the app's load.
func backupRequestFor(req LoadRequest, p BackupPolicy) BackupRequest {
	return BackupRequest{
		Name: req.Name, AppId: req.AppId, KeyHandle: req.KeyHandle,
		VaultEndpoints: req.VaultEndpoints, VaultMrenclave: req.VaultMrenclave,
		VaultAttestationServer: req.VaultAttestationServer,
		Target:                 p.Target, Retention: p.Retention, Description: "scheduled",
	}
}

// firstRunDelay spreads the first scheduled backup after a load over up to the
// interval (at most 30 minutes), so a host that reboots does not start every
// app's backup at once.
func firstRunDelay(interval time.Duration) time.Duration {
	window := min(interval, 30*time.Minute)
	b := make([]byte, 8)
	_, _ = rand.Read(b)
	var n uint64
	for _, x := range b {
		n = n<<8 | uint64(x)
	}
	return time.Duration(n % uint64(window))
}

// armBackupSchedule records a loaded, vault-backed app's identity for later
// policy changes and installs (or, with a nil or zero policy, removes) its
// schedule. Called from Load with the request's policy.
func (l *Launcher) armBackupSchedule(req LoadRequest, p *BackupPolicy) {
	l.backupMu.Lock()
	defer l.backupMu.Unlock()
	base := req
	base.Backup, base.Restore, base.KeyCreationGrant = nil, nil, ""
	l.backupBases[req.Name] = base
	l.armBackupScheduleLocked(req, p)
}

func (l *Launcher) armBackupScheduleLocked(req LoadRequest, p *BackupPolicy) {
	if p == nil || p.IntervalMinutes <= 0 || req.KeyHandle == "" {
		delete(l.backupSchedules, req.Name)
		return
	}
	interval := max(time.Duration(p.IntervalMinutes)*time.Minute, minBackupInterval)
	next := time.Now().Add(firstRunDelay(interval))
	if prev := l.backupSchedules[req.Name]; prev != nil && prev.nextRun.Before(next) {
		next = prev.nextRun // a policy change keeps the current cadence
	}
	l.backupSchedules[req.Name] = &scheduledBackup{policy: *p, req: backupRequestFor(req, *p), nextRun: next}
	l.log.Info("backup schedule armed", zap.String("container", req.Name),
		zap.Duration("interval", interval), zap.Time("first_run", next))
}

// disarmBackupSchedule drops an app's schedule (on unload).
func (l *Launcher) disarmBackupSchedule(name string) {
	l.backupMu.Lock()
	defer l.backupMu.Unlock()
	delete(l.backupSchedules, name)
	delete(l.backupBases, name)
}

// SetBackupPolicy changes a loaded app's schedule live (nil disables it).
func (l *Launcher) SetBackupPolicy(name string, p *BackupPolicy) error {
	l.backupMu.Lock()
	defer l.backupMu.Unlock()
	base, loaded := l.backupBases[name]
	if !loaded {
		return fmt.Errorf("launcher: backup policy: %q is not a loaded vault-backed app", name)
	}
	l.armBackupScheduleLocked(base, p)
	return nil
}

// RunBackupScheduler starts each app's scheduled backups when they are due,
// until ctx ends. A job already running (a manual one) just postpones the slot.
func (l *Launcher) RunBackupScheduler(ctx context.Context) error {
	t := time.NewTicker(time.Minute)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return nil
		case now := <-t.C:
			var due []BackupRequest
			l.backupMu.Lock()
			for _, s := range l.backupSchedules {
				if now.Before(s.nextRun) {
					continue
				}
				due = append(due, s.req)
				interval := max(time.Duration(s.policy.IntervalMinutes)*time.Minute, minBackupInterval)
				s.nextRun = now.Add(interval)
			}
			l.backupMu.Unlock()
			for _, req := range due {
				if _, err := l.StartBackup(req); err != nil {
					l.log.Warn("scheduled backup not started", zap.String("container", req.Name), zap.Error(err))
				}
			}
		}
	}
}

// BackupJob is the state of a container's latest backup job.
type BackupJob struct {
	ID        string `json:"id"`
	Container string `json:"container"`
	// Kind is "" for a backup and "move" for a repository move.
	Kind       string           `json:"kind,omitempty"`
	State      string           `json:"state"` // running | succeeded | failed
	StartedAt  time.Time        `json:"started_at"`
	FinishedAt *time.Time       `json:"finished_at,omitempty"`
	Error      string           `json:"error,omitempty"`
	Snapshot   *backup.Snapshot `json:"snapshot,omitempty"`
}

// backupContext is what a backup needs from the loaded container, captured
// under the launcher lock so the job itself runs without it.
type backupContext struct {
	digest []byte
	appID  []byte
	cfg    vaultkey.Config
}

func (l *Launcher) backupContextFor(req BackupRequest) (*backupContext, error) {
	if l.volMgr == nil {
		return nil, fmt.Errorf("launcher: backup: volumes are not available on this host")
	}
	if req.Name == "" || req.KeyHandle == "" {
		return nil, fmt.Errorf("launcher: backup: name and key_handle are required")
	}
	l.mu.RLock()
	persistent := l.persistentVolume[req.Name]
	digest := append([]byte(nil), l.imageDigests[req.Name]...)
	l.mu.RUnlock()
	// The keys are released to this app's attested identity, so the app must
	// be loaded: its image digest is part of what the vaults check.
	if !persistent {
		return nil, fmt.Errorf("launcher: backup: %q is not a loaded vault-backed app", req.Name)
	}
	if len(digest) == 0 {
		return nil, fmt.Errorf("launcher: backup: no image digest recorded for %q", req.Name)
	}
	if err := l.checkApprovedConstellation(req.AppId, req.VaultMrenclave, req.VaultEndpoints); err != nil {
		return nil, fmt.Errorf("launcher: backup: vault constellation: %w", err)
	}
	return &backupContext{
		digest: digest,
		appID:  oids.IDBytes(req.AppId),
		cfg: vaultkey.Config{
			Endpoints:                req.VaultEndpoints,
			MrenclaveHex:             req.VaultMrenclave,
			AttestationServerURL:     req.VaultAttestationServer,
			PinnedAttestationServers: l.pinnedVaultServers(),
			MgmtURL:                  l.cfg.MgmtURL,
			EnclaveID:                l.cfg.EnclaveID,
			EnclaveToken:             l.cfg.EnclaveToken,
		},
	}, nil
}

// StartBackup starts a backup job for a container's volume and returns it. One
// job per container at a time; jobs on different containers queue behind each
// other (one snapshot and one upload per host at a time).
func (l *Launcher) StartBackup(req BackupRequest) (*BackupJob, error) {
	bc, err := l.backupContextFor(req)
	if err != nil {
		return nil, err
	}
	id := make([]byte, 8)
	_, _ = rand.Read(id)
	job := &BackupJob{ID: hex.EncodeToString(id), Container: req.Name, State: "running", StartedAt: time.Now().UTC()}

	l.backupMu.Lock()
	if prev := l.backupJobs[req.Name]; prev != nil && prev.State == "running" {
		l.backupMu.Unlock()
		return nil, fmt.Errorf("launcher: backup: a backup of %q is already running (job %s)", req.Name, prev.ID)
	}
	l.backupJobs[req.Name] = job
	started := job.copy()
	l.backupMu.Unlock()

	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), backupTimeout)
		defer cancel()
		res, err := l.runBackup(ctx, req, bc)

		l.backupMu.Lock()
		now := time.Now().UTC()
		job.FinishedAt = &now
		if err != nil {
			job.State, job.Error = "failed", err.Error()
			l.log.Error("backup failed", zap.String("container", req.Name), zap.String("job", job.ID), zap.Error(err))
		} else {
			job.State, job.Snapshot = "succeeded", &res.Snapshot
		}
		report := BackupReport{AppID: req.AppId, Container: req.Name, Job: job.copy(), StoredBytes: -1}
		if res != nil {
			report.Snapshots, report.StoredBytes = res.Snapshots, res.StoredBytes
		}
		reporter := l.backupReporter
		l.backupMu.Unlock()
		l.sendBackupReport(reporter, report)
	}()
	return started, nil
}

// BackupReport tells the platform how a backup job ended and what the app's
// repository holds afterwards: its catalogue (so owners can list and restore
// while the app is down) and its stored size (for metering). Ids, times and
// sizes only; nothing secret.
type BackupReport struct {
	EnclaveID string     `json:"enclave_id"`
	AppID     string     `json:"app_id"`
	Container string     `json:"container"`
	Job       *BackupJob `json:"job"`
	// Snapshots is the repository's full list after the job; nil when it
	// could not be read (the platform then keeps its previous catalogue).
	Snapshots []backup.Snapshot `json:"snapshots,omitempty"`
	// StoredBytes is the repository's size in the bucket; -1 when unknown.
	StoredBytes int64 `json:"stored_bytes"`
}

// BackupReporter delivers a BackupReport to the platform.
type BackupReporter func(context.Context, BackupReport) error

// SetBackupReporter installs the platform delivery for backup reports (none:
// reports are only logged).
func (l *Launcher) SetBackupReporter(r BackupReporter) {
	l.backupMu.Lock()
	defer l.backupMu.Unlock()
	l.backupReporter = r
}

// sendBackupReport delivers a report, retrying briefly: the job's outcome is
// already recorded locally, and the next job's report carries the full
// catalogue again, so a lost report only delays the platform's view.
func (l *Launcher) sendBackupReport(reporter BackupReporter, report BackupReport) {
	if reporter == nil {
		return
	}
	for attempt := 1; attempt <= 3; attempt++ {
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		err := reporter(ctx, report)
		cancel()
		if err == nil {
			return
		}
		l.log.Warn("backup report not delivered", zap.String("container", report.Container),
			zap.Int("attempt", attempt), zap.Error(err))
		time.Sleep(time.Duration(attempt) * 10 * time.Second)
	}
}

func (l *Launcher) runBackup(ctx context.Context, req BackupRequest, bc *backupContext) (*backup.Result, error) {
	l.backupRun.Lock()
	defer l.backupRun.Unlock()

	dek, password, err := l.backupKeys(ctx, req, bc)
	if err != nil {
		return nil, err
	}
	snap, err := l.volMgr.OpenSnapshot(req.Name, dek)
	if err != nil {
		return nil, fmt.Errorf("launcher: backup: %w", err)
	}
	defer func() {
		if cerr := snap.Close(); cerr != nil {
			l.log.Error("backup snapshot cleanup failed (removed on the next backup)",
				zap.String("container", req.Name), zap.Error(cerr))
		}
	}()
	return l.backupRunner.Backup(ctx, req.Name, password, req.Target, req.Retention, snap.MountPath, req.Description)
}

// backupKeys fetches the app's key from the vaults again (the manager drops it
// after opening the volume), under the same policy as at load, and derives the
// repository password from it. Never creates a key: the owner did.
func (l *Launcher) backupKeys(ctx context.Context, req BackupRequest, bc *backupContext) (dek, password string, err error) {
	dek, _, _, err = vaultkey.ResolveOrProvision(ctx, l.log, bc.cfg, req.KeyHandle, "", bc.digest, bc.appID)
	if err != nil {
		return "", "", fmt.Errorf("launcher: backup: app key: %w", err)
	}
	password, err = backup.RepositoryPassword(dek)
	if err != nil {
		return "", "", fmt.Errorf("launcher: backup: %w", err)
	}
	return dek, password, nil
}

// ListBackups returns the snapshots in a container's backup repository.
func (l *Launcher) ListBackups(ctx context.Context, req BackupRequest) ([]backup.Snapshot, error) {
	bc, err := l.backupContextFor(req)
	if err != nil {
		return nil, err
	}
	_, password, err := l.backupKeys(ctx, req, bc)
	if err != nil {
		return nil, err
	}
	return l.backupRunner.List(ctx, req.Name, password, req.Target)
}

// BackupMoveRequest asks for the container's backup repository to be copied to
// another bucket (the owner changing its redundancy). Like BackupRequest, the
// vault addressing is untrusted plumbing and the targets' credentials secret.
type BackupMoveRequest struct {
	Name                   string        `json:"name"`
	AppId                  string        `json:"app_id,omitempty"`
	KeyHandle              string        `json:"key_handle"`
	VaultEndpoints         []string      `json:"vault_endpoints,omitempty"`
	VaultMrenclave         string        `json:"vault_mrenclave,omitempty"`
	VaultAttestationServer string        `json:"vault_attestation_server,omitempty"`
	From                   backup.Target `json:"from"`
	To                     backup.Target `json:"to"`
}

// StartBackupMove starts copying a container's repository to another bucket
// and returns the job (kind "move"). It shares the container's job slot, so a
// backup and a move never run at once. On success the container's schedule
// writes to the copy from then on; the platform deletes the source once it has
// switched over too.
func (l *Launcher) StartBackupMove(req BackupMoveRequest) (*BackupJob, error) {
	breq := BackupRequest{Name: req.Name, AppId: req.AppId, KeyHandle: req.KeyHandle,
		VaultEndpoints: req.VaultEndpoints, VaultMrenclave: req.VaultMrenclave,
		VaultAttestationServer: req.VaultAttestationServer, Target: req.From}
	bc, err := l.backupContextFor(breq)
	if err != nil {
		return nil, err
	}
	id := make([]byte, 8)
	_, _ = rand.Read(id)
	job := &BackupJob{ID: hex.EncodeToString(id), Container: req.Name, Kind: "move", State: "running", StartedAt: time.Now().UTC()}

	l.backupMu.Lock()
	if prev := l.backupJobs[req.Name]; prev != nil && prev.State == "running" {
		l.backupMu.Unlock()
		return nil, fmt.Errorf("launcher: backup move: a job on %q is already running (job %s)", req.Name, prev.ID)
	}
	l.backupJobs[req.Name] = job
	started := job.copy()
	l.backupMu.Unlock()

	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), backupTimeout)
		defer cancel()
		err := func() error {
			l.backupRun.Lock()
			defer l.backupRun.Unlock()
			_, password, err := l.backupKeys(ctx, breq, bc)
			if err != nil {
				return err
			}
			return l.backupRunner.Move(ctx, req.Name, password, req.From, req.To)
		}()

		l.backupMu.Lock()
		now := time.Now().UTC()
		job.FinishedAt = &now
		if err != nil {
			job.State, job.Error = "failed", err.Error()
			l.log.Error("backup move failed", zap.String("container", req.Name), zap.String("job", job.ID), zap.Error(err))
		} else {
			job.State = "succeeded"
			if s := l.backupSchedules[req.Name]; s != nil {
				s.policy.Target, s.req.Target = req.To, req.To
			}
		}
		report := BackupReport{AppID: req.AppId, Container: req.Name, Job: job.copy(), StoredBytes: -1}
		reporter := l.backupReporter
		l.backupMu.Unlock()
		l.sendBackupReport(reporter, report)
	}()
	return started, nil
}

// BackupStatus returns the container's latest backup job, if any.
func (l *Launcher) BackupStatus(name string) *BackupJob {
	l.backupMu.Lock()
	defer l.backupMu.Unlock()
	if j := l.backupJobs[name]; j != nil {
		return j.copy()
	}
	return nil
}

// backupRunning reports whether a backup of the container is in progress.
func (l *Launcher) backupRunning(name string) bool {
	l.backupMu.Lock()
	defer l.backupMu.Unlock()
	j := l.backupJobs[name]
	return j != nil && j.State == "running"
}

func (j *BackupJob) copy() *BackupJob {
	c := *j
	return &c
}
