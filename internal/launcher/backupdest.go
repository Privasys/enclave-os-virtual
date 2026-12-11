package launcher

import (
	"go.uber.org/zap"

	"github.com/Privasys/enclave-os-virtual/internal/apppolicy"
	"github.com/Privasys/enclave-os-virtual/internal/backup"
)

// Owner-signed backup destinations, phase 1: the owner signs in their app
// policy where the app's backups may go, and every backup, list, move,
// restore, schedule and repository re-key compares its target with it. This
// phase only logs a target that is not the signed destination (or an app
// whose owner signed none); nothing is refused.

// ApprovedBackupDestinations reports where an app's owner approved its backups
// to go. The policy store satisfies it.
type ApprovedBackupDestinations interface {
	BackupDestinationFor(appIDHex string) *apppolicy.BackupDestination
}

// SetApprovedBackupDestinations installs the source of owner-approved backup
// destinations. The manager hands over its policy store at start-up.
func (l *Launcher) SetApprovedBackupDestinations(src ApprovedBackupDestinations) {
	if l == nil {
		return
	}
	l.approvedMu.Lock()
	defer l.approvedMu.Unlock()
	l.approvedBackups = src
}

// BackupDestinationFor returns where the app's owner approved its backups to
// go, or nil when they approved none or signed policy is not configured.
func (l *Launcher) BackupDestinationFor(appIDHex string) *apppolicy.BackupDestination {
	l.approvedMu.Lock()
	src := l.approvedBackups
	l.approvedMu.Unlock()
	if src == nil || appIDHex == "" {
		return nil
	}
	return src.BackupDestinationFor(appIDHex)
}

// Backup operations a destination check names.
const (
	backupOpBackup          = "backup"
	backupOpScheduledBackup = "scheduled_backup"
	backupOpList            = "list"
	backupOpMoveFrom        = "move_from"
	backupOpMoveTo          = "move_to"
	backupOpRestore         = "restore"
	backupOpSchedule        = "schedule"
	backupOpRotateKey       = "rotate_key"
)

// checkBackupDestination compares a backup target with the destination the
// app's owner signed, and logs at Warn when it is neither the signed location
// nor its secondary, or when no destination is signed. It never refuses and
// returns nothing (phase 1). appIDRaw is the app id the volume was loaded
// with, never a request's. Only the target's endpoint, bucket, region and
// prefix are read: never its credentials.
func (l *Launcher) checkBackupDestination(name, appIDRaw string, t backup.Target, op string) {
	appID := AppIDHex(appIDRaw)
	fields := []zap.Field{
		zap.String("container", name), zap.String("app_id", appID), zap.String("op", op),
		zap.String("target_endpoint", t.Endpoint), zap.String("target_bucket", t.Bucket),
	}
	if appID == "" {
		l.log.Warn("backup destination not checked: the container has no app id", fields...)
		return
	}
	dest := l.BackupDestinationFor(appID)
	if dest.IsZero() {
		l.log.Warn("backup target has no signed destination to match", append(fields,
			zap.String("mismatch", "no signed destination"))...)
		return
	}
	if which, diff := dest.Match(t.Endpoint, t.Bucket, t.Region, t.Prefix); which == "" {
		l.log.Warn("backup target is not the owner-signed destination", append(fields,
			zap.String("mismatch", "fields differ"), zap.Strings("differs", diff))...)
	}
}

// recordedAppID returns the app id name's volume was loaded with (backupBases),
// "" when none is recorded.
func (l *Launcher) recordedAppID(name string) string {
	l.backupMu.Lock()
	defer l.backupMu.Unlock()
	return l.backupBases[name].AppId
}
