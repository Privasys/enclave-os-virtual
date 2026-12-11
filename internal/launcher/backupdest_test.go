package launcher

import (
	"context"
	"reflect"
	"testing"

	"go.uber.org/zap"
	"go.uber.org/zap/zapcore"
	"go.uber.org/zap/zaptest/observer"

	"github.com/Privasys/enclave-os-virtual/internal/apppolicy"
	"github.com/Privasys/enclave-os-virtual/internal/backup"
)

// backupsFor is an ApprovedBackupDestinations keyed by app id hex.
type backupsFor map[string]*apppolicy.BackupDestination

func (b backupsFor) BackupDestinationFor(appID string) *apppolicy.BackupDestination { return b[appID] }

var signedDest = &apppolicy.BackupDestination{
	BackupLocation: apppolicy.BackupLocation{Provider: "ovh", Endpoint: "s3.gra.example", Bucket: "primary", Prefix: "apps/x/", Region: "gra"},
	Secondary:      &apppolicy.BackupLocation{Endpoint: "s3.sbg.example", Bucket: "second", Prefix: "apps/x", Region: "sbg"},
}

var (
	primaryTarget   = backup.Target{Endpoint: "S3.GRA.example", Bucket: "primary", Prefix: "/apps/x", Region: "gra", AccessKeyID: "AK", SecretAccessKey: "SK"}
	secondaryTarget = backup.Target{Endpoint: "s3.sbg.example", Bucket: "second", Prefix: "apps/x/", Region: "sbg", AccessKeyID: "AK2", SecretAccessKey: "SK2"}
	strayTarget     = backup.Target{Endpoint: "s3.gra.example", Bucket: "elsewhere", Prefix: "apps/x/", Region: "gra", AccessKeyID: "AK", SecretAccessKey: "SK"}
)

// observed swaps the launcher's logger for one the test reads.
func observed(l *Launcher) *observer.ObservedLogs {
	core, logs := observer.New(zapcore.WarnLevel)
	l.log = zap.New(core)
	return logs
}

// destWarnings returns the op and mismatch of each destination warning.
func destWarnings(logs *observer.ObservedLogs) []map[string]any {
	var out []map[string]any
	for _, e := range logs.All() {
		m := e.ContextMap()
		if _, ok := m["op"]; ok {
			out = append(out, m)
		}
	}
	return out
}

func TestBackupDestinationForReadsTheSource(t *testing.T) {
	l := New(Config{}, zap.NewNop())
	if got := l.BackupDestinationFor(AppIDHex(recordedAppID)); got != nil {
		t.Fatalf("no source configured, got %+v", got)
	}
	l.SetApprovedBackupDestinations(backupsFor{AppIDHex(recordedAppID): signedDest})
	if got := l.BackupDestinationFor(AppIDHex(recordedAppID)); !reflect.DeepEqual(got, signedDest) {
		t.Fatalf("BackupDestinationFor = %+v", got)
	}
	if got := l.BackupDestinationFor(""); got != nil {
		t.Fatalf("empty app id answered %+v", got)
	}
}

func TestCheckBackupDestinationLogsOnly(t *testing.T) {
	l := New(Config{}, zap.NewNop())
	logs := observed(l)

	// No source at all: logged as no signed destination.
	l.checkBackupDestination("app", recordedAppID, primaryTarget, backupOpBackup)
	l.SetApprovedBackupDestinations(backupsFor{AppIDHex(recordedAppID): signedDest})
	// The signed location and its secondary: nothing logged.
	l.checkBackupDestination("app", recordedAppID, primaryTarget, backupOpBackup)
	l.checkBackupDestination("app", recordedAppID, secondaryTarget, backupOpMoveTo)
	// Another bucket: logged with the field that differs.
	l.checkBackupDestination("app", recordedAppID, strayTarget, backupOpList)
	// An app whose owner signed none.
	l.checkBackupDestination("other", "99999999999999999999999999999999", primaryTarget, backupOpSchedule)

	got := destWarnings(logs)
	if len(got) != 3 {
		t.Fatalf("warnings %v, want 3", got)
	}
	if got[0]["op"] != backupOpBackup || got[0]["mismatch"] != "no signed destination" {
		t.Errorf("no source: %v", got[0])
	}
	if got[1]["op"] != backupOpList || got[1]["mismatch"] != "fields differ" ||
		!reflect.DeepEqual(got[1]["differs"], []any{"bucket"}) ||
		got[1]["container"] != "app" || got[1]["app_id"] != AppIDHex(recordedAppID) {
		t.Errorf("stray bucket: %v", got[1])
	}
	if got[2]["op"] != backupOpSchedule || got[2]["mismatch"] != "no signed destination" {
		t.Errorf("unsigned app: %v", got[2])
	}
	// Credentials are never logged.
	for _, e := range logs.All() {
		for k, v := range e.ContextMap() {
			if s, _ := v.(string); s == "AK" || s == "SK" || s == "AK2" || s == "SK2" {
				t.Errorf("credential logged as %s", k)
			}
		}
	}
}

// Every backup path checks its target and none refuses: list, move (both
// sides), a schedule, a backup and a restore all go ahead with a target that
// is not the signed destination, and each is logged with its op.
func TestBackupPathsLogAndNeverRefuse(t *testing.T) {
	l, vault, runner := recordedBackupLauncher(t)
	l.SetApprovedBackupDestinations(backupsFor{AppIDHex(recordedAppID): signedDest})
	logs := observed(l)

	if _, err := l.ListBackups(context.Background(), BackupRequest{Name: "app", Target: strayTarget}); err != nil {
		t.Fatalf("list: %v", err)
	}
	if _, err := l.StartBackupMove(BackupMoveRequest{Name: "app", From: strayTarget, To: secondaryTarget}); err != nil {
		t.Fatalf("move: %v", err)
	}
	if j := waitJob(t, l, "app"); j.State != "succeeded" {
		t.Fatalf("move job %+v", j)
	}
	if err := l.SetBackupPolicy("app", &BackupPolicy{IntervalMinutes: 60, Target: strayTarget}); err != nil {
		t.Fatalf("schedule: %v", err)
	}
	restore := LoadRequest{Name: "app", AppId: recordedAppID, Restore: &RestoreSpec{SnapshotID: "latest", Target: strayTarget}}
	if err := l.restoreVolume(context.Background(), restore, recordedKey, t.TempDir()); err != nil {
		t.Fatalf("restore: %v", err)
	}
	// A backup whose key is wrong fails in its job, after the check: the
	// check itself never stops it from starting.
	vault.key = otherKey
	if _, err := l.StartBackup(BackupRequest{Name: "app", Target: strayTarget}); err != nil {
		t.Fatalf("backup: %v", err)
	}
	waitJob(t, l, "app")

	if got := runner.ops(); !reflect.DeepEqual(got, []string{"list", "move", "restore"}) {
		t.Fatalf("runner calls %v", got)
	}
	var ops []string
	for _, w := range destWarnings(logs) {
		ops = append(ops, w["op"].(string))
	}
	want := []string{backupOpList, backupOpMoveFrom, backupOpSchedule, backupOpRestore, backupOpBackup}
	if !reflect.DeepEqual(ops, want) {
		t.Fatalf("logged ops %v, want %v", ops, want)
	}
}
