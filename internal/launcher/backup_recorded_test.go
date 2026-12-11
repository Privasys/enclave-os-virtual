package launcher

import (
	"context"
	"encoding/json"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"

	"go.uber.org/zap"

	"github.com/Privasys/enclave-os-virtual/internal/backup"
	"github.com/Privasys/enclave-os-virtual/internal/oids"
	"github.com/Privasys/enclave-os-virtual/internal/vaultkey"
)

const (
	recordedAppID     = "11112222333344445555666677778888"
	recordedHandle    = "apps.privasys.org/app/storage-kek/v2"
	recordedMrenclave = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	recordedAttServer = "https://as.recorded.test"
	// recordedKey is the key the volume was opened with (hex, 32 bytes).
	recordedKey = "0101010101010101010101010101010101010101010101010101010101010101"
	otherKey    = "0202020202020202020202020202020202020202020202020202020202020202"
)

var recordedEndpoints = []string{"v1.recorded:8443", "v2.recorded:8443"}

// resolveCall is one key resolve a backup asked for.
type resolveCall struct {
	cfg    vaultkey.Config
	handle string
	grant  string
	appID  []byte
}

// fakeVault stands in for vaultkey.ResolveOrProvision: it answers key for any
// handle and records what it was asked.
type fakeVault struct {
	mu    sync.Mutex
	key   string
	calls []resolveCall
}

func (f *fakeVault) install(t *testing.T) {
	t.Helper()
	prev := resolveBackupKeyFn
	resolveBackupKeyFn = func(_ context.Context, _ *zap.Logger, cfg vaultkey.Config, handle, grant string, _, appID []byte) (string, string, bool, error) {
		f.mu.Lock()
		defer f.mu.Unlock()
		f.calls = append(f.calls, resolveCall{cfg: cfg, handle: handle, grant: grant, appID: appID})
		return f.key, "vault:" + handle, true, nil
	}
	t.Cleanup(func() { resolveBackupKeyFn = prev })
}

func (f *fakeVault) recorded() []resolveCall {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]resolveCall(nil), f.calls...)
}

// fakeRunner stands in for the kopia runner and records every call that would
// reach a bucket.
type fakeRunner struct {
	mu        sync.Mutex
	uploads   []string // "backup", "move", "list", "restore", "change-password"
	passwords []string
}

func (f *fakeRunner) note(op, password string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.uploads = append(f.uploads, op)
	f.passwords = append(f.passwords, password)
}

func (f *fakeRunner) ops() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]string(nil), f.uploads...)
}

func (f *fakeRunner) Backup(_ context.Context, _, password string, _ backup.Target, _ backup.Retention, _, _ string) (*backup.Result, error) {
	f.note("backup", password)
	return &backup.Result{}, nil
}

func (f *fakeRunner) ChangePassword(_ context.Context, _, oldPassword, _ string, _ backup.Target) error {
	f.note("change-password", oldPassword)
	return nil
}

func (f *fakeRunner) Move(_ context.Context, _, password string, _, _ backup.Target) error {
	f.note("move", password)
	return nil
}

func (f *fakeRunner) Restore(_ context.Context, _, password string, _ backup.Target, _, _ string) (*backup.Snapshot, error) {
	f.note("restore", password)
	return &backup.Snapshot{ID: "s"}, nil
}

func (f *fakeRunner) List(_ context.Context, _, password string, _ backup.Target) ([]backup.Snapshot, error) {
	f.note("list", password)
	return nil, nil
}

// recordedBackupLauncher is a launcher with "app" loaded on a vault-backed
// volume whose key config is the recorded* constants.
func recordedBackupLauncher(t *testing.T) (*Launcher, *fakeVault, *fakeRunner) {
	t.Helper()
	l := New(Config{}, zap.NewNop())
	runner := &fakeRunner{}
	l.backupRunner = runner
	prevAvail := backupVolumesAvailable
	backupVolumesAvailable = func(*Launcher) bool { return true }
	t.Cleanup(func() { backupVolumesAvailable = prevAvail })

	l.mu.Lock()
	l.persistentVolume["app"] = true
	l.imageDigests["app"] = make([]byte, 32)
	l.volumeKeyChecks["app"] = volumeKeyCheck(recordedKey)
	l.mu.Unlock()
	// The owner approved the constellation the volume was loaded from.
	l.SetApprovedConstellations(approvedFor{AppIDHex(recordedAppID): {Mrenclave: recordedMrenclave, Endpoints: recordedEndpoints}})
	l.armBackupSchedule(LoadRequest{
		Name: "app", AppId: recordedAppID, KeyHandle: recordedHandle,
		VaultEndpoints: recordedEndpoints, VaultMrenclave: recordedMrenclave,
		VaultAttestationServer: recordedAttServer,
	}, nil)

	vault := &fakeVault{key: recordedKey}
	vault.install(t)
	return l, vault, runner
}

// checkRecorded fails unless every resolve used the volume's recorded config.
func checkRecorded(t *testing.T, calls []resolveCall) {
	t.Helper()
	if len(calls) == 0 {
		t.Fatal("no key was resolved")
	}
	for _, c := range calls {
		if c.handle != recordedHandle || c.grant != "" {
			t.Errorf("resolved handle %q grant %q, want the recorded %q and no grant", c.handle, c.grant, recordedHandle)
		}
		if !reflect.DeepEqual(c.cfg.Endpoints, recordedEndpoints) || c.cfg.MrenclaveHex != recordedMrenclave ||
			c.cfg.AttestationServerURL != recordedAttServer {
			t.Errorf("resolved at %v / %q / %q, want the recorded vaults", c.cfg.Endpoints, c.cfg.MrenclaveHex, c.cfg.AttestationServerURL)
		}
		if want := oids.IDBytes(recordedAppID); len(want) == 0 || string(c.appID) != string(want) {
			t.Errorf("resolved for app id %x, want the recorded one", c.appID)
		}
	}
}

// A request naming another vault, handle and app id is decoded without them:
// the backup still resolves the volume's recorded key.
func TestBackupIgnoresRequestKeyFields(t *testing.T) {
	l, vault, runner := recordedBackupLauncher(t)
	body := `{"name":"app","app_id":"99999999999999999999999999999999",
		"key_handle":"apps.privasys.org/evil/storage-kek/v1",
		"vault_endpoints":["evil.example:8443"],
		"vault_mrenclave":"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
		"vault_attestation_server":"https://as.evil.example",
		"target":{}}`
	var req BackupRequest
	if err := json.Unmarshal([]byte(body), &req); err != nil {
		t.Fatalf("an older caller's body no longer decodes: %v", err)
	}
	if _, err := l.ListBackups(context.Background(), req); err != nil {
		t.Fatalf("list: %v", err)
	}
	checkRecorded(t, vault.recorded())
	if got := runner.ops(); !reflect.DeepEqual(got, []string{"list"}) {
		t.Fatalf("runner calls %v", got)
	}
}

func TestBackupMoveIgnoresRequestKeyFields(t *testing.T) {
	l, vault, runner := recordedBackupLauncher(t)
	var req BackupMoveRequest
	body := `{"name":"app","key_handle":"apps.privasys.org/evil/storage-kek/v1",
		"vault_endpoints":["evil.example:8443"],"vault_mrenclave":"bb","from":{},"to":{}}`
	if err := json.Unmarshal([]byte(body), &req); err != nil {
		t.Fatal(err)
	}
	if _, err := l.StartBackupMove(req); err != nil {
		t.Fatalf("move: %v", err)
	}
	waitJob(t, l, "app")
	checkRecorded(t, vault.recorded())
	if got := runner.ops(); !reflect.DeepEqual(got, []string{"move"}) {
		t.Fatalf("runner calls %v", got)
	}
}

// A scheduled job carries no key config: after a rotation it uses the new
// handle the volume now opens with.
func TestScheduledBackupFollowsTheRecordedKey(t *testing.T) {
	l, vault, _ := recordedBackupLauncher(t)
	if err := l.SetBackupPolicy("app", &BackupPolicy{IntervalMinutes: 60}); err != nil {
		t.Fatal(err)
	}
	l.noteKeyMoved("app", "apps.privasys.org/app/storage-kek/v3", recordedEndpoints, recordedMrenclave, recordedAttServer)
	l.backupMu.Lock()
	req := l.backupSchedules["app"].req
	l.backupMu.Unlock()
	if _, err := l.ListBackups(context.Background(), req); err != nil {
		t.Fatal(err)
	}
	calls := vault.recorded()
	if len(calls) != 1 || calls[0].handle != "apps.privasys.org/app/storage-kek/v3" {
		t.Fatalf("resolves %+v, want the moved handle", calls)
	}
}

// A volume with no recorded key config is never backed up, whatever the
// request says.
func TestBackupRefusesWithoutRecordedConfig(t *testing.T) {
	l, vault, runner := recordedBackupLauncher(t)
	l.backupMu.Lock()
	delete(l.backupBases, "app")
	l.backupMu.Unlock()

	if _, err := l.ListBackups(context.Background(), BackupRequest{Name: "app"}); err == nil ||
		!strings.Contains(err.Error(), "no recorded volume key config") {
		t.Fatalf("list: %v", err)
	}
	if _, err := l.StartBackup(BackupRequest{Name: "app"}); err == nil {
		t.Fatal("backup started without a recorded config")
	}
	if _, err := l.StartBackupMove(BackupMoveRequest{Name: "app"}); err == nil {
		t.Fatal("move started without a recorded config")
	}
	if len(vault.recorded()) != 0 || len(runner.ops()) != 0 {
		t.Fatalf("vault %v / runner %v reached", vault.recorded(), runner.ops())
	}
}

// waitJob waits for name's job to finish and returns it.
func waitJob(t *testing.T, l *Launcher, name string) *BackupJob {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if j := l.BackupStatus(name); j != nil && j.State != "running" {
			return j
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatal("job did not finish")
	return nil
}

// A resolved key that is not the one the volume opens with is refused before
// any password is derived: nothing is listed, moved or uploaded.
func TestBackupRefusesAnotherKeyBeforeUpload(t *testing.T) {
	l, vault, runner := recordedBackupLauncher(t)
	vault.key = otherKey

	if _, err := l.ListBackups(context.Background(), BackupRequest{Name: "app"}); err == nil ||
		!strings.Contains(err.Error(), "not the key its volume opens with") {
		t.Fatalf("list: %v", err)
	}
	if _, err := l.StartBackup(BackupRequest{Name: "app"}); err != nil {
		t.Fatalf("backup start: %v", err)
	}
	if j := waitJob(t, l, "app"); j.State != "failed" || !strings.Contains(j.Error, "not the key its volume opens with") {
		t.Fatalf("backup job %+v", j)
	}
	if _, err := l.StartBackupMove(BackupMoveRequest{Name: "app"}); err != nil {
		t.Fatalf("move start: %v", err)
	}
	if j := waitJob(t, l, "app"); j.Kind != "move" || j.State != "failed" || !strings.Contains(j.Error, "not the key its volume opens with") {
		t.Fatalf("move job %+v", j)
	}
	if got := runner.ops(); len(got) != 0 {
		t.Fatalf("the runner was reached with another key: %v", got)
	}
}

// A volume with no recorded key check value is never backed up.
func TestBackupRefusesWithoutRecordedKeyCheck(t *testing.T) {
	l, _, runner := recordedBackupLauncher(t)
	l.mu.Lock()
	delete(l.volumeKeyChecks, "app")
	l.mu.Unlock()
	if _, err := l.ListBackups(context.Background(), BackupRequest{Name: "app"}); err == nil ||
		!strings.Contains(err.Error(), "no key is recorded") {
		t.Fatalf("list: %v", err)
	}
	if got := runner.ops(); len(got) != 0 {
		t.Fatalf("runner reached: %v", got)
	}
}

func TestVolumeKeyCheck(t *testing.T) {
	a, b := volumeKeyCheck(recordedKey), volumeKeyCheck(otherKey)
	if len(a) != 32 || string(a) == string(b) {
		t.Fatalf("check values %x / %x", a, b)
	}
	if string(a) != string(volumeKeyCheck(recordedKey)) {
		t.Fatal("not deterministic")
	}
	if strings.Contains(string(a), recordedKey) || string(a) == string(oneWayBranchForTest(recordedKey)) {
		t.Fatal("the check value is not one-way")
	}
	if volumeKeyCheck("") != nil {
		t.Fatal("a check value for no key")
	}
}

// oneWayBranchForTest is the raw HKDF branch, which the check value must not
// equal (it is hashed once more).
func oneWayBranchForTest(keyHex string) []byte {
	return deriveSovereignBranch(keyHex)
}

// A restore never creates a key: the backup only opens with the existing one.
func TestRestoreNeverCreatesAKey(t *testing.T) {
	if got := restoreNeverCreates(LoadRequest{KeyCreationGrant: "g", Restore: &RestoreSpec{SnapshotID: "latest"}}); got != "" {
		t.Fatalf("a restore passes grant %q", got)
	}
	if got := restoreNeverCreates(LoadRequest{KeyCreationGrant: "g"}); got != "g" {
		t.Fatalf("a plain load passes grant %q", got)
	}
}

// A backup needs the owner to have approved where the volume's key lives: no
// policy source, no app id, no approved constellation, or a recorded
// constellation the owner did not approve all refuse, before any vault call.
func TestBackupRequiresAnApprovedConstellation(t *testing.T) {
	cases := map[string]func(l *Launcher){
		"no signed policy on the host": func(l *Launcher) { l.SetApprovedConstellations(nil) },
		"no approved constellation":    func(l *Launcher) { l.SetApprovedConstellations(approvedFor{}) },
		"no app id recorded": func(l *Launcher) {
			l.backupMu.Lock()
			base := l.backupBases["app"]
			base.AppId = ""
			l.backupBases["app"] = base
			l.backupMu.Unlock()
		},
		"recorded vaults not the approved ones": func(l *Launcher) {
			l.noteKeyMoved("app", recordedHandle, []string{"other:8443"}, recordedMrenclave, recordedAttServer)
		},
	}
	for name, setup := range cases {
		t.Run(name, func(t *testing.T) {
			l, vault, runner := recordedBackupLauncher(t)
			setup(l)
			if _, err := l.ListBackups(context.Background(), BackupRequest{Name: "app"}); err == nil ||
				!strings.Contains(err.Error(), "vault constellation") {
				t.Fatalf("list: %v", err)
			}
			if _, err := l.StartBackup(BackupRequest{Name: "app"}); err == nil {
				t.Fatal("backup started")
			}
			if _, err := l.StartBackupMove(BackupMoveRequest{Name: "app"}); err == nil {
				t.Fatal("move started")
			}
			if len(vault.recorded()) != 0 || len(runner.ops()) != 0 {
				t.Fatalf("vault %v / runner %v reached", vault.recorded(), runner.ops())
			}
		})
	}
}

// The strict check (backups, restores) refuses where the load check lets a
// load through, and agrees with it otherwise.
func TestRequireApprovedConstellation(t *testing.T) {
	l := New(Config{}, zap.NewNop())
	const appID = "11112222333344445555666677778888"
	if err := l.requireApprovedConstellation(appID, "abc", []string{"v1"}); err == nil {
		t.Fatal("accepted with no signed policy on the host")
	}
	l.SetApprovedConstellations(approvedFor{appID: {Mrenclave: "abc", Endpoints: []string{"v1", "v2"}}})
	if err := l.requireApprovedConstellation(appID, "abc", []string{"v2", "v1"}); err != nil {
		t.Fatalf("the approved constellation was refused: %v", err)
	}
	for name, c := range map[string]struct {
		app, mre  string
		endpoints []string
	}{
		"empty app id":              {"", "abc", []string{"v1", "v2"}},
		"no approved constellation": {"99999999999999999999999999999999", "abc", []string{"v1", "v2"}},
		"another vault":             {appID, "abc", []string{"v1", "evil"}},
		"another measurement":       {appID, "def", []string{"v1", "v2"}},
	} {
		if err := l.requireApprovedConstellation(c.app, c.mre, c.endpoints); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	// Loads stay lenient where nothing is approved.
	if err := l.checkApprovedConstellation("", "x", []string{"y"}); err != nil {
		t.Errorf("a load with no app id was refused: %v", err)
	}
	if err := l.checkApprovedConstellation("99999999999999999999999999999999", "x", []string{"y"}); err != nil {
		t.Errorf("a load of an app with no approved constellation was refused: %v", err)
	}
}
