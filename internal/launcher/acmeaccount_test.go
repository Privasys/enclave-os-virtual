package launcher

import (
	"crypto/ecdsa"
	"encoding/hex"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Privasys/enclave-os-virtual/internal/directtls"
)

func withACMEDir(t *testing.T) {
	t.Helper()
	dir := t.TempDir()
	old, oldLegacy, oldRec := acmeAccountPath, legacyACMEAccountPath, acmeRecordPath
	acmeAccountPath = func(name string) string { return filepath.Join(dir, "manager-acme", name+".sealed") }
	legacyACMEAccountPath = func(name string) string {
		return filepath.Join(dir, "volumes", name, ".privasys", "acme-account.sealed")
	}
	acmeRecordPath = filepath.Join(dir, "manager-acme-accounts.json")
	t.Cleanup(func() { acmeAccountPath, legacyACMEAccountPath, acmeRecordPath = old, oldLegacy, oldRec })
}

// An account sealed on the app's volume (tdx-v0.2.164) moves to the
// manager's /data at its next use, opens as the same account, and the
// volume copy goes. A volume root the app cannot write to (immutable for
// holder folders) is never written.
func TestAVolumeSealedAccountMovesToTheManager(t *testing.T) {
	withACMEDir(t)
	branch := deriveDirectBranch(oldDEK)
	want, _ := directtls.AccountKey(branch)
	legacy := legacyACMEAccountPath("app")
	if err := sealAccountUnder(legacy, "abcd0000000000000000000000000000", want, [][]byte{branch}); err != nil {
		t.Fatal(err)
	}
	if err := recordACMEAccount("abcd0000000000000000000000000000", want); err != nil {
		t.Fatal(err)
	}
	got, err := acmeAccountKey("app", "abcd0000000000000000000000000000", [][]byte{branch})
	if err != nil || !sameKey(got, want) {
		t.Fatalf("after the move: %v", err)
	}
	if _, err := os.Stat(acmeAccountPath("abcd0000000000000000000000000000")); err != nil {
		t.Fatalf("not moved: %v", err)
	}
	if _, err := os.Stat(legacy); !os.IsNotExist(err) {
		t.Fatal("the volume copy stayed")
	}
	// A first load writes nothing under the volume.
	if _, err := acmeAccountKey("other", "ef010000000000000000000000000000", [][]byte{deriveDirectBranch(newDEK)}); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Dir(legacyACMEAccountPath("other"))); !os.IsNotExist(err) {
		t.Fatal("a first load wrote on the app's volume")
	}
}

const (
	oldDEK = "1111111111111111111111111111111111111111111111111111111111111111"
	newDEK = "2222222222222222222222222222222222222222222222222222222222222222"
)

func sameKey(a, b *ecdsa.PrivateKey) bool { return a.D.Cmp(b.D) == 0 }

func rotationLauncher(name string) *Launcher {
	return &Launcher{
		appIDs:             map[string][]byte{name: {0xab, 0xcd, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0}},
		directBranches:     map[string][]byte{name: deriveDirectBranch(oldDEK)},
		directNextBranches: map[string][]byte{},
		directDomains:      map[string][]string{name: {"exchange.example.com"}},
	}
}

// The first load seals the account the app has today (derived from its
// branch), so its CAA pin keeps matching; the next load reads it back.
func TestTheFirstLoadSealsTodaysAccount(t *testing.T) {
	withACMEDir(t)
	branch := deriveDirectBranch(oldDEK)
	want, _ := directtls.AccountKey(branch)
	got, err := acmeAccountKey("app", "abcd0000000000000000000000000000", [][]byte{branch, nil})
	if err != nil || !sameKey(got, want) {
		t.Fatalf("first load: %v", err)
	}
	if _, err := os.Stat(acmeAccountPath("abcd0000000000000000000000000000")); err != nil {
		t.Fatalf("nothing sealed: %v", err)
	}
	again, err := acmeAccountKey("app", "abcd0000000000000000000000000000", [][]byte{branch, nil})
	if err != nil || !sameKey(again, want) {
		t.Fatalf("second load: %v", err)
	}
}

// The point of it all: after a rotation (a fresh volume key value) the app
// keeps the SAME account, whichever key its next load gets.
func TestARotationKeepsTheAccount(t *testing.T) {
	withACMEDir(t)
	l := rotationLauncher("app")
	before, err := acmeAccountKey("app", "abcd0000000000000000000000000000", [][]byte{deriveDirectBranch(oldDEK)})
	if err != nil {
		t.Fatal(err)
	}
	if err := l.carryACMEAccount("app", oldDEK, newDEK); err != nil {
		t.Fatal(err)
	}
	for name, b := range map[string][]byte{"old key": deriveDirectBranch(oldDEK), "new key": deriveDirectBranch(newDEK)} {
		k, err := acmeAccountKey("app", "abcd0000000000000000000000000000", [][]byte{b})
		if err != nil || !sameKey(k, before) {
			t.Fatalf("after add, a load on the %s: %v (same account: %v)", name, err, err == nil && sameKey(k, before))
		}
	}
	if err := l.retireACMEAccount("app"); err != nil {
		t.Fatal(err)
	}
	k, err := acmeAccountKey("app", "abcd0000000000000000000000000000", [][]byte{deriveDirectBranch(newDEK)})
	if err != nil || !sameKey(k, before) {
		t.Fatalf("after retire, the new key: %v", err)
	}
	if _, err := acmeAccountKey("app", "abcd0000000000000000000000000000", [][]byte{deriveDirectBranch(oldDEK)}); err == nil {
		t.Fatal("the old key still opens the account after retire")
	}
	// And it is NOT what a fresh derivation from the new key would give:
	// that is the account the old code would have moved to.
	moved, _ := directtls.AccountKey(deriveDirectBranch(newDEK))
	if sameKey(k, moved) {
		t.Fatal("the account moved with the volume key")
	}
	if hex.EncodeToString(l.directBranches["app"]) != hex.EncodeToString(deriveDirectBranch(newDEK)) {
		t.Fatal("the running app's branch did not move to the new key at retire")
	}
}

// Direct domains served before the fix, never sealed: the add phase seals
// the account they use now before the key moves.
func TestARotationSealsAnUnsealedAccountFirst(t *testing.T) {
	withACMEDir(t)
	l := rotationLauncher("app")
	want, _ := directtls.AccountKey(deriveDirectBranch(oldDEK))
	if err := l.carryACMEAccount("app", oldDEK, newDEK); err != nil {
		t.Fatal(err)
	}
	k, err := acmeAccountKey("app", "abcd0000000000000000000000000000", [][]byte{deriveDirectBranch(newDEK)})
	if err != nil || !sameKey(k, want) {
		t.Fatalf("load on the new key: %v", err)
	}
}

// A file no key of this volume opens is an error: never a silent new
// account.
func TestASealedAccountThatDoesNotOpenIsRefused(t *testing.T) {
	withACMEDir(t)
	if _, err := acmeAccountKey("app", "abcd0000000000000000000000000000", [][]byte{deriveDirectBranch(oldDEK)}); err != nil {
		t.Fatal(err)
	}
	_, err := acmeAccountKey("app", "abcd0000000000000000000000000000", [][]byte{deriveDirectBranch(newDEK)})
	if err == nil || !strings.Contains(err.Error(), "refusing to make another account") {
		t.Fatalf("a foreign key: %v", err)
	}
	// Another app id never reaches it: the file is keyed by the app id, and
	// the id is the GCM aad and in the KDF. That app gets its own file.
	s, err := readSealedAccount(acmeAccountPath("abcd0000000000000000000000000000"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := openSealedAccount(s, [][]byte{deriveDirectBranch(oldDEK)}, "beef0000000000000000000000000000"); err == nil {
		t.Fatal("another app id opened the account")
	}
	if _, err := acmeAccountKey("app", "beef0000000000000000000000000000", [][]byte{deriveDirectBranch(oldDEK)}); err != nil {
		t.Fatalf("another app's own account: %v", err)
	}
	if acmeAccountPath("beef0000000000000000000000000000") == acmeAccountPath("abcd0000000000000000000000000000") {
		t.Fatal("two apps share a file")
	}
}

// The case the runtime record exists for: the sealed file is deleted (by the
// app, or anything with write access to its /data). The next load must
// refuse, not quietly derive another account, even after a rotation.
func TestADeletedSealedAccountIsRefused(t *testing.T) {
	withACMEDir(t)
	if _, err := acmeAccountKey("app", "abcd0000000000000000000000000000", [][]byte{deriveDirectBranch(oldDEK)}); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(acmeAccountPath("abcd0000000000000000000000000000")); err != nil {
		t.Fatal(err)
	}
	for _, dek := range []string{oldDEK, newDEK} {
		if _, err := acmeAccountKey("app", "abcd0000000000000000000000000000", [][]byte{deriveDirectBranch(dek)}); err != ErrACMEAccountMissing {
			t.Fatalf("load after delete: %v, want ErrACMEAccountMissing", err)
		}
	}
	l := rotationLauncher("app")
	if err := l.carryACMEAccount("app", oldDEK, newDEK); err != ErrACMEAccountMissing {
		t.Fatalf("rotation after delete: %v, want ErrACMEAccountMissing", err)
	}
}

// A sealed file swapped for another account that the same volume key opens
// is refused: the record names the account by its public key.
func TestASwappedSealedAccountIsRefused(t *testing.T) {
	withACMEDir(t)
	branch := deriveDirectBranch(oldDEK)
	if _, err := acmeAccountKey("app", "abcd0000000000000000000000000000", [][]byte{branch}); err != nil {
		t.Fatal(err)
	}
	other, _ := directtls.AccountKey(deriveDirectBranch(newDEK))
	if err := sealAccountUnder(acmeAccountPath("abcd0000000000000000000000000000"), "abcd0000000000000000000000000000", other, [][]byte{branch}); err != nil {
		t.Fatal(err)
	}
	if _, err := acmeAccountKey("app", "abcd0000000000000000000000000000", [][]byte{branch}); err == nil || !strings.Contains(err.Error(), "not the one this runtime recorded") {
		t.Fatalf("swapped account: %v", err)
	}
}

// A deliberate reset clears the record and the file; only then does the
// next load seal a new account.
func TestForgetIsTheOnlyWayToANewAccount(t *testing.T) {
	withACMEDir(t)
	if _, err := acmeAccountKey("app", "abcd0000000000000000000000000000", [][]byte{deriveDirectBranch(oldDEK)}); err != nil {
		t.Fatal(err)
	}
	if err := ForgetACMEAccount("app", "abcd0000000000000000000000000000"); err != nil {
		t.Fatal(err)
	}
	k, err := acmeAccountKey("app", "abcd0000000000000000000000000000", [][]byte{deriveDirectBranch(newDEK)})
	want, _ := directtls.AccountKey(deriveDirectBranch(newDEK))
	if err != nil || !sameKey(k, want) {
		t.Fatalf("after forget: %v", err)
	}
}

// No direct domains and nothing sealed: a rotation has nothing to carry.
func TestARotationWithNoDirectDomainsWritesNothing(t *testing.T) {
	withACMEDir(t)
	l := rotationLauncher("app")
	l.directDomains["app"] = nil
	if err := l.carryACMEAccount("app", oldDEK, newDEK); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(acmeAccountPath("abcd0000000000000000000000000000")); !os.IsNotExist(err) {
		t.Fatalf("a file was written: %v", err)
	}
}

// Another app given a container name a deleted app used finds that app's
// file on the volume: it is never adopted (it opens under no key of the
// newcomer) and never removed; the newcomer seals its own account under its
// own app id.
func TestAStaleFileOfAnotherAppIsNeverAdopted(t *testing.T) {
	withACMEDir(t)
	oldApp, _ := directtls.AccountKey(deriveDirectBranch(oldDEK))
	if err := sealAccountUnder(legacyACMEAccountPath("app"), "abcd0000000000000000000000000000", oldApp, [][]byte{deriveDirectBranch(oldDEK)}); err != nil {
		t.Fatal(err)
	}
	branch := deriveDirectBranch(newDEK)
	want, _ := directtls.AccountKey(branch)
	got, err := acmeAccountKey("app", "ef010000000000000000000000000000", [][]byte{branch})
	if err != nil || !sameKey(got, want) {
		t.Fatalf("newcomer: %v", err)
	}
	if _, err := os.Stat(legacyACMEAccountPath("app")); err != nil {
		t.Fatal("the other app's file was removed")
	}
	if _, err := os.Stat(acmeAccountPath("abcd0000000000000000000000000000")); !os.IsNotExist(err) {
		t.Fatal("the other app's file was moved")
	}
	// A file under the app's own id that its branches do not open is
	// refused, never replaced.
	if _, err := acmeAccountKey("app", "ef010000000000000000000000000000", [][]byte{deriveDirectBranch(oldDEK)}); err == nil {
		t.Fatal("an account that opens under no key of this volume was accepted")
	}
}

// The app id becomes a file name: anything but 32 lowercase hex characters
// is refused before any path is built.
func TestAnAppIDThatIsNotHexIsRefused(t *testing.T) {
	withACMEDir(t)
	branch := deriveDirectBranch(oldDEK)
	for _, id := range []string{"", "abcd", "../../etc/passwd000000000000000", "ABCD0000000000000000000000000000", "abcd000000000000000000000000000/", "abcd00000000000000000000000000000"} {
		if _, err := acmeAccountKey("app", id, [][]byte{branch}); err == nil {
			t.Errorf("acmeAccountKey accepted %q", id)
		}
		if err := ForgetACMEAccount("app", id); err == nil {
			t.Errorf("ForgetACMEAccount accepted %q", id)
		}
	}
}
