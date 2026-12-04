//go:build testhooks

package manager

import (
	"bytes"
	"encoding/base64"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"go.uber.org/zap"

	"github.com/Privasys/enclave-os-virtual/internal/launcher"
)

const (
	rewrapV1 = "1111111111111111111111111111111111111111111111111111111111111111"
	rewrapV2 = "2222222222222222222222222222222222222222222222222222222222222222"
	rewrapV3 = "3333333333333333333333333333333333333333333333333333333333333333"
)

type rewrapRig struct {
	t   *testing.T
	dir string
	s   *Server
}

// load is a manager that has just loaded the app with the volume key keyHex,
// reading the records the one before it left in dir.
func (r *rewrapRig) load(keyHex string) {
	r.t.Helper()
	l := launcher.New(launcher.Config{}, zap.NewNop())
	launcher.RegisterAppForTest(l, "ctr-a", "a.example", launcher.FreezeState{AppID: "0123456789abcdef0123456789abcdef"}, nil)
	wrap, err := launcher.HolderWrapKeyForTest(l, "ctr-a", keyHex)
	if err != nil {
		r.t.Fatal(err)
	}
	launcher.SetHolderFoldersForTest(l, "ctr-a", []launcher.ResourceDecl{{
		Kind: launcher.AppStorageKind, Name: "workspace", Permissions: []string{"read", "write"},
		Options: map[string]any{"unattended": true},
	}}, wrap)
	r.s = &Server{log: zap.NewNop(), caps: newCapabilityBroker(r.dir, nil), holdersOpen: newHolderState(), events: newEventHub(), launcher: l, folderOps: &fakeFolders{missing: true}}
}

func (r *rewrapRig) appID() string { return r.s.launcher.ContainerFreezeState("ctr-a").AppID }

func (r *rewrapRig) mint(sub string, fill byte) {
	r.t.Helper()
	decl, ok := r.s.resourceDecl("ctr-a", "workspace")
	if !ok {
		r.t.Fatal("no declaration")
	}
	p, err := r.s.caps.create("ctr-a", r.appID(), resourceAppSelf, sub, decl)
	if err != nil {
		r.t.Fatal(err)
	}
	key := base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{fill}, 64))
	rec := httptest.NewRecorder()
	r.s.mintHolderCapability(rec, httptest.NewRequest("POST", "/", strings.NewReader(`{"nonce":"`+p.Nonce+`","setup":{"key_b64":"`+key+`"}}`)), "ctr-a", r.appID(), sub)
	if rec.Code != http.StatusCreated {
		r.t.Fatalf("mint %d %s", rec.Code, rec.Body.String())
	}
}

func (r *rewrapRig) rotate(oldKey, newKey string, retire bool) {
	r.t.Helper()
	if err := launcher.RotateHolderKeyForTest(r.s.launcher, "ctr-a", oldKey, newKey, retire); err != nil {
		r.t.Fatal(err)
	}
	if err := r.s.rewrapHolderKeys("ctr-a"); err != nil {
		r.t.Fatal(err)
	}
}

func (r *rewrapRig) opens(when, sub string, fill byte, want bool) {
	r.t.Helper()
	hf, err := r.s.launcher.HolderFolders("ctr-a")
	if err != nil {
		r.t.Fatal(err)
	}
	g := r.s.caps.granted(r.appID(), "workspace", sub)
	if g == nil || g.WrappedKey == "" {
		r.t.Fatalf("%s: no stored key for %s", when, sub)
	}
	raw, err := openStoredKey(hf, g)
	if got := err == nil && bytes.Equal(raw, bytes.Repeat([]byte{fill}, 64)); got != want {
		r.t.Fatalf("%s: %s opens = %v (%v), want %v", when, sub, got, err, want)
	}
}

// A rotation's add phase leaves every holder's key readable with the volume
// key it leaves and with the one it moves to, for the holders there were and
// for one who approves in between; its retire phase leaves the new one only.
func TestHolderKeysFollowAVolumeKeyRotation(t *testing.T) {
	r := &rewrapRig{t: t, dir: t.TempDir()}
	r.load(rewrapV1)
	r.mint("alice", 1)
	r.rotate(rewrapV1, rewrapV2, false)
	r.mint("bob", 2)
	for _, key := range []string{rewrapV1, rewrapV2} {
		r.load(key)
		r.opens("after add, loaded with "+key[:1], "alice", 1, true)
		r.opens("after add, loaded with "+key[:1], "bob", 2, true)
	}
	// The retire phase reaches a manager that loaded the app since the add.
	r.rotate("", "", true)
	if g := r.s.caps.granted(r.appID(), "workspace", "alice"); g.NextWrappedKey != "" {
		t.Fatal("a retired rotation leaves one copy")
	}
	r.load(rewrapV2)
	r.opens("retired", "alice", 1, true)
	r.opens("retired", "bob", 2, true)
	r.load(rewrapV1)
	r.opens("retired, with the old key", "alice", 1, false)
	r.opens("retired, with the old key", "bob", 2, false)
}

// The retire phase in the manager that did the add, and a rotation after one
// that was never retired.
func TestHolderKeysFollowChainedRotations(t *testing.T) {
	r := &rewrapRig{t: t, dir: t.TempDir()}
	r.load(rewrapV1)
	r.mint("alice", 1)
	r.rotate(rewrapV1, rewrapV2, false)
	r.rotate(rewrapV2, rewrapV3, false)
	r.opens("second add", "alice", 1, true)
	r.load(rewrapV2)
	r.opens("second add, loaded with the key before", "alice", 1, true)
	r.load(rewrapV3)
	r.opens("second add, loaded with the new key", "alice", 1, true)

	r = &rewrapRig{t: t, dir: t.TempDir()}
	r.load(rewrapV1)
	r.mint("alice", 1)
	r.rotate(rewrapV1, rewrapV2, false)
	r.rotate("", "", true)
	r.opens("retired in place", "alice", 1, true)
	r.mint("bob", 2)
	r.load(rewrapV2)
	r.opens("retired in place, loaded", "alice", 1, true)
	r.opens("retired in place, loaded", "bob", 2, true)
}

// A record that was already locked does not stop the rotation and is left as
// it is; a revoked one gets no key back; one that cannot be written fails the
// phase, with its old copy kept.
func TestRewrapLeavesLockedAndRevokedRecords(t *testing.T) {
	r := &rewrapRig{t: t, dir: t.TempDir()}
	r.load(rewrapV3)
	r.mint("locked", 9)
	r.load(rewrapV1)
	r.mint("alice", 1)
	r.mint("gone", 3)
	r.s.caps.revoke(r.appID(), grantKey(r.appID(), "workspace", "gone"))
	before := r.s.caps.granted(r.appID(), "workspace", "locked").WrappedKey
	r.rotate(rewrapV1, rewrapV2, false)
	if g := r.s.caps.granted(r.appID(), "workspace", "locked"); g.WrappedKey != before || g.NextWrappedKey != "" {
		t.Fatal("a locked record changed")
	}
	if g := r.s.caps.granted(r.appID(), "workspace", "gone"); g.WrappedKey != "" || g.NextWrappedKey != "" {
		t.Fatal("a revoked record has a key again")
	}
	r.load(rewrapV2)
	r.opens("beside a locked record", "alice", 1, true)

	g := r.s.caps.granted(r.appID(), "workspace", "alice")
	kept := *g
	tmp := filepath.Join(r.s.caps.appDir(r.appID()), "grants", grantKey(r.appID(), "workspace", "alice")+".json.tmp")
	if err := os.Mkdir(tmp, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := launcher.RotateHolderKeyForTest(r.s.launcher, "ctr-a", rewrapV2, rewrapV3, false); err != nil {
		t.Fatal(err)
	}
	if err := r.s.rewrapHolderKeys("ctr-a"); err == nil {
		t.Fatal("a record that cannot be written must fail the phase")
	}
	if g.WrappedKey != kept.WrappedKey || g.NextWrappedKey != kept.NextWrappedKey {
		t.Fatal("a failed write must keep the old copies")
	}
	r.opens("after a failed write", "alice", 1, true)
}

// A refusal that lands between the listing of the records and the write of
// the holder's is never written over.
func TestRewrapNeverUndoesARefusal(t *testing.T) {
	r := &rewrapRig{t: t, dir: t.TempDir()}
	r.load(rewrapV1)
	r.mint("alice", 1)
	if err := launcher.RotateHolderKeyForTest(r.s.launcher, "ctr-a", rewrapV1, rewrapV2, false); err != nil {
		t.Fatal(err)
	}
	hf, err := r.s.launcher.HolderFolders("ctr-a")
	if err != nil {
		t.Fatal(err)
	}
	listed := r.s.caps.grantsFor(r.appID())
	decl, _ := r.s.resourceDecl("ctr-a", "workspace")
	p, err := r.s.caps.create("ctr-a", r.appID(), resourceAppSelf, "alice", decl)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := r.s.caps.resolve(p.Nonce, "denied", "", nil); err != nil {
		t.Fatal(err)
	}
	if len(listed) != 1 {
		t.Fatalf("listed %d records", len(listed))
	}
	if moved, err := r.s.rewrapHolderKey(hf, r.appID(), grantKey(r.appID(), "workspace", "alice"), listed[0]); moved || err != nil {
		t.Fatalf("a replaced record: moved %v, %v", moved, err)
	}
	r.load(rewrapV1)
	if g := r.s.caps.granted(r.appID(), "workspace", "alice"); !g.denied() || g.WrappedKey != "" || g.NextWrappedKey != "" {
		t.Fatalf("the refusal is gone from the volume: %s", g.Status)
	}
}

// The refusal route waits for a re-wrap under way.
func TestARefusalWaitsForTheRewrap(t *testing.T) {
	r := &rewrapRig{t: t, dir: t.TempDir()}
	r.load(rewrapV1)
	decl, _ := r.s.resourceDecl("ctr-a", "workspace")
	p, err := r.s.caps.create("ctr-a", r.appID(), resourceAppSelf, "alice", decl)
	if err != nil {
		t.Fatal(err)
	}
	r.s.holderKeys.Lock()
	done := make(chan int, 1)
	go func() {
		rec := httptest.NewRecorder()
		r.s.serveCapabilityWellKnown(rec, httptest.NewRequest("POST", capabilityResultPath, strings.NewReader(`{"nonce":"`+p.Nonce+`","status":"denied"}`)), "ctr-a")
		done <- rec.Code
	}()
	select {
	case code := <-done:
		t.Fatalf("a refusal was recorded (%d) during the re-wrap", code)
	case <-time.After(100 * time.Millisecond):
	}
	r.s.holderKeys.Unlock()
	if code := <-done; code != http.StatusOK {
		t.Fatalf("refusal %d", code)
	}
	if g := r.s.caps.granted(r.appID(), "workspace", "alice"); !g.denied() {
		t.Fatal("refusal not recorded")
	}
}

// A retire phase that reaches a load with the old key keeps the copy for the
// new one, which is all the next load has.
func TestRetireInALoadWithTheOldKey(t *testing.T) {
	r := &rewrapRig{t: t, dir: t.TempDir()}
	r.load(rewrapV1)
	r.mint("alice", 1)
	r.rotate(rewrapV1, rewrapV2, false)
	r.load(rewrapV1)
	r.rotate("", "", true)
	r.opens("retired, still loaded with the old key", "alice", 1, true)
	r.load(rewrapV2)
	r.opens("retired, loaded with the new key", "alice", 1, true)
}
