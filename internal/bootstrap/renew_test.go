package bootstrap

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"go.uber.org/zap"

	"github.com/Privasys/enclave-os-virtual/internal/vaultkey"
)

func TestSkippedGenerations(t *testing.T) {
	const k = "apps.privasys.org/abc/manager/data"
	for _, tc := range []struct {
		from, to string
		want     []string
		ok       bool
	}{
		{k + "/v1", k + "/v2", nil, true},
		{k + "/v9", k + "/v10", nil, true},
		{k + "/v1", k + "/v4", []string{k + "/v2", k + "/v3"}, true},
		{k + "/v2", k + "/v2", nil, false},
		{k + "/v3", k + "/v2", nil, false},
		{k + "/v1", "apps.privasys.org/other/manager/data/v2", nil, false},
		{k + "/v1", k + "/v11", nil, false},
		{k + "/v1", k + "/v02", nil, false},
		{k + "/v1", k + "/vx", nil, false},
		{k, k + "/v1", nil, false},
		{"", "", nil, false},
	} {
		got, err := skippedGenerations(tc.from, tc.to)
		if (err == nil) != tc.ok || !slices.Equal(got, tc.want) {
			t.Errorf("%s -> %s: %v, %v", tc.from, tc.to, got, err)
		}
	}
	if got, err := skippedGenerations(k+"/v1", k+"/v10"); err != nil || len(got) != maxGenerationStep-1 {
		t.Errorf("the largest step: %v, %v", got, err)
	}
}

func openStore(t *testing.T, path string) *GivenUpStore {
	t.Helper()
	s, err := OpenGivenUp(path)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func lostAt(handles ...string) evidenceFunc {
	return func(h string) *GivenUpGeneration {
		if !slices.Contains(handles, h) {
			return nil
		}
		return &GivenUpGeneration{Handle: h, SourceHandle: "k/v1", Endpoints: []string{"a"}, At: time.Now(),
			Members: []vaultkey.MemberRead{{Endpoint: "a", State: vaultkey.StateAbsent}}}
	}
}

// A failed generation is given up only when the vaults show it is lost and
// the list is on the disk; the next renewal then steps over it, also after a
// restart.
func TestAFailedRenewalDoesNotBlockTheNext(t *testing.T) {
	path := filepath.Join(t.TempDir(), "given-up.json")
	s := openStore(t, path)
	cause := errors.New("a vault did not answer")
	var gone *GivenUpError

	if err := settle(s, "k/v2", cause, lostAt()); !errors.Is(err, cause) || errors.As(err, &gone) || s.has("k/v2") {
		t.Fatalf("no evidence: %v", err)
	}
	if err := allowSkips(s, []string{"k/v2"}, lostAt()); err == nil {
		t.Fatal("stepped over a generation nobody gave up")
	}
	if err := settle(s, "k/v2", cause, lostAt("k/v2")); !errors.As(err, &gone) || gone.Handle != "k/v2" || !errors.Is(err, cause) {
		t.Fatalf("lost: %v", err)
	}
	s = openStore(t, path) // the manager restarted
	if err := allowSkips(s, []string{"k/v2"}, lostAt()); err != nil {
		t.Fatalf("stepping over a listed one: %v", err)
	}
	if l := s.List(); len(l) != 1 || l[0].Handle != "k/v2" || l[0].SourceHandle != "k/v1" || len(l[0].Members) != 1 {
		t.Fatalf("list = %+v", l)
	}
}

// The list was lost: each skipped generation is asked of the vaults again,
// all of them must be lost, and they are listed again.
func TestALostListIsRebuiltFromTheVaults(t *testing.T) {
	s := openStore(t, filepath.Join(t.TempDir(), "given-up.json"))
	if err := allowSkips(s, []string{"k/v2", "k/v3"}, lostAt("k/v2")); err == nil {
		t.Fatal("stepped over v3 with no evidence")
	}
	if err := allowSkips(s, []string{"k/v2", "k/v3"}, lostAt("k/v2", "k/v3")); err != nil || !s.has("k/v2") || !s.has("k/v3") {
		t.Fatalf("both lost: %v", err)
	}
}

// Nothing is given up, or stepped over, while the list cannot be written or
// could not be read.
func TestNothingIsGivenUpWithoutTheList(t *testing.T) {
	dir := t.TempDir()
	s := openStore(t, filepath.Join(dir, "missing", "given-up.json"))
	for name, st := range map[string]*GivenUpStore{"not written": s, "not read": nil} {
		var gone *GivenUpError
		if err := settle(st, "k/v2", errors.New("x"), lostAt("k/v2")); err == nil || errors.As(err, &gone) || st.has("k/v2") {
			t.Fatalf("%s: %v", name, err)
		}
		if err := allowSkips(st, []string{"k/v2"}, lostAt("k/v2")); err == nil {
			t.Fatalf("%s: stepped over", name)
		}
	}
	bad := filepath.Join(dir, "bad.json")
	if err := os.WriteFile(bad, []byte("{"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := OpenGivenUp(bad); err == nil {
		t.Fatal("a corrupt list was read as empty")
	}
}

// An entry leaves the list once its key has expired at the vaults.
func TestGivenUpEntriesExpire(t *testing.T) {
	s := openStore(t, filepath.Join(t.TempDir(), "given-up.json"))
	for h, age := range map[string]time.Duration{"k/v2": givenUpKept + time.Hour, "k/v3": 80 * 24 * time.Hour} {
		if err := s.add(GivenUpGeneration{Handle: h, At: time.Now().Add(-age)}); err != nil {
			t.Fatal(err)
		}
	}
	if l := s.List(); len(l) != 1 || l[0].Handle != "k/v3" {
		t.Fatalf("list = %+v", l)
	}
}

// While one renewal or rotation runs, another is refused before it asks any
// vault: it would take the half-made generation for a lost one.
func TestOneDataKeyOperationAtATime(t *testing.T) {
	prev, prevLuks := dataKeyLock, isLuks
	t.Cleanup(func() { dataKeyLock, isLuks = prev, prevLuks })
	dataKeyLock = filepath.Join(t.TempDir(), "run", "data-key.lock")
	looked := 0
	isLuks = func(context.Context, string) bool { looked++; return false }

	unlock, err := lockDataKey()
	if err != nil {
		t.Fatal(err)
	}
	renew := func() error {
		_, _, err := RenewDataDEK(context.Background(), zap.NewNop(), Config{}, "/nonexistent", &RotateBundle{})
		return err
	}
	rotate := func() error {
		return RotateDataDEK(context.Background(), zap.NewNop(), Config{}, "/nonexistent", &RotateBundle{})
	}
	for name, f := range map[string]func() error{"renew": renew, "rotate": rotate} {
		if err := f(); !errors.Is(err, ErrDataKeyBusy) {
			t.Errorf("%s beside another operation: %v", name, err)
		}
	}
	if looked != 0 {
		t.Error("the disk was looked at without the lock")
	}
	unlock()
	for name, f := range map[string]func() error{"renew": renew, "rotate": rotate} {
		if err := f(); err == nil || errors.Is(err, ErrDataKeyBusy) {
			t.Errorf("%s once the lock is free: %v", name, err)
		}
	}
	if looked != 2 {
		t.Errorf("looked %d times", looked)
	}
}

// The generation the header names is the live key: it leaves the list when a
// renewal reaches it, and is never shown even if it stayed there.
func TestTheLiveGenerationIsNeverALeftover(t *testing.T) {
	withProfile(t, "production")
	prev := exportToken
	t.Cleanup(func() { exportToken = prev })
	loc := locFixture()
	header := loc.Handle
	exportToken = func(context.Context, string, string) ([]byte, error) { return json.Marshal(loc) }
	device := func() (string, error) { return "/dev/x", nil }

	path := filepath.Join(t.TempDir(), "given-up.json")
	s := openStore(t, path)
	for _, h := range []string{header, "k/v3"} {
		if err := s.add(GivenUpGeneration{Handle: h, At: time.Now()}); err != nil {
			t.Fatal(err)
		}
	}
	left, err := s.Leftovers(context.Background(), device)
	if err != nil || len(left) != 1 || left[0].Handle != "k/v3" {
		t.Fatalf("leftovers = %+v, %v", left, err)
	}
	exportToken = func(context.Context, string, string) ([]byte, error) { return nil, errors.New("read error") }
	if _, err := s.Leftovers(context.Background(), device); err == nil {
		t.Fatal("shown without knowing which one is live")
	}
	unlistLive(zap.NewNop(), s, header)
	if s = openStore(t, path); s.has(header) || !s.has("k/v3") {
		t.Fatal("the live generation is still listed, or another one left the list")
	}
}

// What the error itself shows is never asked of the vaults again. A generation
// that could not be discarded must not be read: a read ends any later discard.
func TestEvidenceOfTheErrorComesFirst(t *testing.T) {
	asked := false
	ask := func(h string) *GivenUpGeneration { asked = true; return lostAt("k/v2")(h) }
	for _, tc := range []struct {
		name        string
		err         error
		lost, asked bool
	}{
		{"not discarded", fmt.Errorf("x: %w", &vaultkey.StaleGenerationError{StaleHandle: "k/v2", Members: []string{"a", "b"}, Cause: errors.New("y")}), true, false},
		{"read back wrong", &vaultkey.ReadBackError{GivenUp: true, Members: []vaultkey.MemberRead{{Endpoint: "a", State: vaultkey.StateWrong}}}, true, false},
		{"read back unanswered", &vaultkey.ReadBackError{}, false, false},
		{"anything else", errors.New("timeout"), true, true},
	} {
		asked = false
		if got := evidenceOf(tc.err, "k/v1", []string{"a", "b"}, ask)("k/v2"); (got != nil) != tc.lost || asked != tc.asked {
			t.Errorf("%s: %+v, asked %v", tc.name, got, asked)
		}
	}
}

// Nothing is created when the test of the new key could not run.
func TestReadyToMove(t *testing.T) {
	prevMem, prevTest := readMemInfo, luksTestKey
	t.Cleanup(func() { readMemInfo, luksTestKey = prevMem, prevTest })
	var opens error
	luksTestKey = func(context.Context, string, string) error { return opens }
	mem := func(s string) { readMemInfo = func() ([]byte, error) { return []byte(s), nil } }
	mem("MemTotal: 9000000 kB\nMemAvailable:    3000000 kB\n")
	if err := readyToMove(context.Background(), "d", "aa"); err != nil {
		t.Fatal(err)
	}
	opens = errors.New("wrong key")
	if readyToMove(context.Background(), "d", "aa") == nil {
		t.Fatal("the current key does not open the header")
	}
	opens = nil
	for _, s := range []string{"MemAvailable: 2000000 kB\n", "MemTotal: 9000000 kB\n"} {
		if mem(s); readyToMove(context.Background(), "d", "aa") == nil {
			t.Fatalf("accepted %q", s)
		}
	}
}
