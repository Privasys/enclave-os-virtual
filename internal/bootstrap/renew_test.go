package bootstrap

import (
	"errors"
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"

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
