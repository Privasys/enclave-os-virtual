package stalekeys

import (
	"os"
	"path/filepath"
	"runtime"
	"testing"
	"time"
)

func TestStoreSurvivesReopenAndClears(t *testing.T) {
	p := filepath.Join(t.TempDir(), "stale.json")
	s, err := Open(p)
	if err != nil || len(s.Views()) != 0 || s.Views() == nil {
		t.Fatalf("empty open: %v %v", s.Views(), err)
	}
	e := Entry{StaleHandle: "k/v2", SourceHandle: "k/v1", TargetEndpoints: []string{"x"}, At: time.Unix(1, 0).UTC(), VaultMrenclave: "aa"}
	if err := s.Add(e); err != nil {
		t.Fatal(err)
	}
	e.TargetEndpoints = []string{"y", "x"}
	if err := s.Add(e); err != nil {
		t.Fatal(err)
	}
	if runtime.GOOS != "windows" {
		if fi, _ := os.Stat(p); fi.Mode().Perm() != 0o600 {
			t.Fatalf("mode %o", fi.Mode().Perm())
		}
	}
	s2, err := Open(p)
	if err != nil {
		t.Fatal(err)
	}
	v := s2.Views()
	if len(v) != 1 || v[0].StaleHandle != "k/v2" || len(v[0].TargetEndpoints) != 2 {
		t.Fatalf("reopened: %+v", v)
	}
	if err := s2.Update("k/v2", []string{"y"}); err != nil {
		t.Fatal(err)
	}
	if v := s2.Views(); len(v[0].TargetEndpoints) != 1 || v[0].TargetEndpoints[0] != "y" {
		t.Fatalf("narrowed: %+v", v)
	}
	if err := s2.Update("k/v2", nil); err != nil {
		t.Fatal(err)
	}
	s3, _ := Open(p)
	if len(s3.Views()) != 0 {
		t.Fatalf("not cleared: %+v", s3.Views())
	}
}

func TestCorruptFileIsAnError(t *testing.T) {
	p := filepath.Join(t.TempDir(), "stale.json")
	if err := os.WriteFile(p, []byte("{not json"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Open(p); err == nil {
		t.Fatal("a corrupt list read as empty")
	}
}
