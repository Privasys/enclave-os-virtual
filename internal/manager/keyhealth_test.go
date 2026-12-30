package manager

import (
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"
	"time"

	"go.uber.org/zap"

	"github.com/Privasys/enclave-os-virtual/internal/bootstrap"
	"github.com/Privasys/enclave-os-virtual/internal/stalekeys"
)

func TestKeyHealth(t *testing.T) {
	store, err := stalekeys.Open(filepath.Join(t.TempDir(), "stale.json"))
	if err != nil {
		t.Fatal(err)
	}
	givenUp, err := bootstrap.OpenGivenUp(filepath.Join(t.TempDir(), "given-up.json"))
	if err != nil {
		t.Fatal(err)
	}
	s := &Server{log: zap.NewNop(), cfg: Config{StaleKeys: store, GivenUp: givenUp}}
	get := func(role string) (int, map[string]json.RawMessage) {
		w := httptest.NewRecorder()
		s.handleKeyHealth(w, withRole(httptest.NewRequest(http.MethodGet, "/api/v1/key-health", nil), role))
		var body map[string]json.RawMessage
		_ = json.Unmarshal(w.Body.Bytes(), &body)
		return w.Code, body
	}
	prevMem := memoryFigure
	t.Cleanup(func() { memoryFigure = prevMem })
	memoryFigure = func() (*bootstrap.MemoryFigure, error) {
		return &bootstrap.MemoryFigure{TotalMiB: 8000, AvailableMiB: 2304, NeededMiB: 2048}, nil
	}
	if code, _ := get(""); code != http.StatusForbidden {
		t.Fatalf("no role: %d", code)
	}
	code, body := get("monitoring")
	if code != http.StatusOK || string(body["stale_key_generations"]) != "[]" || string(body["given_up_generations"]) != "[]" {
		t.Fatalf("empty: %d %s", code, body["stale_key_generations"])
	}
	if err := store.Add(stalekeys.Entry{StaleHandle: "k/v2", SourceHandle: "k/v1", TargetEndpoints: []string{"y"}, At: time.Unix(1, 0).UTC(), AppID: []byte{1}}); err != nil {
		t.Fatal(err)
	}
	code, body = get("monitoring")
	var list []map[string]any
	_ = json.Unmarshal(body["stale_key_generations"], &list)
	if code != http.StatusOK || len(list) != 1 || list[0]["stale_handle"] != "k/v2" || list[0]["app_id"] != nil {
		t.Fatalf("listed: %d %v", code, list)
	}
	if got := string(body["memory"]); got != `{"total_mib":8000,"available_mib":2304,"needed_for_key_test_mib":2048}` {
		t.Fatalf("memory: %s", got)
	}
	memoryFigure = func() (*bootstrap.MemoryFigure, error) { return nil, errors.New("unreadable") }
	if code, body = get("monitoring"); code != http.StatusOK || string(body["memory"]) != "null" {
		t.Fatalf("unknown memory: %d %q", code, body["memory"])
	}
	s.cfg.GivenUp = nil
	if code, _ := get("monitoring"); code != http.StatusServiceUnavailable {
		t.Fatalf("unreadable given-up list: %d", code)
	}
	s.cfg.StaleKeys, s.cfg.GivenUp = nil, givenUp
	if code, _ := get("monitoring"); code != http.StatusServiceUnavailable {
		t.Fatalf("unreadable list: %d", code)
	}
}
