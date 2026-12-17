package launcher

import (
	"errors"
	"os"
	"strings"
	"testing"

	"go.uber.org/zap"

	"github.com/Privasys/enclave-os-virtual/internal/insights"
)

func TestInsightsBlockFromLabel(t *testing.T) {
	good := `{"tools":[],"insights":{"vocabulary":1,"routes":["/","/documents/:id"],"dimensions":{"role":["viewer","editor"]},"rows_per_slot":500}}`
	b, v, err := insightsBlockFromLabel(good)
	if err != nil || b == nil || v == nil || b.RowsPerSlot != 500 {
		t.Fatalf("good: %+v %v %v", b, v, err)
	}
	// From the configuration: no lists here, none compiled yet.
	b, v, err = insightsBlockFromLabel(`{"insights":{"lists":"configuration","beacon":true}}`)
	if err != nil || b == nil || v != nil || !b.FromConfiguration() {
		t.Fatalf("configuration: %+v %v %v", b, v, err)
	}
	// Absent, null, or no label: insights off, no error.
	for _, raw := range []string{"", `{"tools":[]}`, `{"insights":null}`} {
		if b, v, err := insightsBlockFromLabel(raw); b != nil || v != nil || err != nil {
			t.Errorf("%q: %+v %v %v", raw, b, v, err)
		}
	}
	// Present but wrong: refused, never run without the insights it declares.
	for name, raw := range map[string]string{
		"unknown field":            `{"insights":{"vocabulary":1,"routes":["/"],"colour":"red"}}`,
		"bad route":                `{"insights":{"vocabulary":1,"routes":["no-slash"]}}`,
		"bad dimension value":      `{"insights":{"vocabulary":1,"dimensions":{"role":["Viewer"]}}}`,
		"too many rows":            `{"insights":{"vocabulary":1,"routes":["/"],"rows_per_slot":20001}}`,
		"configuration with lists": `{"insights":{"lists":"configuration","routes":["/"]}}`,
		"unknown lists source":     `{"insights":{"lists":"somewhere","vocabulary":1}}`,
	} {
		if _, _, err := insightsBlockFromLabel(raw); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestInsightsVolumeOK(t *testing.T) {
	if insightsVolumeOK(LoadRequest{}) || insightsVolumeOK(LoadRequest{Storage: "1G"}) {
		t.Fatal("insights without a vault-backed volume")
	}
	if !insightsVolumeOK(LoadRequest{Storage: "1G", KeyHandle: "apps.privasys.org/x/storage-kek/v1"}) {
		t.Fatal("a vault-backed volume refused")
	}
}

// A volume that cannot hold the store refuses the deploy, with the size; a
// store that opens starts a counter and closes with the app.
func TestOpenInsightsStore(t *testing.T) {
	prev, prevMutable := insightsOpen, volumeRootMutable
	t.Cleanup(func() { insightsOpen, volumeRootMutable = prev, prevMutable })
	// The fakes below open no real volume: the root flag step only runs fn.
	volumeRootMutable = func(_ string, fn func() error) error { return fn() }
	l := New(Config{}, zap.NewNop())
	_, v, err := insightsBlockFromLabel(`{"insights":{"vocabulary":1,"routes":["/"]}}`)
	if err != nil {
		t.Fatal(err)
	}
	b, _ := insights.ParseBlock([]byte(`{"vocabulary":1,"routes":["/"]}`))

	insightsOpen = func(string, int) (*os.File, *insights.Store, []string, error) {
		return nil, nil, []string{"file not a root-owned single-link regular file: moved to x"}, insights.ErrNoRoom
	}
	a := &appInsights{block: b, vocab: v}
	err = l.openInsightsStore("app", "/run/containers/app", a)
	if err == nil || !strings.Contains(err.Error(), "cannot hold") || !strings.Contains(err.Error(), "bytes") {
		t.Fatalf("no room: %v", err)
	}
	insightsOpen = func(string, int) (*os.File, *insights.Store, []string, error) {
		return nil, nil, nil, errors.New("boom")
	}
	if err := l.openInsightsStore("app", "/run/containers/app", a); err == nil {
		t.Fatal("an open error was swallowed")
	}

	// A real store in memory.
	f, err := os.CreateTemp(t.TempDir(), "store")
	if err != nil {
		t.Fatal(err)
	}
	insightsOpen = func(_ string, rows int) (*os.File, *insights.Store, []string, error) {
		if rows != insights.DefaultRowsPerSlot {
			t.Errorf("rows %d", rows)
		}
		if err := f.Truncate(insights.FileSize(rows)); err != nil {
			return nil, nil, nil, err
		}
		s, err := insights.Format(f, rows)
		return f, s, nil, err
	}
	if err := l.openInsightsStore("app", "/run/containers/app", a); err != nil {
		t.Fatal(err)
	}
	if a.counter == nil || a.store == nil || a.file == nil {
		t.Fatalf("not opened: %+v", a)
	}
	a.close()
	if _, err := f.Write([]byte{0}); err == nil {
		t.Fatal("the store file was left open")
	}
}
