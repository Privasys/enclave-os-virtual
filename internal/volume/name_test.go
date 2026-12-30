package volume

import (
	"strings"
	"testing"
)

func TestValidName(t *testing.T) {
	for _, bad := range []string{
		"",
		"../../data",
		"a/b",
		"/data",
		"..",
		".hidden",
		"-lead",
		"trail-",
		"a..b",
		"a b",
		"a\x00b",
		strings.Repeat("a", 77),
	} {
		if ValidName(bad) == nil {
			t.Errorf("%q accepted", bad)
		}
	}
	for _, good := range []string{
		"drive",
		"globaml-coordinator",
		"web-browser-lightpanda",
		"app_1.v2",
		strings.Repeat("a", 76),
	} {
		if err := ValidName(good); err != nil {
			t.Errorf("%q refused: %v", good, err)
		}
	}
}

// Every entry point refuses a bad name before it builds a path from it:
// none of these reaches LVM, cryptsetup or the filesystem.
func TestEntryPointsRefuseBadNames(t *testing.T) {
	m := &Manager{}
	const bad = "../../data"
	if m.Exists(bad) || m.IsOpen(bad) {
		t.Error("Exists or IsOpen answered true")
	}
	if _, err := m.Create(bad, "", "k", false, true); err == nil {
		t.Error("Create")
	}
	if _, err := m.OpenSnapshot(bad, "k"); err == nil {
		t.Error("OpenSnapshot")
	}
	for name, err := range map[string]error{
		"Reserve":   m.Reserve(bad, ""),
		"Close":     m.Close(bad),
		"Remove":    m.Remove(bad),
		"Resize":    m.Resize(bad, "1G"),
		"AddKey":    m.AddKey(bad, "a", "b"),
		"RemoveKey": m.RemoveKey(bad, "a"),
		"Rekey":     m.Rekey(bad, "a", "b"),
		"TestKey":   m.TestKey(bad, "a"),
		"Release":   m.Release(bad),
	} {
		if err == nil || !strings.Contains(err.Error(), "invalid container name") {
			t.Errorf("%s: %v", name, err)
		}
	}
}
