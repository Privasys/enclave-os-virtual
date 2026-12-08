package launcher

import (
	"strings"
	"testing"

	"go.uber.org/zap"
)

func TestMaintenanceMessageRules(t *testing.T) {
	for _, ok := range []string{"", "Back at 14:00.\nSee https://status.example.com", strings.Repeat("é", 280)} {
		if _, good := maintenanceMessage(ok); !good {
			t.Errorf("refused %q", ok)
		}
	}
	for _, bad := range []string{strings.Repeat("a", 281), "a\tb", "a‮b", "a​b", "a\x00b", string([]byte{0xff})} {
		if _, good := maintenanceMessage(bad); good {
			t.Errorf("accepted %q", bad)
		}
	}
}

// The notice is text: markup is escaped and a URL never becomes a link.
func TestDefaultPageEscapesTheNotice(t *testing.T) {
	p := defaultMaintenancePage("<script>alert(1)</script>\nhttps://evil.example/x?a=\"b\"")
	if strings.Contains(p, "<script>alert") || strings.Contains(p, "<a ") || strings.Contains(p, `"b"`) {
		t.Fatalf("notice not escaped: %s", p)
	}
	if !strings.Contains(p, "&lt;script&gt;") || !strings.Contains(p, "<br>https://evil.example/x?a=&#34;b&#34;") {
		t.Fatalf("notice missing: %s", p)
	}
	if strings.Contains(defaultMaintenancePage(""), "<script") {
		t.Fatal("the default page carries script")
	}
}

func TestLabelPageRules(t *testing.T) {
	if _, ok := labelMaintenancePage([]byte("<p>ok</p>")); !ok {
		t.Fatal("a small UTF-8 page was refused")
	}
	for _, bad := range [][]byte{nil, []byte{0xff, 0xfe}, make([]byte, maxMaintenancePage+1)} {
		if _, ok := labelMaintenancePage(bad); ok {
			t.Errorf("accepted a page of %d bytes", len(bad))
		}
	}
}

// A label page wins over the notice; a refused notice falls back to the
// default text.
func TestSetMaintenancePage(t *testing.T) {
	l := New(Config{}, zap.NewNop())
	l.setMaintenancePage("a", []byte("<p>own</p>"), "ignored")
	if l.maint.page("a") != "<p>own</p>" {
		t.Fatal("the image's page was not used")
	}
	l.setMaintenancePage("b", nil, "bad‮")
	if p := l.maint.page("b"); !strings.Contains(p, "being updated") {
		t.Fatal("a refused notice did not fall back to the default text")
	}
	if p := l.maint.page("never-loaded"); !strings.Contains(p, "Back in a moment") {
		t.Fatal("an unknown container has no default page")
	}
}
