package ratls

import (
	"os"
	"strings"
	"testing"

	"github.com/caddyserver/caddy/v2"
)

// The manager escapes every brace of a maintenance page before it enters
// the Caddy config (internal/caddy literalBody, mirrored here line for line,
// since that package is not a dependency of this module). This runs Caddy's
// own replacer, as static_response does, over the escaped page: what comes
// out must be the page, byte for byte, with no placeholder expanded.
func escapeBraces(s string) string {
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		if s[i] == '{' || s[i] == '}' {
			b.WriteByte('\\')
		}
		b.WriteByte(s[i])
	}
	return b.String()
}

func TestTheReplacerReturnsAnEscapedPageLiterally(t *testing.T) {
	t.Setenv("PRIVASYS_TEST_SECRET", "leaked")
	f, err := os.CreateTemp("", "secret")
	if err != nil {
		t.Fatal(err)
	}
	defer os.Remove(f.Name())
	_, _ = f.WriteString("file-leaked")
	f.Close()
	for _, page := range []string{
		"{env.PRIVASYS_TEST_SECRET}",
		"{file." + f.Name() + "}",
		"{http.request.header.Cookie} {system.hostname} {time.now}",
		`<p>a\{b\} \\{c} {{nested}} } { \ \\ end\</p>`,
		"plain text, no braces",
	} {
		repl := caddy.NewReplacer()
		got := repl.ReplaceKnown(escapeBraces(page), "")
		if got != page {
			t.Errorf("page %q came out as %q", page, got)
		}
		if strings.Contains(got, "leaked") {
			t.Errorf("a placeholder was expanded: %q", got)
		}
	}
}
