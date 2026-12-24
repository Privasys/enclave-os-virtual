package ratls

import (
	"crypto/tls"
	"encoding/asn1"
	"fmt"
	"os"
	"path/filepath"
	"testing"
)

var oidTestDeps = asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 65230, 6, 1}

// writeExtensionsLikeTheManager replaces name's extensions file the way
// internal/extensions.Write does: a temporary file, then a rename.
func writeExtensionsLikeTheManager(t *testing.T, dir, name, body string) {
	t.Helper()
	target := filepath.Join(dir, name+".json")
	if err := os.WriteFile(target+".tmp", []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(target+".tmp", target); err != nil {
		t.Fatal(err)
	}
}

// A change to what a leaf attests reaches the next handshake with no Caddy
// reload (a reload closes connections that have not sent a request yet), and
// keeps the name's key.
func TestRewrittenExtensionsReachTheNextLeafWithoutAReload(t *testing.T) {
	g := defaultGetter(t)
	hello := &tls.ClientHelloInfo{ServerName: testAppName}

	before := leafFor(t, g, hello)
	if hasExtension(before, oidTestDeps) {
		t.Fatal("the first leaf already carries the dependency set")
	}
	if again := leafFor(t, g, hello); string(again.Raw) != string(before.Raw) {
		t.Fatal("an unchanged file re-minted the leaf")
	}

	body := fmt.Sprintf(`{"extensions":[{"oid":%q,"value":"YXBw"},{"oid":%q,"value":"ZGVwcw=="}]}`,
		oidTestApp.String(), oidTestDeps.String())
	writeExtensionsLikeTheManager(t, g.ExtensionsDir, testAppName, body)

	after := leafFor(t, g, hello)
	if !hasExtension(after, oidTestDeps) || !hasExtension(after, oidTestApp) {
		t.Fatal("the rewritten extensions did not reach the next leaf")
	}
	if string(after.RawSubjectPublicKeyInfo) != string(before.RawSubjectPublicKeyInfo) {
		t.Fatal("an extensions change rotated the name's key")
	}
	if again := leafFor(t, g, hello); string(again.Raw) != string(after.Raw) {
		t.Fatal("the new leaf is not cached")
	}

	// The same bytes written again are a new file: re-minting is safe, and
	// the leaf still carries them.
	writeExtensionsLikeTheManager(t, g.ExtensionsDir, testAppName, body)
	if same := leafFor(t, g, hello); !hasExtension(same, oidTestDeps) {
		t.Fatal("a rewrite with the same bytes lost the extension")
	}
}

// The default name's leaf follows its file too.
func TestDefaultNameLeafFollowsItsFile(t *testing.T) {
	g := defaultGetter(t)
	hello := &tls.ClientHelloInfo{ServerName: testDefaultName}
	if leaf := leafFor(t, g, hello); hasExtension(leaf, oidTestDeps) {
		t.Fatal("unexpected extension")
	}
	writeExtensionsLikeTheManager(t, g.ExtensionsDir, testDefaultName,
		fmt.Sprintf(`{"extensions":[{"oid":%q,"value":"ZGVwcw=="}]}`, oidTestDeps.String()))
	if leaf := leafFor(t, g, hello); !hasExtension(leaf, oidTestDeps) {
		t.Fatal("the default name's leaf did not follow its file")
	}
}
