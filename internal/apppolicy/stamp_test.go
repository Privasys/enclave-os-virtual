// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0.

package apppolicy

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"testing"
)

// After a restart the control plane re-sends the stored document with its
// original token, long expired. The document the app already enforces is
// recognised by its bytes, and its stamp comes from the pin.
func TestRedeliveryOfTheSameDocumentIsAlreadyInForce(t *testing.T) {
	idp := newIdP()
	path := filepath.Join(t.TempDir(), "pins.json")
	s, err := NewStore(path, idp)
	if err != nil {
		t.Fatal(err)
	}
	doc := docJSON(3, `,"domains":["dar.example.org"]`)
	env := envelope(t, doc, idp.approve(t, "owner-1", doc))
	if _, _, err := s.Accept(env, testApp, testOwners); err != nil {
		t.Fatal(err)
	}
	again, err := NewStore(path, idp)
	if err != nil {
		t.Fatal(err)
	}
	seq, digest, ok := again.StampFor(testApp)
	want := sha256.Sum256([]byte(doc))
	if !ok || seq != 3 || digest != want {
		t.Fatalf("stamp after reload = %d %x %v, want 3 %x", seq, digest, ok, want)
	}
	idp.fail = true // the token has expired by now
	if _, _, err := again.Accept(env, testApp, testOwners); !errors.Is(err, ErrAlreadyInForce) {
		t.Fatalf("re-delivery = %v, want already in force", err)
	}
}

// Any other document at the pin's seq is not a re-delivery: it goes through
// the full checks and is refused.
func TestADifferentDocumentAtTheSameSeqIsRefused(t *testing.T) {
	idp := newIdP()
	s := newStore(t, idp)
	doc := docJSON(3, "")
	if _, _, err := s.Accept(envelope(t, doc, idp.approve(t, "owner-1", doc)), testApp, testOwners); err != nil {
		t.Fatal(err)
	}
	other := docJSON(3, `,"domains":["evil.example.org"]`)
	_, _, err := s.Accept(envelope(t, other, idp.approve(t, "owner-1", other)), testApp, testOwners)
	if err == nil || errors.Is(err, ErrAlreadyInForce) || errors.Is(err, ErrStampRestored) {
		t.Fatalf("a different document at the same seq = %v, want refused", err)
	}
	if _, digest, _ := s.StampFor(testApp); digest != sha256.Sum256([]byte(doc)) {
		t.Fatal("the refused document changed the stamp")
	}
}

// writeOldPin stores a pin as a runtime from before kept documents wrote it:
// its members, no document.
func writeOldPin(t *testing.T, p pin) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "pins.json")
	raw, err := json.Marshal(map[string]pin{testApp: p})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

// A pin from before kept documents restores its stamp once, from a
// re-delivered document whose every member equals what the pin enforces. No
// token is needed: the document can claim nothing the pin does not enforce.
func TestAnOldPinRestoresItsStampFromAMatchingDocument(t *testing.T) {
	callers := `{"entries":[{"app_id":"aa"}],"platforms":["c513b146"]}`
	path := writeOldPin(t, pin{Approver: "owner-1", Seq: 5, Domains: []string{"dar.example.org"},
		AllowedCallers: json.RawMessage(callers), Owners: []string{"owner-1"}})
	idp := newIdP()
	idp.fail = true
	s, err := NewStore(path, idp)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, ok := s.StampFor(testApp); ok {
		t.Fatal("an old pin has a stamp before any re-delivery")
	}
	// The same members, in another key order: compared by meaning.
	doc := docJSON(5, `,"owners":["owner-1"],"allowed_callers":{"platforms":["c513b146"],"entries":[{"app_id":"aa"}]},"domains":["dar.example.org"]`)
	env := envelope(t, doc, "expired-token")
	if _, _, err := s.Accept(env, testApp, testOwners); !errors.Is(err, ErrStampRestored) {
		t.Fatalf("matching re-delivery = %v, want stamp restored", err)
	}
	seq, digest, ok := s.StampFor(testApp)
	if !ok || seq != 5 || digest != sha256.Sum256([]byte(doc)) {
		t.Fatalf("stamp = %d %x %v", seq, digest, ok)
	}
	// From then on the pin holds the document: the next re-delivery is
	// already in force, and the restore never happens twice.
	reloaded, err := NewStore(path, idp)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := reloaded.Accept(env, testApp, testOwners); !errors.Is(err, ErrAlreadyInForce) {
		t.Fatalf("second re-delivery = %v, want already in force", err)
	}
}

// Any member that differs from the pin, or that the pin has and the document
// lacks, keeps the stamp absent until the owner signs again.
func TestAnOldPinRefusesADocumentThatDiffers(t *testing.T) {
	base := pin{Approver: "owner-1", Seq: 5, Domains: []string{"dar.example.org"},
		AllowedCallers: json.RawMessage(`{"entries":[{"app_id":"aa"}]}`),
		Constellation:  &Constellation{Mrenclave: "ab", Endpoints: []string{"v1:1"}}}
	cases := map[string]string{
		"other callers":         `,"allowed_callers":{"entries":[{"app_id":"bb"}]},"domains":["dar.example.org"],"constellation":{"mrenclave":"ab","endpoints":["v1:1"]}`,
		"other domains":         `,"allowed_callers":{"entries":[{"app_id":"aa"}]},"domains":["evil.example.org"],"constellation":{"mrenclave":"ab","endpoints":["v1:1"]}`,
		"no constellation":      `,"allowed_callers":{"entries":[{"app_id":"aa"}]},"domains":["dar.example.org"]`,
		"dependencies added":    `,"allowed_callers":{"entries":[{"app_id":"aa"}]},"domains":["dar.example.org"],"constellation":{"mrenclave":"ab","endpoints":["v1:1"]},"dependencies":{"entries":[]}`,
		"another approver":      `,"approver":"stranger","allowed_callers":{"entries":[{"app_id":"aa"}]},"domains":["dar.example.org"],"constellation":{"mrenclave":"ab","endpoints":["v1:1"]}`,
		"owners the pin lacks":  `,"owners":["owner-9"],"allowed_callers":{"entries":[{"app_id":"aa"}]},"domains":["dar.example.org"],"constellation":{"mrenclave":"ab","endpoints":["v1:1"]}`,
		"other constellation":   `,"allowed_callers":{"entries":[{"app_id":"aa"}]},"domains":["dar.example.org"],"constellation":{"mrenclave":"ab","endpoints":["v2:1"]}`,
	}
	for name, extra := range cases {
		t.Run(name, func(t *testing.T) {
			idp := newIdP()
			idp.fail = true
			s, err := NewStore(writeOldPin(t, base), idp)
			if err != nil {
				t.Fatal(err)
			}
			doc := docJSON(5, extra)
			_, _, err = s.Accept(envelope(t, doc, "expired-token"), testApp, testOwners)
			if err == nil || errors.Is(err, ErrStampRestored) || errors.Is(err, ErrAlreadyInForce) {
				t.Fatalf("Accept = %v, want refused", err)
			}
			if _, _, ok := s.StampFor(testApp); ok {
				t.Fatal("a differing document restored the stamp")
			}
		})
	}
}

// The listing names each pin by app id, seq and document digest, and carries
// no document.
func TestPinsListsAppSeqAndDigestOnly(t *testing.T) {
	idp := newIdP()
	s := newStore(t, idp)
	doc := docJSON(2, `,"domains":["dar.example.org"]`)
	if _, _, err := s.Accept(envelope(t, doc, idp.approve(t, "owner-1", doc)), testApp, testOwners); err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256([]byte(doc))
	got := s.Pins()
	if len(got) != 1 || got[0] != (PinSummary{AppID: testApp, Seq: 2, DocSHA256: hex.EncodeToString(sum[:])}) {
		t.Fatalf("Pins() = %+v", got)
	}
	raw, _ := json.Marshal(got)
	if json.Valid(raw) && len(raw) > 200 {
		t.Fatalf("listing too large, a body leaked: %s", raw)
	}
}
