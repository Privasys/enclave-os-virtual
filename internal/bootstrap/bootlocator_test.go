package bootstrap

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"go.uber.org/zap"
)

const testEnclaveID = "1efff2ac-fa67-45bd-9fd1-0c9ecbbcb9a4"

func testIssued() issuedLocator {
	return issuedLocator{
		Handle:            "apps.privasys.org/1efff2acfa6745bd9fd10c9ecbbcb9a4/manager/data/v3",
		Endpoints:         []string{"VAULT-B.example:8606", "vault-a.example:8605", "vault-b.example:8606"},
		Mrenclave:         "ABCDEF0123",
		AttestationServer: "https://as.privasys.org/verify",
	}
}

// Shared with management-service boot_locator_test.go: change both or neither.
func TestLocatorVectorMatchesTheControlPlane(t *testing.T) {
	c, err := testIssued().canonical(testEnclaveID)
	if err != nil {
		t.Fatal(err)
	}
	d := sha256.Sum256([]byte(c))
	if got := hex.EncodeToString(d[:]); got != "654829190dc00a71afa92b689caa356327d27f7981acbd7b537bba7674b3dcad" {
		t.Errorf("digest %s", got)
	}
	b := bootBindingV2(testEnclaveID, "nonce-1", d)
	if got := hex.EncodeToString(b[:]); got != "0a9699159973354e70986236428f9d27eb5bf1a106d240f6fed3620ed5e1535f3a028597edea94e64d88a628fd099cb6ff5950b2f8263d21341d15f4d34822a0" {
		t.Errorf("binding %s", got)
	}
}

// fakeControlPlane issues nonces and answers boot-token requests the way the
// control plane does, checking that the quote binds its nonce and the
// presented locator. answer decides the response.
type fakeControlPlane struct {
	t      *testing.T
	nonce  string
	answer func(presented issuedLocator) (int, any)
	quotes int
	// oldCP does not know a challenge's purpose. asked is the last challenge
	// request, as sent.
	oldCP bool
	asked string
	// onToken, when set, sees each boot-token request.
	onToken func(*http.Request)
}

func (f *fakeControlPlane) serve(w http.ResponseWriter, r *http.Request) {
	switch r.URL.Path {
	case "/api/v1/enclave/boot-challenge":
		raw, _ := io.ReadAll(r.Body)
		f.asked = string(raw)
		var req struct {
			Purpose string `json:"purpose"`
		}
		_ = json.Unmarshal(raw, &req)
		out := map[string]string{"nonce": f.nonce}
		if req.Purpose != "" && !f.oldCP {
			out["purpose"] = req.Purpose
		}
		_ = json.NewEncoder(w).Encode(out)
	case "/api/v1/enclave/boot-attestation-token":
		if f.onToken != nil {
			f.onToken(r)
		}
		var req struct {
			V         int           `json:"v"`
			EnclaveID string        `json:"enclave_id"`
			Nonce     string        `json:"nonce"`
			Quote     string        `json:"tdx_quote"`
			Locator   issuedLocator `json:"locator"`
		}
		_ = json.NewDecoder(r.Body).Decode(&req)
		quote, _ := base64.StdEncoding.DecodeString(req.Quote)
		c, err := req.Locator.canonical(req.EnclaveID)
		want := bootBindingV2(req.EnclaveID, f.nonce, sha256.Sum256([]byte(c)))
		if err != nil || req.V != 2 || req.Nonce != f.nonce || string(quote) != string(want[:]) {
			f.t.Errorf("the request does not bind the nonce and the locator: v=%d nonce=%q", req.V, req.Nonce)
		}
		status, body := f.answer(req.Locator)
		w.WriteHeader(status)
		_ = json.NewEncoder(w).Encode(body)
	default:
		w.WriteHeader(http.StatusNotFound)
	}
}

func withFakeControlPlane(t *testing.T, f *fakeControlPlane) {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(f.serve))
	t.Cleanup(srv.Close)
	oldURL, oldQuote := bootMgmtURL, getQuote
	t.Cleanup(func() { bootMgmtURL, getQuote = oldURL, oldQuote })
	bootMgmtURL = func(string) (string, error) { return srv.URL, nil }
	getQuote = func(rd [64]byte) ([]byte, error) { f.quotes++; return rd[:], nil }
}

func headerLocator() *vaultLocator {
	l := testIssued()
	return &vaultLocator{Type: "privasys-vault", Handle: l.Handle, Endpoints: l.Endpoints, Mrenclave: l.Mrenclave,
		AttestationServer: l.AttestationServer, MgmtURL: "https://api.developer.privasys.org", EnclaveID: strings.ToUpper(testEnclaveID)}
}

func TestBootTokenForTheIssuedLocator(t *testing.T) {
	f := &fakeControlPlane{t: t, nonce: "n-1", answer: func(p issuedLocator) (int, any) {
		return http.StatusOK, map[string]any{"token": "bearer", "locator": testIssued().normalized()}
	}}
	withFakeControlPlane(t, f)
	tok, err := FetchBootAttestationToken(context.Background(), Config{}, headerLocator())
	if err != nil || tok != "bearer" || f.quotes != 1 {
		t.Fatalf("token %q, err %v, %d quotes", tok, err, f.quotes)
	}
}

// A key check names its purpose, and sends no quote to a control plane that
// does not confirm it. A boot asks as it always did.
func TestAKeyCheckIsNotABoot(t *testing.T) {
	tokens := 0
	f := &fakeControlPlane{t: t, nonce: "n-5", onToken: func(*http.Request) { tokens++ }, answer: func(issuedLocator) (int, any) {
		return http.StatusOK, map[string]any{"token": "bearer", "locator": testIssued().normalized()}
	}}
	withFakeControlPlane(t, f)
	ctx := context.Background()
	if tok, err := fetchBootToken(ctx, Config{}, headerLocator(), "", purposeKeyCheck); err != nil || tok != "bearer" || !strings.Contains(f.asked, `"purpose":"key_check"`) {
		t.Fatalf("token %q, err %v, asked %s", tok, err, f.asked)
	}
	if _, err := FetchBootAttestationToken(ctx, Config{}, headerLocator()); err != nil || f.asked != `{"enclave_id":"`+testEnclaveID+`"}` {
		t.Fatalf("a boot: err %v, asked %s", err, f.asked)
	}
	// The real reader of a check, against a control plane without purposes.
	f.oldCP, f.quotes, tokens = true, 0, 0
	loc := headerLocator()
	loc.Threshold = 2
	_, _, err := readDataKeyFn(ctx, zap.NewNop(), Config{}, loc, nil)
	if !errors.Is(err, errNoKeyCheckPurpose) || f.quotes != 0 || tokens != 0 {
		t.Fatalf("err %v, %d quotes made, %d sent", err, f.quotes, tokens)
	}
	if _, err := FetchBootAttestationToken(ctx, Config{}, headerLocator()); err != nil {
		t.Fatalf("a boot with an older control plane: %v", err)
	}
}

// A header the control plane did not issue is refused there, and the boot
// stops: errLocatorRefused, which reconstructDEK does not retry.
func TestARewrittenHeaderIsRefused(t *testing.T) {
	f := &fakeControlPlane{t: t, nonce: "n-2", answer: func(issuedLocator) (int, any) {
		return http.StatusForbidden, map[string]string{"error": "the disk's key locator is not the one this enclave was issued"}
	}}
	withFakeControlPlane(t, f)
	_, err := FetchBootAttestationToken(context.Background(), Config{}, headerLocator())
	if !errors.Is(err, errLocatorRefused) {
		t.Fatalf("err = %v", err)
	}
}

// The enclave compares the control plane's answer with its own header too:
// an answer for another locator stops the boot.
func TestAnAnswerForAnotherLocatorIsRefused(t *testing.T) {
	f := &fakeControlPlane{t: t, nonce: "n-3", answer: func(issuedLocator) (int, any) {
		other := testIssued()
		other.Endpoints = []string{"vault-c.example:8607"}
		return http.StatusOK, map[string]any{"token": "bearer", "locator": other}
	}}
	withFakeControlPlane(t, f)
	_, err := FetchBootAttestationToken(context.Background(), Config{}, headerLocator())
	if !errors.Is(err, errLocatorRefused) {
		t.Fatalf("err = %v", err)
	}
}

// Another refusal (no live nonce, a quote that did not verify) is not a
// locator refusal: the boot retries.
func TestOtherRefusalsAreRetried(t *testing.T) {
	f := &fakeControlPlane{t: t, nonce: "n-4", answer: func(issuedLocator) (int, any) {
		return http.StatusForbidden, map[string]string{"error": "no live boot challenge for this nonce; ask for a new one"}
	}}
	withFakeControlPlane(t, f)
	_, err := FetchBootAttestationToken(context.Background(), Config{}, headerLocator())
	if err == nil || errors.Is(err, errLocatorRefused) {
		t.Fatalf("err = %v", err)
	}
}

func TestCanonicalEnclaveID(t *testing.T) {
	if id, err := canonicalEnclaveID(" 1EFFF2AC-FA67-45BD-9FD1-0C9ECBBCB9A4 "); err != nil || id != testEnclaveID {
		t.Errorf("%q %v", id, err)
	}
	for _, bad := range []string{"", "1efff2acfa6745bd9fd10c9ecbbcb9a4", "{1efff2ac-fa67-45bd-9fd1-0c9ecbbcb9a4}"} {
		if _, err := canonicalEnclaveID(bad); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
}

// The running manager confirms the locator its boot used (kept on tmpfs, not
// re-read from the disk) with the enclave's credential, read from
// manager.env, sent only as a bearer to the control plane.
func TestConfirmSendsTheBootLocatorWithTheEnclaveCredential(t *testing.T) {
	withProfile(t, "production")
	l := testIssued()
	blob, _ := json.Marshal(&vaultLocator{Type: "privasys-vault", Keyslots: []string{}, Handle: l.Handle, Endpoints: l.Endpoints,
		Mrenclave: l.Mrenclave, AttestationServer: "https://as.privasys.org/verify", Threshold: 2,
		MgmtURL: "https://api.developer.privasys.org", EnclaveID: testEnclaveID})
	old := bootLocatorStash
	t.Cleanup(func() { bootLocatorStash = old })
	bootLocatorStash = filepath.Join(t.TempDir(), "boot-locator.json")
	withDataKeyLock(t)
	if err := os.WriteFile(bootLocatorStash, blob, 0o600); err != nil {
		t.Fatal(err)
	}
	// The disk now says something else: it must not be what is confirmed.
	withHeader(t, locatorBlob(t, func(v *vaultLocator) { v.Mrenclave = "ffff" }))
	envPath := filepath.Join(t.TempDir(), "manager.env")
	if err := os.WriteFile(envPath, []byte("ENCLAVE_ID="+testEnclaveID+"\nENCLAVE_TOKEN=cred-1234567890abcdef\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	var gotAuth string
	var gotLocator issuedLocator
	f := &fakeControlPlane{t: t, nonce: "n-5", answer: func(p issuedLocator) (int, any) {
		gotLocator = p
		return http.StatusOK, map[string]any{"token": "bearer", "locator": testIssued().normalized()}
	}}
	withFakeControlPlane(t, f)
	f.onToken = func(r *http.Request) { gotAuth = r.Header.Get("Authorization") }
	if err := ConfirmBootLocator(context.Background(), Config{ManagerEnvPath: envPath}); err != nil {
		t.Fatal(err)
	}
	if gotAuth != "Bearer cred-1234567890abcdef" || !gotLocator.same(testIssued()) {
		t.Fatalf("Authorization = %q, locator %+v", gotAuth, gotLocator)
	}
	// Without a credential there is nothing to confirm with.
	if err := os.WriteFile(envPath, []byte("ENCLAVE_ID="+testEnclaveID+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := ConfirmBootLocator(context.Background(), Config{ManagerEnvPath: envPath}); err == nil {
		t.Fatal("confirmed without a credential")
	}
}
