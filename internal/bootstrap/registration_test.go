package bootstrap

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
)

func TestOpenSealedPayloadRoundTrip(t *testing.T) {
	key, _, err := newHPKEKey()
	if err != nil {
		t.Fatal(err)
	}
	want := sealedRegistrationPayload{
		EnclaveID:  "11111111-2222-3333-4444-555555555555",
		Credential: "cred-abc",
		CACert:     "CERT",
		CAKey:      "KEY",
		ManagerEnv: map[string]string{"MGMT_URL": "https://api-test"},
	}
	plain, _ := json.Marshal(want)
	sealed := sealHPKEFor(t, key.PublicKey(), registrationHPKELabel, "m1", plain)
	got, err := openSealedPayload(key, "m1", sealed)
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	if got.EnclaveID != want.EnclaveID || got.Credential != want.Credential ||
		got.CACert != want.CACert || got.CAKey != want.CAKey {
		t.Fatalf("payload mismatch: %+v", got)
	}

	// Wrong recipient key must not open.
	other, _, _ := newHPKEKey()
	if _, err := openSealedPayload(other, "m1", sealed); err == nil {
		t.Fatal("sealed payload opened with the wrong key")
	}
}

func TestOpenSealedPayloadRejectsIncomplete(t *testing.T) {
	key, _, _ := newHPKEKey()
	plain, _ := json.Marshal(sealedRegistrationPayload{CACert: "CERT"}) // no key/credential
	sealed := sealHPKEFor(t, key.PublicKey(), registrationHPKELabel, "m1", plain)
	if _, err := openSealedPayload(key, "m1", sealed); err == nil {
		t.Fatal("incomplete payload accepted")
	}
}

func TestRegistrationListenerTokenCheck(t *testing.T) {
	tokenCh := make(chan string, 1)
	resultCh := make(chan registrationResult, 1)
	h := registrationListener(tokenCh, resultCh)
	tokenCh <- "good-token"

	post := func(body string) int {
		rec := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodPost, "/registration-result", bytes.NewReader([]byte(body)))
		h.ServeHTTP(rec, req)
		return rec.Code
	}

	if code := post(`{"status":"approved","callback_token":"wrong"}`); code != http.StatusUnauthorized {
		t.Fatalf("wrong token: got %d, want 401", code)
	}
	if code := post(`{"status":"approved","callback_token":"good-token","sealed":"x"}`); code != http.StatusOK {
		t.Fatalf("good token: got %d, want 200", code)
	}
	select {
	case res := <-resultCh:
		if res.Status != "approved" {
			t.Fatalf("result status %q", res.Status)
		}
	default:
		t.Fatal("result not delivered")
	}
}

func TestReadEnvFile(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "manager.env")
	content := "# comment\nMGMT_URL=https://api-test\nENCLAVE_ID = abc \n\nBAD-LINE\n"
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	env, err := readEnvFile(path)
	if err != nil {
		t.Fatal(err)
	}
	// Only accepted keys with well-formed values are kept (internal/managerenv):
	// "ENCLAVE_ID = abc" is not a UUID, so it is dropped.
	if env["MGMT_URL"] != "https://api-test" || env["ENCLAVE_ID"] != "" {
		t.Fatalf("parsed: %+v", env)
	}
}
