package apppolicy

import (
	"encoding/json"
	"os"
	"strings"
	"testing"
)

// The shared app approval vectors (wire formats §16, §16.4, condition 5):
// the runtime accepts app_policy.vault_op for its document and refuses the
// "where: runtime" entries.
type approvalVectors struct {
	AppPolicy struct {
		AppID    string `json:"app_id"`
		Approver string `json:"approver"`
		Document string `json:"document"`
		Exp      int64  `json:"exp"`
		Nonce    string `json:"nonce"`
		Seq      uint64 `json:"seq"`
		Target   string `json:"target"`
		Text     string `json:"text"`
		VaultOp  string `json:"vault_op"`
	} `json:"app_policy"`
	Refused []struct {
		Name     string `json:"name"`
		Where    string `json:"where"`
		Document string `json:"document"`
		VaultOp  string `json:"vault_op"`
	} `json:"refused"`
}

func loadApprovalVectors(t *testing.T) approvalVectors {
	t.Helper()
	raw, err := os.ReadFile("testdata/app_approval_vectors.json")
	if err != nil {
		t.Fatal(err)
	}
	var v approvalVectors
	if err := json.Unmarshal(raw, &v); err != nil {
		t.Fatal(err)
	}
	return v
}

func approvalClaims(sub, vaultOp, nonce string, exp int64) map[string]interface{} {
	return map[string]interface{}{
		"sub": sub, "amr": []interface{}{"webauthn"}, "vault_op": vaultOp, "nonce": nonce, "exp": float64(exp),
	}
}

func parseVectorDoc(t *testing.T, raw string) *Document {
	t.Helper()
	var doc Document
	if err := json.Unmarshal([]byte(raw), &doc); err != nil {
		t.Fatal(err)
	}
	return &doc
}

func TestApprovalV2MatchesTheSharedVectors(t *testing.T) {
	v := loadApprovalVectors(t)
	ap := v.AppPolicy
	sub := strings.TrimPrefix(ap.Approver, "oidc:0:")
	rawDoc := []byte(ap.Document)
	if DocumentDigest(rawDoc) != ap.Target {
		t.Fatalf("target: %s, want %s", DocumentDigest(rawDoc), ap.Target)
	}
	got, err := BindingV2(HandleFor(ap.AppID), ap.Target, ap.Seq, ap.Approver, ap.Nonce, ap.Exp)
	if err != nil || got != ap.VaultOp {
		t.Fatalf("vault_op %q (%v), want %q", got, err, ap.VaultOp)
	}
	doc := parseVectorDoc(t, ap.Document)
	if who, err := CheckApproval(ap.AppID, doc, rawDoc, approvalClaims(sub, ap.VaultOp, ap.Nonce, ap.Exp)); err != nil || who != sub {
		t.Fatalf("the app_policy vector was refused: %q %v", who, err)
	}

	runtime := 0
	for _, r := range v.Refused {
		if r.Where != "runtime" {
			continue
		}
		runtime++
		// Each refused approval is presented with the document in hand, the
		// vector's app_policy document, for the app it belongs to.
		if _, err := CheckApproval(ap.AppID, doc, rawDoc, approvalClaims(sub, r.VaultOp, ap.Nonce, ap.Exp)); err == nil {
			t.Errorf("%s: accepted", r.Name)
		}
		// And the accepted approval never approves the other document.
		if r.Document != "" {
			other := parseVectorDoc(t, r.Document)
			if _, err := CheckApproval(ap.AppID, other, []byte(r.Document), approvalClaims(sub, ap.VaultOp, ap.Nonce, ap.Exp)); err == nil {
				t.Errorf("%s: the app_policy approval approved another document", r.Name)
			}
		}
	}
	if runtime != 3 {
		t.Fatalf("%d runtime refusals in the vectors, want 3", runtime)
	}
}

// The handle comes from the app the container was loaded with: a document for
// another app is refused even with a matching approval for that app.
func TestApprovalV2BindsTheLoadedApp(t *testing.T) {
	v := loadApprovalVectors(t)
	ap := v.AppPolicy
	sub := strings.TrimPrefix(ap.Approver, "oidc:0:")
	doc := parseVectorDoc(t, ap.Document)
	if _, err := CheckApproval("fedcba9876543210fedcba9876543210", doc, []byte(ap.Document), approvalClaims(sub, ap.VaultOp, ap.Nonce, ap.Exp)); err == nil {
		t.Fatal("an approval was checked against an app other than the loaded one")
	}
	// Another subject: the approver line changes, the binding fails.
	if _, err := CheckApproval(ap.AppID, doc, []byte(ap.Document), approvalClaims("someone-else", ap.VaultOp, ap.Nonce, ap.Exp)); err == nil {
		t.Fatal("an approval made by one subject verified for another")
	}
}

func TestApprovalV2RefusesBrokenLines(t *testing.T) {
	for _, c := range []struct{ handle, approver, nonce string }{
		{"app:x:policy\napp:y", "oidc:0:s", "n"},
		{"app:x:policy", "oidc:0:s\nx", "n"},
		{"app:x:policy", "oidc:0:s", ""},
		{"app:x:policy", "oidc:0:s", "n\r"},
		{"", "oidc:0:s", "n"},
	} {
		if _, err := BindingV2(c.handle, "ab", 1, c.approver, c.nonce, 1); err == nil {
			t.Errorf("%q accepted", c)
		}
	}
}
