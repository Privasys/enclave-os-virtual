package vaultkey

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"
)

// ownedPolicy is a key policy whose owner is an OIDC subject, as the /data keys
// of m1 and Imperial are.
const ownedPolicy = `{"version":1,"principals":{"owner":{"Oidc":{"issuer":"https://privasys.id","sub":"bertrand"}}},"operations":[]}`

// fakeMarks stands in for the manager's verifier: it hands back the claims of a
// token it minted, as VerifyLastingApproval does once the signature checks.
type fakeMarks struct {
	tokens map[string]map[string]interface{}
}

func (f *fakeMarks) verify(token string) (map[string]interface{}, error) {
	c, ok := f.tokens[token]
	if !ok {
		return nil, errors.New("signature check failed")
	}
	return c, nil
}

// mark builds a statement for endpoint and has sub approve it.
func (f *fakeMarks) mark(t *testing.T, iss, sub, endpoint, memberID string) DestroyedMark {
	t.Helper()
	return f.statement(t, iss, sub, endpoint, memberID, destroyedType, 1796700000)
}

// statement builds a statement of any type and date, approved by sub at
// stated_at (the identity provider's iat).
func (f *fakeMarks) statement(t *testing.T, iss, sub, endpoint, memberID, typ string, statedAt int64) DestroyedMark {
	t.Helper()
	return f.statementAt(t, iss, sub, endpoint, memberID, typ, statedAt, statedAt)
}

// statementAt is statement with the approval's iat chosen apart from stated_at.
func (f *fakeMarks) statementAt(t *testing.T, iss, sub, endpoint, memberID, typ string, statedAt, iat int64) DestroyedMark {
	t.Helper()
	st := fmt.Sprintf(`{"v":1,"type":%q,"group_id":"g44","group_name":"prod-v0.44.0","member_id":%q,"member_name":"gone-member","remaining":[{"name":"one","endpoint":"s1:54304"},{"name":"two","endpoint":"s2:54304"}],"endpoint":%q,"evidence":"host reinstalled, store gone","stated_at":%d}`, typ, memberID, endpoint, statedAt)
	sum := sha256.Sum256([]byte(st))
	nonce, exp := fmt.Sprintf("n%d", len(f.tokens)), iat+300
	op, err := DestroyedBinding("g44", strings.ToLower(memberID), hex.EncodeToString(sum[:]), "oidc:0:"+sub, nonce, exp)
	if err != nil {
		t.Fatal(err)
	}
	token := fmt.Sprintf("tok%d", len(f.tokens))
	f.tokens[token] = map[string]interface{}{"iss": iss, "sub": sub, "amr": []interface{}{"webauthn"},
		"nonce": nonce, "exp": float64(exp), "iat": float64(iat), "vault_op": op}
	return DestroyedMark{Statement: []byte(st), ApprovalToken: token}
}

// destroyedFleet is goneFleet(4) with an owned policy, s3 and s4 unreachable.
func destroyedFleet(t *testing.T) (map[string]*fakeVault, Config, Config, *fakeMarks) {
	t.Helper()
	vs, src, dst := goneFleet(t, 4)
	for _, v := range vs {
		if v.policies != nil {
			v.policies["k/v1"] = json.RawMessage(ownedPolicy)
		}
	}
	delete(vs, "s3:54304")
	delete(vs, "s4:54304")
	fleet(t, vs)
	f := &fakeMarks{tokens: map[string]map[string]interface{}{}}
	src.VerifyMark = f.verify
	return vs, src, dst, f
}

// 2 of 4 left is not a majority, but with the 2 others marked destroyed by
// the key's owner the group counts 2 of 2: the key moves.
func TestDestroyedMarksLetTwoOfFourMove(t *testing.T) {
	vs, src, dst, f := destroyedFleet(t)
	if err := renewGone(src, dst, "s3:54304", "s4:54304"); err == nil || !strings.Contains(err.Error(), "majority") {
		t.Fatalf("without marks: %v, want the majority refusal", err)
	}
	src.Destroyed = []DestroyedMark{
		f.mark(t, "https://privasys.id", "bertrand", "s3:54304", "unknown"),
		f.mark(t, "https://privasys.id", "bertrand", "S4:54304", strings.Repeat("ab", 32)),
	}
	if err := renewGone(src, dst, "s3:54304", "s4:54304"); err != nil {
		t.Fatalf("with both marks: %v", err)
	}
	if createdOnTarget(vs) != 2 {
		t.Fatal("the key was not created on the target")
	}
}

// One mark of two: 2 left of 3 counted is a majority, so the key moves too.
func TestOneDestroyedMarkCountsOneMemberOut(t *testing.T) {
	_, src, dst, f := destroyedFleet(t)
	src.Destroyed = []DestroyedMark{f.mark(t, "https://privasys.id", "bertrand", "s3:54304", "unknown")}
	if err := renewGone(src, dst, "s3:54304", "s4:54304"); err != nil {
		t.Fatal(err)
	}
}

// Every way a mark can fail stops the move; a bad mark is never just dropped.
func TestDestroyedMarksThatDoNotHoldStopTheMove(t *testing.T) {
	cases := map[string]func(t *testing.T, f *fakeMarks, src *Config){
		"another subject": func(t *testing.T, f *fakeMarks, src *Config) {
			src.Destroyed = []DestroyedMark{f.mark(t, "https://privasys.id", "platform-admin", "s3:54304", "unknown")}
		},
		"another issuer": func(t *testing.T, f *fakeMarks, src *Config) {
			src.Destroyed = []DestroyedMark{f.mark(t, "https://other.example", "bertrand", "s3:54304", "unknown")}
		},
		"statement changed after approval": func(t *testing.T, f *fakeMarks, src *Config) {
			m := f.mark(t, "https://privasys.id", "bertrand", "s3:54304", "unknown")
			m.Statement = []byte(strings.Replace(string(m.Statement), "host reinstalled", "host gone", 1))
			src.Destroyed = []DestroyedMark{m}
		},
		"unverifiable token": func(t *testing.T, f *fakeMarks, src *Config) {
			m := f.mark(t, "https://privasys.id", "bertrand", "s3:54304", "unknown")
			m.ApprovalToken = "forged"
			src.Destroyed = []DestroyedMark{m}
		},
		"endpoint not named gone": func(t *testing.T, f *fakeMarks, src *Config) {
			src.Destroyed = []DestroyedMark{f.mark(t, "https://privasys.id", "bertrand", "s1:54304", "unknown")}
		},
		"endpoint outside the group": func(t *testing.T, f *fakeMarks, src *Config) {
			src.Destroyed = []DestroyedMark{f.mark(t, "https://privasys.id", "bertrand", "x9:54304", "unknown")}
		},
		"two marks for one member": func(t *testing.T, f *fakeMarks, src *Config) {
			src.Destroyed = []DestroyedMark{
				f.mark(t, "https://privasys.id", "bertrand", "s3:54304", "unknown"),
				f.mark(t, "https://privasys.id", "bertrand", "s3:54304", "unknown"),
			}
		},
		"no verifier": func(t *testing.T, f *fakeMarks, src *Config) {
			src.Destroyed = []DestroyedMark{f.mark(t, "https://privasys.id", "bertrand", "s3:54304", "unknown")}
			src.VerifyMark = nil
		},
		"bad member id": func(t *testing.T, f *fakeMarks, src *Config) {
			src.Destroyed = []DestroyedMark{f.mark(t, "https://privasys.id", "bertrand", "s3:54304", "m3")}
		},
	}
	for name, setup := range cases {
		t.Run(name, func(t *testing.T) {
			vs, src, dst, f := destroyedFleet(t)
			setup(t, f, &src)
			if err := renewGone(src, dst, "s3:54304", "s4:54304"); err == nil {
				t.Fatal("the move went ahead")
			}
			if createdOnTarget(vs) != 0 {
				t.Fatal("something was created on the target")
			}
		})
	}
}

// A member marked destroyed that answers with the key, or with the very id the
// mark names, is not destroyed: the move stops. A new vault at the address
// (another id, no such key) is consistent with the mark.
func TestADestroyedMemberThatAnswersStopsTheMove(t *testing.T) {
	liveID := strings.Repeat("cd", 32)
	cases := map[string]struct {
		v    *fakeVault
		id   string
		move bool
	}{
		"holds the key":           {v: source("m3"), id: "unknown"},
		"answers with its own id": {v: &fakeVault{member: liveID, billing: "b1"}, id: liveID},
		"a new vault with no key": {v: &fakeVault{member: strings.Repeat("ef", 32), billing: "b1"}, id: liveID, move: true},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			vs, src, dst, f := destroyedFleet(t)
			if c.v.policies != nil {
				c.v.policies["k/v1"] = json.RawMessage(ownedPolicy)
			}
			vs["s3:54304"] = c.v
			fleet(t, vs)
			src.Destroyed = []DestroyedMark{
				f.mark(t, "https://privasys.id", "bertrand", "s3:54304", c.id),
				f.mark(t, "https://privasys.id", "bertrand", "s4:54304", "unknown"),
			}
			err := renewGone(src, dst, "s3:54304", "s4:54304")
			if c.move && err != nil {
				t.Fatalf("move refused: %v", err)
			}
			if !c.move && (err == nil || !strings.Contains(err.Error(), "stopped")) {
				t.Fatalf("Renew = %v, want the move stopped", err)
			}
		})
	}
}

// A withdrawal later than the mark puts the member back in the count (2 of 4,
// refused); a mark later than a withdrawal counts it out again (2 of 2).
func TestTheLatestStatementPerMemberDecides(t *testing.T) {
	_, src, dst, f := destroyedFleet(t)
	src.Destroyed = []DestroyedMark{
		f.statement(t, "https://privasys.id", "bertrand", "s3:54304", "unknown", destroyedType, 100),
		f.statement(t, "https://privasys.id", "bertrand", "s3:54304", "unknown", withdrawnType, 200),
	}
	if err := renewGone(src, dst, "s3:54304", "s4:54304"); err == nil || !strings.Contains(err.Error(), "majority") {
		t.Fatalf("withdrawn mark: %v, want the majority refusal", err)
	}

	_, src, dst, f = destroyedFleet(t)
	src.Destroyed = []DestroyedMark{
		f.statement(t, "https://privasys.id", "bertrand", "s3:54304", "unknown", withdrawnType, 100),
		f.statement(t, "https://privasys.id", "bertrand", "s3:54304", "unknown", destroyedType, 300),
		f.statement(t, "https://privasys.id", "bertrand", "s4:54304", "unknown", destroyedType, 100),
	}
	if err := renewGone(src, dst, "s3:54304", "s4:54304"); err != nil {
		t.Fatalf("mark after a withdrawal: %v", err)
	}
}

// A withdrawal must verify like a mark: one signed by someone else stops the
// move, whatever it would have decided.
func TestAnUnverifiedWithdrawalStopsTheMove(t *testing.T) {
	_, src, dst, f := destroyedFleet(t)
	src.Destroyed = []DestroyedMark{
		f.mark(t, "https://privasys.id", "bertrand", "s3:54304", "unknown"),
		f.mark(t, "https://privasys.id", "bertrand", "s4:54304", "unknown"),
		f.statement(t, "https://privasys.id", "platform-admin", "s4:54304", "unknown", withdrawnType, 1796700500),
	}
	if err := renewGone(src, dst, "s3:54304", "s4:54304"); err == nil || !strings.Contains(err.Error(), "owner") {
		t.Fatalf("Renew = %v, want the foreign withdrawal refused", err)
	}
}

// stated_at orders a member's statements, so it must be the time of the
// owner's step-up: a statement dated a year after its approval, which would
// beat every later withdrawal, stops the move. Within 10 minutes is fine.
func TestStatedAtMustMatchTheApproval(t *testing.T) {
	const year = int64(365 * 24 * 3600)
	_, src, dst, f := destroyedFleet(t)
	src.Destroyed = []DestroyedMark{
		f.statementAt(t, "https://privasys.id", "bertrand", "s3:54304", "unknown", destroyedType, 1796700000+year, 1796700000),
		f.mark(t, "https://privasys.id", "bertrand", "s4:54304", "unknown"),
	}
	if err := renewGone(src, dst, "s3:54304", "s4:54304"); err == nil || !strings.Contains(err.Error(), "dated") {
		t.Fatalf("Renew = %v, want the far-dated statement refused", err)
	}

	_, src, dst, f = destroyedFleet(t)
	src.Destroyed = []DestroyedMark{
		f.statementAt(t, "https://privasys.id", "bertrand", "s3:54304", "unknown", destroyedType, 1796700000+540, 1796700000),
		f.mark(t, "https://privasys.id", "bertrand", "s4:54304", "unknown"),
	}
	if err := renewGone(src, dst, "s3:54304", "s4:54304"); err != nil {
		t.Fatalf("9 minutes apart: %v", err)
	}
}

// The members the card showed as remaining must be other members of the
// source group, each once.
func TestRemainingMustBeOtherMembersOfTheGroup(t *testing.T) {
	for name, remaining := range map[string]string{
		"outside the group": `[{"name":"x","endpoint":"x9:54304"}]`,
		"the marked member": `[{"name":"me","endpoint":"s3:54304"}]`,
		"named twice":       `[{"name":"one","endpoint":"s1:54304"},{"name":"one","endpoint":"s1:54304"}]`,
		"no name":           `[{"name":"","endpoint":"s1:54304"}]`,
		"none":              `[]`,
		"a member gone too": `[{"name":"one","endpoint":"s1:54304"},{"name":"four","endpoint":"s4:54304"}]`,
	} {
		t.Run(name, func(t *testing.T) {
			_, src, dst, f := destroyedFleet(t)
			m := f.mark(t, "https://privasys.id", "bertrand", "s3:54304", "unknown")
			m.Statement = []byte(strings.Replace(string(m.Statement),
				`[{"name":"one","endpoint":"s1:54304"},{"name":"two","endpoint":"s2:54304"}]`, remaining, 1))
			src.Destroyed = []DestroyedMark{m}
			if err := renewGone(src, dst, "s3:54304", "s4:54304"); err == nil {
				t.Fatal("the move went ahead")
			}
		})
	}
}

// The shared vector with privasys.id (idp internal/fido2/member_destroyed_test.go):
// the same statement and inputs give the same digest and vault_op on both sides.
func TestDestroyedBindingMatchesTheIdentityProvider(t *testing.T) {
	st := `{"v":1,"type":"privasys-member-destroyed","group_id":"274d4c4f-353d-4b7e-8aea-1a11b7697e0a","group_name":"prod-v0.44.0","member_id":"unknown","member_name":"paris-54304",` +
		`"remaining":[{"name":"london-54304","endpoint":"10.0.0.1:54304"},{"name":"roubaix-54304","endpoint":"10.0.0.2:54304"}],` +
		`"endpoint":"141.94.219.130:54304","evidence":"par-1 reinstalled with empty disks on 2026-12-05; the vault store is gone","stated_at":1796700000}`
	sum := sha256.Sum256([]byte(st))
	target := hex.EncodeToString(sum[:])
	if target != "9c5b6f6991a0ff88dfad8adfca8674683fd11afc0b04f240050f3cdf751a454c" {
		t.Fatalf("statement digest %s", target)
	}
	op, err := DestroyedBinding("274d4c4f-353d-4b7e-8aea-1a11b7697e0a", "unknown", target, "oidc:0:user-sub", "AAAAAAAAAAAAAAAAAAAAAA", 1796700600)
	if err != nil {
		t.Fatal(err)
	}
	if op != "fMqEOmP_alFQ7VBPtr9HjJkDJz22_iwaji_tFRc8zso" {
		t.Fatalf("vault_op %s", op)
	}
}
