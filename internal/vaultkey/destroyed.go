package vaultkey

// Members destroyed with their host (signed "destroyed" marks).
//
// The majority rule of gone.go guards against two things: a member we cannot
// hear from holding a newer policy that a move would undo, and a control plane
// that marks live members lost to act with a minority. A member whose store
// was destroyed with its host holds nothing, which answers the first. A mark
// answers the second only because it is not the control plane's: it is a
// statement the KEY'S OWNER approved by step-up (privasys.id's token carrying
// vault_op, as for app policies). The control plane stores and carries marks;
// it cannot make one.
//
// A verified mark takes its member out of the count entirely, so a group of 4
// with 2 destroyed is counted as 2 of 2. It is used only on the source side of
// a move, never to skip a member of a target group or in any key creation. The
// destroyed member is still asked once, and if it holds the key, or reports
// the member id the mark names, the move stops: that rule is what makes a
// withheld withdrawal harmless.

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"strings"
)

// OpMemberDestroyed is the approval operation a destroyed mark names.
const OpMemberDestroyed = "member_destroyed"

// destroyedType is the statement's type, so it can never be read as anything else.
const destroyedType = "privasys-member-destroyed"

// withdrawnType is a signed statement withdrawing an earlier mark for the same
// member. The latest statement per member (by stated_at) decides.
const withdrawnType = "privasys-member-destroyed-withdrawn"

// memberIDUnknown is the member id of a statement about a member whose id was
// lost with its store.
const memberIDUnknown = "unknown"

// statedAtSkew is how far (seconds) a statement's stated_at may be from the
// iat of the step-up that approved it.
const statedAtSkew = 10 * 60

// DestroyedMark is a signed statement that one member of a source group was
// destroyed with its host: the statement's exact bytes and the step-up token
// that approves them.
type DestroyedMark struct {
	Statement     []byte `json:"statement"`
	ApprovalToken string `json:"approval_token"`
}

// destroyedStatement is a mark's statement. Unknown fields are refused.
type destroyedStatement struct {
	V         int    `json:"v"`
	Type      string `json:"type"`
	GroupID   string `json:"group_id"`
	GroupName string `json:"group_name"`
	MemberID  string `json:"member_id"`
	// MemberName and Remaining are what the owner's card shows: the member's
	// name and the members the group keeps. They are signed with the rest,
	// so the card never shows text the control plane chose.
	MemberName string            `json:"member_name"`
	Remaining  []remainingMember `json:"remaining"`
	Endpoint   string            `json:"endpoint"`
	Evidence   string            `json:"evidence"`
	StatedAt   int64             `json:"stated_at"`
}

// remainingMember is one member the group keeps, as a statement names it.
type remainingMember struct {
	Name     string `json:"name"`
	Endpoint string `json:"endpoint"`
}

// LastingApprovalVerifier checks a step-up token's signature, issuer and
// audience, but not its expiry, and returns its claims (auth.Verifier's
// VerifyLastingApproval).
type LastingApprovalVerifier func(token string) (map[string]interface{}, error)

// destroyedMember is a verified mark, as the move uses it.
type destroyedMember struct {
	endpoint string // normalised
	memberID string // lowercase hex, or "" when the statement says unknown
	groupID  string
	evidence string
}

// DestroyedBinding is the approval text a mark's token binds (wire formats
// §16.1 form, as for app policies, with no vault members):
//
//	privasys-vault-approval/v2 \n 0 \n member_destroyed \n
//	group:<group id>:member:<member id> \n <sha256(statement) hex> \n 1 \n
//	<approver> \n - \n <nonce> \n <exp>
//
// vault_op = b64u(SHA-256(text)). Every line must be non-empty and free of
// line breaks.
func DestroyedBinding(groupID, memberID, targetHex, approver, nonce string, exp int64) (string, error) {
	lines := []string{
		"privasys-vault-approval/v2", "0", OpMemberDestroyed,
		"group:" + groupID + ":member:" + memberID, targetHex, "1",
		approver, "-", nonce, strconv.FormatInt(exp, 10),
	}
	for _, l := range lines {
		if l == "" || strings.ContainsAny(l, "\r\n") {
			return "", errors.New("vaultkey: a destroyed-mark approval line is empty or holds a line break")
		}
	}
	sum := sha256.Sum256([]byte(strings.Join(lines, "\n")))
	return base64.RawURLEncoding.EncodeToString(sum[:]), nil
}

// keyOwner is the key's owner principal, as its policy names it.
type keyOwner struct {
	Issuer string
	Sub    string
}

// ownerOf reads principals.owner.Oidc from a key policy. A key owned by
// anything else (a TEE, a holder, a security key) has no subject that could
// approve a mark, so marks never count for it.
func ownerOf(policy json.RawMessage) (keyOwner, error) {
	var p struct {
		Principals struct {
			Owner struct {
				Oidc *struct {
					Issuer string `json:"issuer"`
					Sub    string `json:"sub"`
				} `json:"Oidc"`
			} `json:"owner"`
		} `json:"principals"`
	}
	if err := json.Unmarshal(policy, &p); err != nil {
		return keyOwner{}, fmt.Errorf("vaultkey: read the key's owner: %w", err)
	}
	o := p.Principals.Owner.Oidc
	if o == nil || o.Issuer == "" || o.Sub == "" {
		return keyOwner{}, errors.New("vaultkey: the key's owner is not an OIDC subject, so no destroyed mark can count for it")
	}
	return keyOwner{Issuer: o.Issuer, Sub: o.Sub}, nil
}

// verifyDestroyed checks each statement (marks and withdrawals) against the
// key's owner and the source group, and returns the members whose latest
// statement is a mark, by normalised endpoint. Every statement must verify:
// one that does not stops the move rather than being dropped, so a bad one is
// always seen. Two statements for one member with the same stated_at are
// refused, as neither can be the latest. sourceEnds are the header's
// endpoints, gone the endpoints named gone (both normalised).
func verifyDestroyed(marks []DestroyedMark, verify LastingApprovalVerifier, owner keyOwner, sourceEnds, gone map[string]bool) (map[string]destroyedMember, error) {
	out := map[string]destroyedMember{}
	if len(marks) == 0 {
		return out, nil
	}
	if verify == nil {
		return nil, errors.New("vaultkey: destroyed marks were sent but this runtime has no approval verifier")
	}
	type latest struct {
		member    destroyedMember
		statedAt  int64
		withdrawn bool
	}
	byEndpoint := map[string]latest{}
	group := ""
	for i, m := range marks {
		var st destroyedStatement
		dec := json.NewDecoder(bytes.NewReader(m.Statement))
		dec.DisallowUnknownFields()
		if err := dec.Decode(&st); err != nil {
			return nil, fmt.Errorf("vaultkey: destroyed mark %d: %w", i, err)
		}
		switch {
		case st.V != 1 || (st.Type != destroyedType && st.Type != withdrawnType):
			return nil, fmt.Errorf("vaultkey: destroyed mark %d is not a member-destroyed statement", i)
		case st.StatedAt <= 0:
			return nil, fmt.Errorf("vaultkey: destroyed mark %d carries no stated_at", i)
		case st.GroupID == "" || st.MemberID == "" || st.Evidence == "":
			return nil, fmt.Errorf("vaultkey: destroyed mark %d names no group, member or evidence", i)
		case group != "" && st.GroupID != group:
			return nil, fmt.Errorf("vaultkey: destroyed marks name two groups (%s and %s)", group, st.GroupID)
		}
		group = st.GroupID
		// The member id is known only while its store lives (the control plane
		// reads ids live and keeps none), so a statement may say "unknown":
		// it then binds the group and the endpoint, and the member is matched
		// by endpoint alone.
		memberID := strings.ToLower(st.MemberID)
		if memberID != memberIDUnknown {
			if _, err := hex.DecodeString(memberID); err != nil || len(memberID) != 64 {
				return nil, fmt.Errorf("vaultkey: destroyed mark %d: member id is neither 64 hex nor %q", i, memberIDUnknown)
			}
		}
		ep, err := normEndpoint(st.Endpoint)
		if err != nil {
			return nil, fmt.Errorf("vaultkey: destroyed mark %d: %w", i, err)
		}
		switch {
		case !sourceEnds[ep]:
			return nil, fmt.Errorf("vaultkey: destroyed mark %d names %s, which is not a member of the source group", i, ep)
		case !gone[ep]:
			return nil, fmt.Errorf("vaultkey: destroyed mark %d names %s, which the move does not name gone", i, ep)
		case strings.TrimSpace(st.MemberName) == "" || len(st.Remaining) == 0:
			return nil, fmt.Errorf("vaultkey: destroyed mark %d names no member name or no remaining members", i)
		}
		// What the card showed as remaining must be members of this group,
		// other than the one marked, each once.
		seenRemaining := map[string]bool{}
		for _, r := range st.Remaining {
			rep, err := normEndpoint(r.Endpoint)
			switch {
			case err != nil || strings.TrimSpace(r.Name) == "":
				return nil, fmt.Errorf("vaultkey: destroyed mark %d names a remaining member without a name or address", i)
			case !sourceEnds[rep] || rep == ep || seenRemaining[rep]:
				return nil, fmt.Errorf("vaultkey: destroyed mark %d names %s as remaining, which is not another member of the source group", i, r.Endpoint)
			case gone[rep]:
				// The card would have told the owner the key moves with a
				// member that is itself gone.
				return nil, fmt.Errorf("vaultkey: destroyed mark %d names %s as remaining, but this move names it gone", i, r.Endpoint)
			}
			seenRemaining[rep] = true
		}
		if prev, seen := byEndpoint[ep]; seen && prev.statedAt == st.StatedAt {
			return nil, fmt.Errorf("vaultkey: two statements for %s carry the same stated_at", ep)
		}
		claims, err := verify(m.ApprovalToken)
		if err != nil {
			return nil, fmt.Errorf("vaultkey: destroyed mark for %s: %w", ep, err)
		}
		iss, _ := claims["iss"].(string)
		sub, _ := claims["sub"].(string)
		if iss != owner.Issuer || sub != owner.Sub {
			return nil, fmt.Errorf("vaultkey: the destroyed mark for %s was not approved by the key's owner", ep)
		}
		if !stepUp(claims["amr"]) {
			return nil, fmt.Errorf("vaultkey: the destroyed mark for %s was not a step-up approval", ep)
		}
		// stated_at orders a member's statements, so it must be the time of
		// the owner's step-up, not a number whoever drafted the statement
		// chose: within statedAtSkew of the identity provider's iat.
		iatF, ok := claims["iat"].(float64)
		if !ok {
			return nil, fmt.Errorf("vaultkey: the destroyed mark for %s carries no issue time", ep)
		}
		if d := st.StatedAt - int64(iatF); d > statedAtSkew || d < -statedAtSkew {
			return nil, fmt.Errorf("vaultkey: the destroyed mark for %s is dated %d s from its approval", ep, d)
		}
		vaultOp, _ := claims["vault_op"].(string)
		nonce, _ := claims["nonce"].(string)
		expF, ok := claims["exp"].(float64)
		if vaultOp == "" || nonce == "" || !ok {
			return nil, fmt.Errorf("vaultkey: the destroyed mark for %s carries no operation binding", ep)
		}
		sum := sha256.Sum256(m.Statement)
		want, err := DestroyedBinding(st.GroupID, memberID, hex.EncodeToString(sum[:]), "oidc:0:"+sub, nonce, int64(expF))
		if err != nil || want != vaultOp {
			return nil, fmt.Errorf("vaultkey: the destroyed mark for %s does not bind its statement", ep)
		}
		known := memberID
		if known == memberIDUnknown {
			known = ""
		}
		if prev, seen := byEndpoint[ep]; !seen || st.StatedAt > prev.statedAt {
			byEndpoint[ep] = latest{
				member:    destroyedMember{endpoint: ep, memberID: known, groupID: st.GroupID, evidence: st.Evidence},
				statedAt:  st.StatedAt,
				withdrawn: st.Type == withdrawnType,
			}
		}
	}
	for ep, l := range byEndpoint {
		if !l.withdrawn {
			out[ep] = l.member
		}
	}
	return out, nil
}

// stepUp reports whether a token's amr names a WebAuthn step-up.
func stepUp(amr interface{}) bool {
	switch v := amr.(type) {
	case string:
		return v == "webauthn"
	case []interface{}:
		for _, m := range v {
			if s, _ := m.(string); s == "webauthn" {
				return true
			}
		}
	}
	return false
}
