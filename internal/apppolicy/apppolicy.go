// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0.

// Package apppolicy holds the authorisation statements an app's owner makes
// about it, approved by the owner in their wallet, and verified here before
// the runtime enforces them.
//
// Until now the runtime took these from whoever held the platform manager
// role: who owns the app, which peers it may call, and who may call it. The
// control plane distributes that policy, which is fine, but it should not be
// able to author it: an operator could otherwise point an app at a peer of
// their choosing, or name themselves its owner.
//
// A policy document is a small JSON object:
//
//	{"v":1,"app_id":"<32 hex>","seq":4,"issued_at":1789...,
//	 "owners":[...],"dependencies":{...},"allowed_callers":{...},
//	 "domains":[...],"constellation":{...},"backup":{...}}
//
// It travels with a step-up approval token: the owner approved this exact
// document on their phone, the identity provider signed that approval, and the
// token's `vault_op` binds it to the operation
//
//	handle            app:<app id>:policy
//	measurement       SHA-256 of the document bytes
//	policy_version    the document's seq
//
// which this package recomputes from the document in front of it. The same
// ceremony, and the same binding, that a vault promote uses. A token approving
// one document therefore cannot install another, and a document with no
// approval cannot be installed at all.
//
// The first document an app accepts pins the approver's subject. Afterwards
// only that subject's approvals are accepted, and only with a higher seq, so
// the party distributing policy can neither author nor replay it. The approver
// is changed by a document that names the next one and is approved by the
// current one.
//
// Entries name a peer by app id rather than by measurement wherever the owner
// is content with "any build of that app". That is what keeps this practical:
// a peer's ordinary release does not invalidate the approval, so the wallet is
// not needed on every roll. An owner who wants a specific build still pins
// measurements, and approves again when it moves.
package apppolicy

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"strconv"
	"strings"

	"github.com/Privasys/enclave-os-virtual/internal/hostname"
)

// BindingDomainV2 prefixes the approval text every approval now uses (wire
// formats §5, §16). An app policy's text names NO vault members, so a vault
// refuses it, and a vault approval (which names its members) never verifies
// here.
const BindingDomainV2 = "privasys-vault-approval/v2"

// OpAppPolicy is the operation an app policy approval names.
const OpAppPolicy = "app_policy"

// Version is the only document version this runtime accepts.
const Version = 1

// HandleFor is the operation handle an app's policy approvals are bound to.
// The "app:" namespace is disjoint from vault key handles, so a policy
// approval can never stand for a vault operation.
func HandleFor(appID string) string {
	return "app:" + strings.ToLower(appID) + ":policy"
}

// Document is an owner's statement about one app.
type Document struct {
	V        int    `json:"v"`
	AppID    string `json:"app_id"`
	Seq      uint64 `json:"seq"`
	IssuedAt int64  `json:"issued_at,omitempty"`

	// Approver, when set, names the subject who must approve the NEXT
	// document. Omitted keeps the current one. It is how an app changes hands
	// without losing the property that only its owner may change its policy.
	Approver string `json:"approver,omitempty"`

	// Owners are the platform subjects the configure gate admits.
	Owners []string `json:"owners,omitempty"`
	// Dependencies and AllowedCallers are carried verbatim: this package
	// checks who said them, not what they mean. The launcher and the ingress
	// verifier remain the only readers of their contents.
	Dependencies   json.RawMessage `json:"dependencies,omitempty"`
	AllowedCallers json.RawMessage `json:"allowed_callers,omitempty"`
	// Domains are the adopter hostnames the app serves with TLS that ends in
	// this enclave (a certificate obtained here over ACME, its key born
	// here). Only names the owner signed are ever requested, so the platform
	// cannot point the enclave at a name the owner did not approve.
	Domains []string `json:"domains,omitempty"`
	// Constellation pins where this app's data key lives, so the control
	// plane cannot steer a new key onto a constellation it chose.
	Constellation *Constellation `json:"constellation,omitempty"`
	// Backup names where the app's backups may go: the bucket the owner
	// signed, and optionally a second one. It never carries credentials (the
	// bucket keys travel only with each backup request), and Parse refuses
	// unknown fields, so a document cannot slip one in. Absent keeps the
	// previously approved destination; an empty object removes it.
	Backup *BackupDestination `json:"backup,omitempty"`
}

// Approved is a document with the owner's approval, as it travels.
type Approved struct {
	Document      json.RawMessage `json:"document"`
	ApprovalToken string          `json:"approval_token"`
}

// Parse decodes the envelope and checks the document's shape. It returns the
// document, the exact bytes it arrived as, and the approval token. The token
// is not verified here: that needs the identity provider's keys.
func Parse(raw []byte) (*Document, []byte, string, error) {
	var env Approved
	if err := json.Unmarshal(raw, &env); err != nil {
		return nil, nil, "", fmt.Errorf("apppolicy: parse envelope: %w", err)
	}
	if len(env.Document) == 0 {
		return nil, nil, "", fmt.Errorf("apppolicy: envelope carries no document")
	}
	if strings.TrimSpace(env.ApprovalToken) == "" {
		return nil, nil, "", fmt.Errorf("apppolicy: envelope carries no approval token")
	}
	var doc Document
	dec := json.NewDecoder(bytes.NewReader(env.Document))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&doc); err != nil {
		return nil, nil, "", fmt.Errorf("apppolicy: parse document: %w", err)
	}
	if doc.V != Version {
		return nil, nil, "", fmt.Errorf("apppolicy: document version %d, want %d", doc.V, Version)
	}
	if doc.AppID == "" {
		return nil, nil, "", fmt.Errorf("apppolicy: document names no app")
	}
	if doc.Seq == 0 {
		return nil, nil, "", fmt.Errorf("apppolicy: document seq must be 1 or more")
	}
	if err := ValidateDomains(doc.Domains); err != nil {
		return nil, nil, "", err
	}
	if err := doc.Backup.Validate(); err != nil {
		return nil, nil, "", err
	}
	return &doc, append([]byte(nil), env.Document...), strings.TrimSpace(env.ApprovalToken), nil
}

// DocumentDigest is the value the approval binds: the SHA-256 of the exact
// document bytes, lowercase hex.
func DocumentDigest(rawDoc []byte) string {
	sum := sha256.Sum256(rawDoc)
	return hex.EncodeToString(sum[:])
}

// BindingV2 recomputes an app policy approval's vault_op on the current
// approval text (wire formats §16.1), with no vault members:
//
//	privasys-vault-approval/v2 \n 0 \n app_policy \n <handle> \n <target>
//	\n <seq> \n <approver> \n - \n <nonce> \n <exp>
//
// target is the hex SHA-256 of the document bytes exactly as received and
// stored; approver is oidc:0:<sub> for a relayed approval; "-" is the holder
// head of a relayed approval. vault_op = b64u(SHA-256(text)). Every line must
// be non-empty and free of line breaks, or nothing is bound.
func BindingV2(handle, targetHex string, seq uint64, approver, nonce string, exp int64) (string, error) {
	lines := []string{
		BindingDomainV2, "0", OpAppPolicy, handle, targetHex,
		strconv.FormatUint(seq, 10), approver, "-", nonce, strconv.FormatInt(exp, 10),
	}
	for _, l := range lines {
		if l == "" || strings.ContainsAny(l, "\r\n") {
			return "", fmt.Errorf("apppolicy: an approval line is empty or holds a line break")
		}
	}
	sum := sha256.Sum256([]byte(strings.Join(lines, "\n")))
	return base64.RawURLEncoding.EncodeToString(sum[:]), nil
}

// CheckApproval verifies that the claims of an already-verified approval token
// approve this document for the app the container was loaded with, and
// returns the approving subject.
//
// The caller has checked the token's signature, issuer, audience and expiry.
// What is checked here is that the approval is for THIS document of THIS app:
// the binding is recomputed from appID (the container's loaded app id, never
// the request's), the document bytes in hand, and the token's own subject,
// nonce and expiry, so a token approving anything else fails. Only the current
// approval text (BindingV2) is accepted.
func CheckApproval(appID string, doc *Document, rawDoc []byte, claims map[string]interface{}) (string, error) {
	if appID == "" || doc.AppID != appID {
		return "", fmt.Errorf("apppolicy: the document is for a different app")
	}
	sub, _ := claims["sub"].(string)
	if sub == "" {
		return "", fmt.Errorf("apppolicy: approval names no subject")
	}
	if !hasWebAuthn(claims["amr"]) {
		return "", fmt.Errorf("apppolicy: approval was not a step-up (amr lacks webauthn)")
	}
	vaultOp, _ := claims["vault_op"].(string)
	nonce, _ := claims["nonce"].(string)
	if vaultOp == "" || nonce == "" {
		return "", fmt.Errorf("apppolicy: approval carries no operation binding")
	}
	expF, ok := claims["exp"].(float64)
	if !ok {
		return "", fmt.Errorf("apppolicy: approval carries no expiry")
	}
	handle, target, exp := HandleFor(appID), DocumentDigest(rawDoc), int64(expF)
	if v2, err := BindingV2(handle, target, doc.Seq, "oidc:0:"+sub, nonce, exp); err == nil && v2 == vaultOp {
		return sub, nil
	}
	return "", fmt.Errorf("apppolicy: the approval does not bind this document")
}

// hasWebAuthn reports whether the authentication-methods claim records a
// step-up. An approval is a deliberate act at the owner's device, not a
// password session.
func hasWebAuthn(amr interface{}) bool {
	switch v := amr.(type) {
	case string:
		return v == "webauthn"
	case []interface{}:
		for _, m := range v {
			if s, _ := m.(string); s == "webauthn" {
				return true
			}
		}
	case []string:
		for _, s := range v {
			if s == "webauthn" {
				return true
			}
		}
	}
	return false
}

// Constellation is where an app's data key lives. An app whose owner has
// approved one refuses to resolve its key anywhere else, whatever the load
// request says. It takes one of two forms:
//   - a group: Mrenclave and Endpoints, the vault instances and the
//     measurement they must present (Builds unused);
//   - builds only: no Endpoints, and the vault builds (MRENCLAVE) the key may
//     live on, in Mrenclave and Builds. Any group running a listed build
//     matches, so a key can move between groups of an approved build without
//     a new approval; a build not listed never does.
type Constellation struct {
	Mrenclave string   `json:"mrenclave,omitempty"`
	Endpoints []string `json:"endpoints,omitempty"`
	Builds    []string `json:"builds,omitempty"`
}

// builds returns the approved vault measurements, blanks left out.
func (c *Constellation) builds() []string {
	var out []string
	for _, b := range append([]string{c.Mrenclave}, c.Builds...) {
		if b = strings.TrimSpace(b); b != "" {
			out = append(out, b)
		}
	}
	return out
}

// Valid reports whether a constellation is usable: it must name at least one
// measurement, and a group form (any endpoint) needs Mrenclave itself.
func (c *Constellation) Valid() bool {
	if c == nil {
		return false
	}
	if len(c.Endpoints) > 0 {
		return strings.TrimSpace(c.Mrenclave) != ""
	}
	return len(c.builds()) > 0
}

// Matches reports whether a load request's constellation is the approved one.
// For a group, endpoint order is not significant; the set is. For builds only,
// the request's measurement must be one of the listed builds.
func (c *Constellation) Matches(mrenclave string, endpoints []string) bool {
	if !c.Valid() {
		return true // nothing approved, nothing to contradict
	}
	mrenclave = strings.TrimSpace(mrenclave)
	if len(c.Endpoints) == 0 {
		for _, b := range c.builds() {
			if strings.EqualFold(mrenclave, b) {
				return true
			}
		}
		return false
	}
	if !strings.EqualFold(mrenclave, strings.TrimSpace(c.Mrenclave)) {
		return false
	}
	if len(endpoints) != len(c.Endpoints) {
		return false
	}
	want := make(map[string]int, len(c.Endpoints))
	for _, e := range c.Endpoints {
		want[strings.TrimSpace(e)]++
	}
	for _, e := range endpoints {
		key := strings.TrimSpace(e)
		if want[key] == 0 {
			return false
		}
		want[key]--
	}
	return true
}

// MaxDomains bounds the adopter hostnames one policy may name.
const MaxDomains = 20

// ValidateDomains checks the shape of a policy's domains: lowercase fully
// qualified hostnames, no wildcard, no duplicate. It is a shape check only. A
// policy reaches the runtime without passing the control plane, so whether
// an app may serve a name on this host is the launcher's check (one owner per
// hostname, launcher.SetDirectDomains), never assumed from a DNS proof.
func ValidateDomains(domains []string) error {
	if len(domains) > MaxDomains {
		return fmt.Errorf("apppolicy: %d domains, at most %d", len(domains), MaxDomains)
	}
	seen := make(map[string]bool, len(domains))
	for _, d := range domains {
		if !hostname.Valid(d) {
			return fmt.Errorf("apppolicy: %q is not a lowercase fully qualified hostname", d)
		}
		if seen[d] {
			return fmt.Errorf("apppolicy: domain %q named twice", d)
		}
		seen[d] = true
	}
	return nil
}
