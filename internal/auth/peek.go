package auth

import (
	"encoding/base64"
	"encoding/json"
	"strings"
)

// PeekedToken is what a bearer SAYS about itself, read WITHOUT verifying it.
// Use it only to decide to withhold a token (the safe direction), never to
// grant anything.
type PeekedToken struct {
	Audiences []string
	Roles     []string
	// ActClientID is act.client_id (RFC 8693): the tool acting for the person.
	ActClientID string
	// Approval: the token carries vault_op, a step-up approval for one vault
	// operation, which never reaches an app.
	Approval bool
	// AZP is the client the token was issued to.
	AZP string
}

// InsightsClientID is the client of the usage-insights dashboard sign-in. A
// token issued to it (aud app:<id>, sub the reader's platform account) is
// only ever consumed by the runtime's own /__privasys/insights/ exchange:
// every gate refuses it and no container ever receives it.
const InsightsClientID = "privasys-insights"

// Peek reads the audiences and roles a JWT claims, unverified. ok is false
// when tokenStr is not a JWT with a JSON payload.
func Peek(tokenStr, roleClaim string) (PeekedToken, bool) {
	parts := strings.SplitN(tokenStr, ".", 3)
	if len(parts) != 3 {
		return PeekedToken{}, false
	}
	payload, err := base64.RawURLEncoding.DecodeString(strings.TrimRight(parts[1], "="))
	if err != nil {
		return PeekedToken{}, false
	}
	var claims map[string]interface{}
	if err := json.Unmarshal(payload, &claims); err != nil {
		return PeekedToken{}, false
	}
	p := PeekedToken{Audiences: audiencesOf(claims)}
	if roleClaim == "" {
		roleClaim = "roles"
	}
	p.Roles = collectRoles(claims, roleClaim)
	p.ActClientID = actClientID(claims)
	_, p.Approval = claims[ApprovalClaim]
	p.AZP, _ = claims["azp"].(string)
	return p, true
}

// RoleClaim is the claim this verifier reads roles from.
func (v *Verifier) RoleClaim() string {
	if v == nil {
		return "roles"
	}
	return v.oidc.RoleClaim
}
