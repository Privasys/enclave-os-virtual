package vaultkey

import (
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strings"

	"github.com/Privasys/enclave-os-virtual/internal/tdx"
	vault "github.com/Privasys/enclave-vaults-client/go/vault"
)

// ownMeasurement is this TD's measurement; tests replace it.
var ownMeasurement = tdx.OwnMeasurement

// oidWorkloadCodeHash is the image digest a TEE profile requires (OID 4.2).
const oidWorkloadCodeHash = "1.3.6.1.4.1.65230.4.2"

// oidWorkloadNetworkEgress is the network confinement a TEE profile may
// require (OID 5.3).
const oidWorkloadNetworkEgress = "1.3.6.1.4.1.65230.5.3"

// grantPolicy is the key policy a creation grant asks the vaults for: its
// "policy" claim. The grant's signature is the vaults' to check; this only
// reads what it asks for, before the runtime lets the vaults narrow to it.
func grantPolicy(grant string) (vault.KeyPolicy, error) {
	raw, err := grantPolicyRaw(grant)
	if err != nil {
		return vault.KeyPolicy{}, err
	}
	var p vault.KeyPolicy
	if err := json.Unmarshal(raw, &p); err != nil {
		return vault.KeyPolicy{}, fmt.Errorf("the grant's policy: %w", err)
	}
	return p, nil
}

// grantPolicyRaw is that claim as the grant carries it.
func grantPolicyRaw(grant string) (json.RawMessage, error) {
	parts := strings.Split(grant, ".")
	if len(parts) != 3 {
		return nil, errors.New("the grant is not a JWT")
	}
	payload, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return nil, fmt.Errorf("the grant's payload: %w", err)
	}
	var claims struct {
		Policy json.RawMessage `json:"policy"`
	}
	if err := json.Unmarshal(payload, &claims); err != nil {
		return nil, fmt.Errorf("the grant's payload: %w", err)
	}
	if len(claims.Policy) == 0 {
		return nil, errors.New("the grant carries no policy")
	}
	return claims.Policy, nil
}

// checkNarrowPolicy is what the runtime checks before it lets the vaults give
// the next generation the grant's narrower policy: that this app keeps the
// way it opens its own key. The policy must keep rule 0 (ExportKey for
// AnyTee, with no conditions) and name a TEE that admits this very enclave:
// its measurement (MRTD, RTMR1, RTMR2), its image digest and its app id.
// Otherwise the narrowed key could not be opened at the next load, and the
// app's data would be out of its own reach.
func checkNarrowPolicy(p vault.KeyPolicy, own tdx.Measurement, imageDigest, appID []byte, egressFact string) error {
	rule0 := false
	for _, r := range p.Operations {
		if len(r.Ops) == 1 && r.Ops[0] == vault.OpExportKey &&
			len(r.Principals) == 1 && r.Principals[0].AnyTee && len(r.Requires) == 0 {
			rule0 = true
			break
		}
	}
	if !rule0 {
		return errors.New("the narrowed policy drops the app's own ExportKey rule (AnyTee, no conditions)")
	}
	digestHex, appHex := hex.EncodeToString(imageDigest), hex.EncodeToString(appID)
	for _, t := range p.Principals.Tees {
		if t.Tee != nil && admits(t.Tee, own, digestHex, appHex, egressFact) {
			return nil
		}
	}
	return errors.New("the narrowed policy names no TEE that admits this enclave (measurement, image digest, app id, and network confinement when it requires one)")
}

// admits says whether a TEE profile admits this enclave's vault-leg identity.
// Every OID the profile requires must be one that identity carries, with its
// value: an OID it does not carry (a 5.3 the app has not, or any other) would
// lock the narrowed key away from the app.
func admits(prof *vault.AttestationProfile, own tdx.Measurement, digestHex, appHex, egressFact string) bool {
	measured := false
	for _, m := range prof.Measurements {
		if m.Tdx != nil && strings.EqualFold(m.Tdx.Mrtd, own.MRTD) &&
			strings.EqualFold(m.Tdx.Rtmr1, own.RTMR1) && strings.EqualFold(m.Tdx.Rtmr2, own.RTMR2) {
			measured = true
			break
		}
	}
	if !measured {
		return false
	}
	var digestOK, appOK bool
	for _, o := range prof.RequiredOIDs {
		switch o.OID {
		case oidWorkloadCodeHash:
			digestOK = digestOK || strings.EqualFold(o.Value, digestHex)
		case oidWorkloadAppID:
			appOK = appOK || strings.EqualFold(o.Value, appHex)
		case oidWorkloadNetworkEgress:
			if !egressValueMatches(o.Value, egressFact) {
				return false
			}
		default:
			return false // the vault-leg identity carries no other OID
		}
	}
	return digestOK && appOK
}

// egressValueMatches compares a profile's 5.3 value with the planned fact:
// the extension's bytes in hex, as the other OID values are written, or the
// fact's own text.
func egressValueMatches(value, egressFact string) bool {
	if egressFact == "" {
		return false
	}
	return value == egressFact || strings.EqualFold(value, hex.EncodeToString([]byte(egressFact)))
}

// narrowAcceptable checks a grant's policy before the runtime asks the vaults
// to narrow to it (checkNarrowPolicy, against this enclave's own measurement).
func narrowAcceptable(grant string, imageDigest, appID []byte, egressFact string) error {
	gp, err := grantPolicy(grant)
	if err != nil {
		return err
	}
	own, err := ownMeasurement()
	if err != nil {
		return fmt.Errorf("this enclave's measurement: %w", err)
	}
	return checkNarrowPolicy(gp, own, imageDigest, appID, egressFact)
}
