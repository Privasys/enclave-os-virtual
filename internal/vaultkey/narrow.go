package vaultkey

import (
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strings"

	vault "github.com/Privasys/enclave-vaults-client/go/vault"
	"github.com/Privasys/enclave-os-virtual/internal/tdx"
)

// ownMeasurement is this TD's measurement; tests replace it.
var ownMeasurement = tdx.OwnMeasurement

// oidWorkloadCodeHash is the image digest a TEE profile requires (OID 4.2).
const oidWorkloadCodeHash = "1.3.6.1.4.1.65230.4.2"

// grantPolicy is the key policy a creation grant asks the vaults for: its
// "policy" claim. The grant's signature is the vaults' to check; this only
// reads what it asks for, before the runtime lets the vaults narrow to it.
func grantPolicy(grant string) (vault.KeyPolicy, error) {
	parts := strings.Split(grant, ".")
	if len(parts) != 3 {
		return vault.KeyPolicy{}, errors.New("the grant is not a JWT")
	}
	payload, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return vault.KeyPolicy{}, fmt.Errorf("the grant's payload: %w", err)
	}
	var claims struct {
		Policy json.RawMessage `json:"policy"`
	}
	if err := json.Unmarshal(payload, &claims); err != nil {
		return vault.KeyPolicy{}, fmt.Errorf("the grant's payload: %w", err)
	}
	if len(claims.Policy) == 0 {
		return vault.KeyPolicy{}, errors.New("the grant carries no policy")
	}
	var p vault.KeyPolicy
	if err := json.Unmarshal(claims.Policy, &p); err != nil {
		return vault.KeyPolicy{}, fmt.Errorf("the grant's policy: %w", err)
	}
	return p, nil
}

// checkNarrowPolicy is what the runtime checks before it lets the vaults give
// the next generation the grant's narrower policy: that this app keeps the
// way it opens its own key. The policy must keep rule 0 (ExportKey for
// AnyTee, with no conditions) and name a TEE that admits this very enclave:
// its measurement (MRTD, RTMR1, RTMR2), its image digest and its app id.
// Otherwise the narrowed key could not be opened at the next load, and the
// app's data would be out of its own reach.
func checkNarrowPolicy(p vault.KeyPolicy, own tdx.Measurement, imageDigest, appID []byte) error {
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
		if t.Tee != nil && admits(t.Tee, own, digestHex, appHex) {
			return nil
		}
	}
	return errors.New("the narrowed policy names no TEE that admits this enclave (measurement, image digest and app id)")
}

func admits(prof *vault.AttestationProfile, own tdx.Measurement, digestHex, appHex string) bool {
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
		}
	}
	return digestOK && appOK
}

// narrowAcceptable checks a grant's policy before the runtime asks the vaults
// to narrow to it (checkNarrowPolicy, against this enclave's own measurement).
func narrowAcceptable(grant string, imageDigest, appID []byte) error {
	gp, err := grantPolicy(grant)
	if err != nil {
		return err
	}
	own, err := ownMeasurement()
	if err != nil {
		return fmt.Errorf("this enclave's measurement: %w", err)
	}
	return checkNarrowPolicy(gp, own, imageDigest, appID)
}
