package vaultkey

import (
	"context"
	"encoding/json"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"

	vault "github.com/Privasys/enclave-vaults-client/go/vault"
	"go.uber.org/zap"
)

// KeyExportable says whether a PERSON may export the key named by handle, the
// value of OID 6.2 (Workload Key Exportable). It is read from the key's own
// policy, over the same attested sessions the key is opened with (the TEE is
// a principal of the key, so the vault answers it), for this exact handle,
// that is the generation the launcher opened.
//
// A person is the policy's Owner, a Manager or an Auditor. A rule for THIS
// app's enclave (AnyTee, Tee) is how the running app opens its own key and
// does not count; but only a TEE profile pinned to this app's id (required OID
// 4.1) is this app's. A rule letting any other TEE export (another app, a
// profile with no app id) makes the answer an error, so 6.2 is left out
// rather than claiming "not exportable". A key the vault holds as not
// exportable cannot be exported by anyone.
//
// Every vault that answers must give the same policy (digest and version), and
// at least the threshold must answer; anything else is an error, and the
// caller then publishes nothing (never a default).
func KeyExportable(ctx context.Context, log *zap.Logger, cfg Config, handle string, imageDigest, appID []byte) (bool, error) {
	if handle == "" {
		return false, errors.New("vaultkey: empty key handle")
	}
	attToken, err := attestationToken(ctx, cfg)
	if err != nil {
		return false, fmt.Errorf("vaultkey: %w", err)
	}
	opts, err := dialOptions(cfg, imageDigest, appID, attToken)
	if err != nil {
		return false, err
	}
	return keyExportable(ctx, log, cfg, opts, handle, hex.EncodeToString(appID))
}

type exportAnswer struct {
	digest     string
	version    uint32
	attribute  bool // the key's exportable attribute, outside the policy digest
	exportable bool
	// renewedFrom is the generation this one renewed in place, as the vault
	// records it (empty for a first creation or a carried create).
	renewedFrom string
}

func keyExportable(ctx context.Context, log *zap.Logger, cfg Config, opts vault.DialOptions, handle, appIDHex string) (bool, error) {
	var answers []exportAnswer
	var lastErr error
	for _, ep := range cfg.Endpoints {
		a, err := readExportable(ctx, ep, opts, handle, appIDHex)
		if err != nil {
			lastErr = err
			if log != nil {
				log.Warn("key policy not read from a vault", zap.String("vault", ep), zap.String("handle", handle), zap.Error(err))
			}
			continue
		}
		answers = append(answers, a)
	}
	if len(answers) < cfg.threshold() {
		return false, fmt.Errorf("vaultkey: the policy of %q was read from %d vaults, fewer than the threshold %d: %v", handle, len(answers), cfg.threshold(), lastErr)
	}
	first := answers[0]
	for _, a := range answers[1:] {
		if a.digest != first.digest || a.version != first.version || a.attribute != first.attribute {
			return false, fmt.Errorf("vaultkey: the vaults disagree on the policy of %q", handle)
		}
	}
	return first.exportable, nil
}

func readExportable(ctx context.Context, ep string, opts vault.DialOptions, handle, appIDHex string) (exportAnswer, error) {
	c, err := dial(ctx, ep, opts)
	if err != nil {
		return exportAnswer{}, err
	}
	defer c.Close()
	raw, version, err := c.GetPolicyRaw(ctx, handle)
	if err != nil {
		return exportAnswer{}, err
	}
	info, err := c.GetKeyInfo(ctx, handle)
	if err != nil {
		return exportAnswer{}, err
	}
	digest, err := vault.PolicyDigestJSON(raw)
	if err != nil {
		return exportAnswer{}, err
	}
	var p vault.KeyPolicy
	if err := json.Unmarshal(raw, &p); err != nil {
		return exportAnswer{}, fmt.Errorf("vaultkey: policy of %q: %w", handle, err)
	}
	person, err := personMayExport(p, appIDHex)
	if err != nil {
		return exportAnswer{}, fmt.Errorf("vaultkey: policy of %q: %w", handle, err)
	}
	return exportAnswer{digest: digest, version: version, attribute: info.Exportable, exportable: info.Exportable && person, renewedFrom: info.RenewedInPlaceFrom}, nil
}

// oidWorkloadAppID is the app id a TEE profile must require (OID 4.1) to be
// this app's enclave.
const oidWorkloadAppID = "1.3.6.1.4.1.65230.4.1"

// personMayExport reports whether any rule grants ExportKey to a person: the
// Owner, a Manager or an Auditor. A TEE in an ExportKey rule must be this
// app's (pinned to appIDHex); otherwise it is an error, never a "no".
func personMayExport(p vault.KeyPolicy, appIDHex string) (bool, error) {
	person := false
	for _, r := range p.Operations {
		exports := false
		for _, op := range r.Ops {
			if op == vault.OpExportKey {
				exports = true
				break
			}
		}
		if !exports {
			continue
		}
		for _, who := range r.Principals {
			switch {
			case who.Owner || who.Manager != nil || who.Auditor != nil:
				person = true
			case who.Tee != nil:
				i := int(*who.Tee)
				if i >= len(p.Principals.Tees) || !teeIsApp(p.Principals.Tees[i], appIDHex) {
					return false, errors.New("an ExportKey rule names a TEE that is not this app's")
				}
			case who.AnyTee:
				for _, t := range p.Principals.Tees {
					if !teeIsApp(t, appIDHex) {
						return false, errors.New("AnyTee may export, and the key names a TEE that is not this app's")
					}
				}
			}
		}
	}
	return person, nil
}

// teeIsApp reports whether a TEE principal is pinned to this app's id.
func teeIsApp(t vault.Principal, appIDHex string) bool {
	if t.Tee == nil || appIDHex == "" {
		return false
	}
	for _, o := range t.Tee.RequiredOIDs {
		if o.OID == oidWorkloadAppID && strings.EqualFold(o.Value, appIDHex) {
			return true
		}
	}
	return false
}
