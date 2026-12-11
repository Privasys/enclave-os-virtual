package vaultkey

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"

	vault "github.com/Privasys/enclave-vaults-client/go/vault"
	"go.uber.org/zap"
)

// KeyExportable says whether a PERSON may export the key named by handle, the
// value of OID 6.2 (Workload Key Exportable). It is read from the key's own
// policy, over the same attested sessions the key is opened with (the TEE is
// a principal of the key, so the vault answers it), for this exact handle,
// that is the generation the launcher opened.
//
// A person is the policy's Owner, a Manager or an Auditor. A rule for the app's
// enclave (AnyTee, Tee) is how the running app opens its own key and does not
// count. A key the vault holds as not exportable cannot be exported by anyone.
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
	return keyExportable(ctx, log, cfg, opts, handle)
}

type exportAnswer struct {
	digest     string
	version    uint32
	exportable bool
}

func keyExportable(ctx context.Context, log *zap.Logger, cfg Config, opts vault.DialOptions, handle string) (bool, error) {
	var answers []exportAnswer
	var lastErr error
	for _, ep := range cfg.Endpoints {
		a, err := readExportable(ctx, ep, opts, handle)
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
		if a.digest != first.digest || a.version != first.version {
			return false, fmt.Errorf("vaultkey: the vaults disagree on the policy of %q", handle)
		}
	}
	return first.exportable, nil
}

func readExportable(ctx context.Context, ep string, opts vault.DialOptions, handle string) (exportAnswer, error) {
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
	return exportAnswer{digest: digest, version: version, exportable: info.Exportable && personMayExport(p)}, nil
}

// personMayExport reports whether any rule grants ExportKey to a person:
// the Owner, a Manager or an Auditor. The app's own enclave (AnyTee, Tee)
// is not a person.
func personMayExport(p vault.KeyPolicy) bool {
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
			if who.Owner || who.Manager != nil || who.Auditor != nil {
				return true
			}
		}
	}
	return false
}
