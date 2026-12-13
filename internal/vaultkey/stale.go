package vaultkey

import (
	"context"

	vault "github.com/Privasys/enclave-vaults-client/go/vault"
	"go.uber.org/zap"
)

// StaleRemaining re-checks a stale carried generation (StaleGenerationError)
// on the members that still held it and returns those that still do. With
// discard set (the generation is young enough for the vaults to accept it),
// each member is first asked to discard it again. Presence is asked with
// GetKeyInfo, which returns no key material: a member counts as clear only
// when it answers the handle absent or deleted; anything else (the key still
// there, a refusal, no answer) keeps it listed.
func StaleRemaining(ctx context.Context, log *zap.Logger, cfg Config, handle string, imageDigest, appID []byte, discard bool) []string {
	opts, err := optsFor(ctx, cfg, imageDigest, appID)
	if err != nil {
		if log != nil {
			log.Warn("stale key generation: no session to re-check it", zap.String("handle", handle), zap.Error(err))
		}
		return append([]string(nil), cfg.Endpoints...)
	}
	var left []string
	for _, ep := range cfg.Endpoints {
		if discard {
			_ = discardAt(ctx, ep, opts, handle)
		}
		if err := keyInfoAt(ctx, ep, opts, handle); vault.IsKeyNotFound(err) || vault.IsKeyDeleted(err) {
			continue
		}
		left = append(left, ep)
	}
	return left
}

// keyInfoAt asks one member about handle; nil means it holds it.
func keyInfoAt(ctx context.Context, endpoint string, opts vault.DialOptions, handle string) error {
	c, err := dial(ctx, endpoint, opts)
	if err != nil {
		return err
	}
	defer c.Close()
	_, err = c.GetKeyInfo(ctx, handle)
	return err
}
