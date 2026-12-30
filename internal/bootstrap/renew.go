package bootstrap

// Renewing the /data DEK before the vaults' fixed 90-day expiry.
//
// A vault key's expiry is set at creation and cannot be extended, so the only
// way to keep /data openable past day 90 is to create the SAME key again under
// the next handle generation (…/manager/data/v1 → v2) and point the LUKS2
// header locator at it. Unlike a rotation, nothing about the disk changes: the
// keyslot holds the same passphrase, so there is no window where the volume
// opens under one key only. The new generation may live on another
// constellation (the active one), which is how an enclave leaves a retiring
// constellation without the owner.
//
// The header locator is the one thing that moves. It is replaced through a
// spare token id so that no crash can leave the header without a locator:
// the new locator is imported at luksSpareTokenID first, then token 7 is
// replaced, then the spare is removed, and exportLocator falls back to the
// spare when token 7 is missing.

import (
	"context"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os/exec"
	"strings"
	"time"

	"go.uber.org/zap"

	"github.com/Privasys/enclave-os-virtual/internal/vaultkey"
)

// luksSpareTokenID holds a locator only while the header's is being replaced.
const luksSpareTokenID = "8"

// RenewDataDEK re-creates the /data DEK on device under the bundle's handle
// (the next generation of the one in the header, or a later one past those
// this enclave gave up: givenup.go), with the same material, on the
// constellation the bundle addresses, then points the header at it.
// Idempotent: a header already on the bundle's handle is left alone. Returns
// the handles before and after. A *GivenUpError says the bundle's generation
// can never be used; after any other error the same one may be tried again.
func RenewDataDEK(ctx context.Context, log *zap.Logger, cfg Config, device string, b *RotateBundle) (string, string, error) {
	cfg = applyDefaults(cfg)
	unlock, err := lockDataKey()
	if err != nil {
		return "", "", fmt.Errorf("renew: %w", err)
	}
	defer unlock()
	if !isLuks(ctx, device) {
		return "", "", fmt.Errorf("renew: %s is not a LUKS volume", device)
	}
	loc, err := exportLocator(ctx, device)
	if err != nil {
		return "", "", fmt.Errorf("renew: %w (a BYOK volume has no vault key to renew)", err)
	}
	switch {
	case b.Grant == "":
		return "", "", errors.New("renew: bundle carries no grant")
	case len(b.Endpoints) == 0 || b.Mrenclave == "":
		return "", "", errors.New("renew: bundle carries no constellation")
	case b.EnclaveID != "" && !strings.EqualFold(b.EnclaveID, loc.EnclaveID):
		return "", "", fmt.Errorf("renew: bundle is for enclave %s, this volume belongs to %s", b.EnclaveID, loc.EnclaveID)
	}
	if err := b.checkAttestationServer(); err != nil {
		return "", "", fmt.Errorf("renew: %w", err)
	}
	if b.Handle == loc.Handle {
		// Already renewed. The header may have moved without the control
		// plane recording it (a lost answer): confirm it before reporting.
		if err := ConfirmDataKeyLocator(ctx, cfg, loc); err != nil {
			return "", "", fmt.Errorf("renew: %w", err)
		}
		unlistLive(log, cfg.GivenUp, loc.Handle)
		return loc.Handle, loc.Handle, nil
	}
	skipped, err := skippedGenerations(loc.Handle, b.Handle)
	if err != nil {
		return "", "", fmt.Errorf("renew: %w", err)
	}
	if cfg.GivenUp.has(b.Handle) {
		return "", "", &GivenUpError{Handle: b.Handle, Err: errors.New("renew: an earlier renewal gave it up")}
	}

	oldHex, err := reconstructDEK(ctx, log, cfg, device, loc)
	if err != nil {
		return "", "", fmt.Errorf("renew: read the current DEK: %w", err)
	}
	oldDEK, err := hex.DecodeString(oldHex)
	if err != nil {
		return "", "", fmt.Errorf("renew: %w", err)
	}
	appID, err := enclaveIDBytes(loc.EnclaveID)
	if err != nil {
		return "", "", err
	}
	threshold := b.Threshold
	if threshold <= 0 {
		threshold = 2
	}
	src, err := sourceConfig(ctx, cfg, loc, b)
	if err != nil {
		return "", "", fmt.Errorf("renew: %w", err)
	}
	// The next generation keeps the key's policy: copied by the vault in place,
	// read now from the header's constellation and carried on a move. A
	// retried renew finds the new handle created already: it must hold the
	// same key, which the comparison below checks either way.
	dst := vaultkey.Config{
		Endpoints:            b.Endpoints,
		Threshold:            threshold,
		MrenclaveHex:         b.Mrenclave,
		AttestationServerURL: b.attestationServer(loc),
		// Checked against the image's pin (checkAttestationServer, pinLocator).
		PinnedAttestationServers: []string{b.attestationServer(loc)},
		AttestationToken:         b.AttestationToken,
	}
	// lost asks the target's vaults, then the header's when the renewal is a
	// move, whether a generation can never be complete. Its own time limit:
	// the renewal may have failed because ctx ended.
	lost := func(handle string) *GivenUpGeneration {
		ectx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 2*time.Minute)
		defer cancel()
		groups := []vaultkey.Config{dst}
		if !sameConstellation(loc, b) {
			groups = append(groups, src)
		}
		for _, g := range groups {
			if members := vaultkey.GenerationLost(ectx, log, g, handle, oldHex, nil, appID); members != nil {
				return &GivenUpGeneration{Handle: handle, SourceHandle: loc.Handle, Endpoints: g.Endpoints, Members: members, At: time.Now().UTC()}
			}
		}
		return nil
	}
	if err := readyToMove(ctx, device, oldHex); err != nil {
		return "", "", fmt.Errorf("renew: %w", err)
	}
	if err := allowSkips(cfg.GivenUp, skipped, lost); err != nil {
		return "", "", fmt.Errorf("renew: %w", err)
	}
	newHex, origin, _, err := vaultkey.Renew(ctx, log, src, dst, loc.Handle, b.Handle, b.Grant, oldDEK, nil, appID, false)
	if err != nil {
		err = settle(cfg.GivenUp, b.Handle, fmt.Errorf("renew: create the new generation: %w", err), evidenceOf(err, loc.Handle, dst.Endpoints, lost))
		var gone *GivenUpError
		if errors.As(err, &gone) {
			log.Error("DATA KEY GENERATION GIVEN UP: the header stays on the current one, and the next renewal must name a later one",
				zap.String("generation", b.Handle), zap.String("header", loc.Handle), zap.Error(gone.Err))
		}
		return "", "", err
	}
	if subtle.ConstantTimeCompare([]byte(newHex), []byte(oldHex)) != 1 {
		return "", "", fmt.Errorf("renew: %s holds a different key than %s; header left on the old handle", b.Handle, loc.Handle)
	}

	// Every vault gave the new generation back (vaultkey.Renew). It must also
	// open this very header before the header names it, and before the old
	// generation is retired.
	if err := luksTestKey(ctx, device, newHex); err != nil {
		return "", "", fmt.Errorf("renew: the key at %s does not open %s; header left on %s: %w", b.Handle, device, loc.Handle, err)
	}

	newLoc := *loc
	newLoc.Handle, newLoc.Endpoints, newLoc.Mrenclave, newLoc.Threshold = b.Handle, b.Endpoints, b.Mrenclave, threshold
	newLoc.AttestationServer = b.attestationServer(loc)
	if err := replaceLocator(ctx, device, &newLoc); err != nil {
		return "", "", fmt.Errorf("renew: point the header at %s (the old handle still opens the volume): %w", b.Handle, err)
	}
	keepMovedLocator(&newLoc)
	unlistLive(log, cfg.GivenUp, b.Handle)
	// The control plane holds the new location as pending: confirm it now, so
	// the record follows the header before the next renewal is minted.
	if err := ConfirmDataKeyLocator(ctx, cfg, &newLoc); err != nil {
		return "", "", fmt.Errorf("renew: the header names %s but the control plane has not confirmed it (retry the renewal): %w", b.Handle, err)
	}
	if err := writeOrigin(origin); err != nil {
		log.Warn("renew: could not record the DEK origin", zap.Error(err))
	}
	log.Info("data key renewed", zap.String("from", loc.Handle), zap.String("to", b.Handle), zap.String("mrenclave", b.Mrenclave))
	// The header names the new handle, and a boot reads only the header, so
	// the previous generation can go now, with no owner approval. Not done
	// (it expires on its own) unless every target vault holds the new one.
	if err := vaultkey.RetirePredecessor(ctx, log, src, dst, loc.Handle, b.Handle, nil, appID); err != nil {
		log.Warn("renew: previous generation left to expire", zap.String("handle", loc.Handle), zap.Error(err))
	}
	return loc.Handle, b.Handle, nil
}

// evidenceOf is the evidence a failed renewal leaves: what its error shows, or,
// when that says nothing, what ask finds on the vaults.
func evidenceOf(failure error, source string, endpoints []string, ask evidenceFunc) evidenceFunc {
	return func(handle string) *GivenUpGeneration {
		members, known := vaultkey.LostIn(failure)
		if !known {
			return ask(handle)
		}
		if members == nil {
			return nil
		}
		return &GivenUpGeneration{Handle: handle, SourceHandle: source, Endpoints: endpoints, Members: members, At: time.Now().UTC()}
	}
}

// unlistLive takes the handle the header names off the list. A failure is
// only logged: Leftovers leaves it out all the same.
func unlistLive(log *zap.Logger, s *GivenUpStore, handle string) {
	if err := s.remove(handle); err != nil {
		log.Error("the live /data key generation could not be taken off the given-up list", zap.String("handle", handle), zap.Error(err))
	}
}

// sourceConfig addresses the constellation the header names, with a fresh
// boot bearer, for reading the key's policy at renewal or rotation time.
func sourceConfig(ctx context.Context, cfg Config, loc *vaultLocator, b *RotateBundle) (vaultkey.Config, error) {
	bearer, err := FetchBootAttestationToken(ctx, cfg, loc)
	if err != nil {
		return vaultkey.Config{}, fmt.Errorf("boot bearer: %w", err)
	}
	return vaultkey.Config{
		Endpoints:            loc.Endpoints,
		Threshold:            loc.Threshold,
		MrenclaveHex:         loc.Mrenclave,
		AttestationServerURL: loc.AttestationServer,
		// Checked against the image's pin (pinLocator).
		PinnedAttestationServers: []string{loc.AttestationServer},
		AttestationToken:         bearer,
		Gone:                     b.SourceGone,
		Destroyed:                b.SourceDestroyed,
		VerifyMark:               cfg.VerifyLastingApproval,
	}, nil
}

// replaceLocator swaps the header's locator for loc without ever leaving the
// header with none: spare first, then token 7, then the spare goes.
func replaceLocator(ctx context.Context, device string, loc *vaultLocator) error {
	blob, err := json.Marshal(loc)
	if err != nil {
		return err
	}
	_ = exec.CommandContext(ctx, "cryptsetup", "token", "remove", "--token-id", luksSpareTokenID, device).Run()
	if err := tokenImport(ctx, device, luksSpareTokenID, blob); err != nil {
		return fmt.Errorf("stage the new locator: %w", err)
	}
	if out, err := exec.CommandContext(ctx, "cryptsetup", "token", "remove", "--token-id", luksTokenID, device).CombinedOutput(); err != nil {
		return fmt.Errorf("remove the old locator: %w: %s", err, strings.TrimSpace(string(out)))
	}
	if err := tokenImport(ctx, device, luksTokenID, blob); err != nil {
		return fmt.Errorf("import the new locator (the spare token still holds it): %w", err)
	}
	_ = exec.CommandContext(ctx, "cryptsetup", "token", "remove", "--token-id", luksSpareTokenID, device).Run()
	return nil
}

func tokenImport(ctx context.Context, device, id string, blob []byte) error {
	cmd := exec.CommandContext(ctx, "cryptsetup", "token", "import", "--token-id", id, device)
	cmd.Stdin = strings.NewReader(string(blob))
	if out, err := cmd.CombinedOutput(); err != nil {
		return fmt.Errorf("%w: %s", err, strings.TrimSpace(string(out)))
	}
	return nil
}
