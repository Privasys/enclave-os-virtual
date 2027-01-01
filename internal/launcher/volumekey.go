package launcher

import (
	"context"
	"fmt"

	"go.uber.org/zap"

	"github.com/Privasys/enclave-os-virtual/internal/oids"
	"github.com/Privasys/enclave-os-virtual/internal/vaultkey"
)

// volumeKey is a load's volume key and what is derived from it while it is
// in hand (resolveVolumeKey).
type volumeKey struct {
	key           string
	origin        string
	reconstructed bool
	// proven: the key was made just now and read back, opened the volume
	// before this load, or enough vaults gave agreeing shares. Only such a key
	// may format a volume.
	proven bool
	// exportableCfg is set when the key came from the vaults: OID 6.2 is read
	// for it once the load is recorded, off the lock (refreshKeyExportable).
	exportableCfg                    *vaultkey.Config
	sovereign, holder, direct, check []byte
}

// resolveVolumeKey gets a load's volume key from the vault constellation
// (reconstructing it, or creating it on a first deploy). Load calls it
// BEFORE it takes l.mu: the vault round-trips take seconds, up to
// vaultCallTimeout when a vault is slow, and every app's call to the manager
// (identity, config-complete, resources/open, a policy with domains) reads
// launcher state under l.mu. Holding l.mu across them stalled every app on
// the host during a replay (2026-12-16: the dev monitor refused to start, and
// policy deliveries and a holder-folder open timed out on m1).
//
// It changes no launcher state. The load's name is reserved to it
// (reserveLoadLocked), so no other load creates this app's volume meanwhile;
// a stop that comes during it cancels ctx, and Load checks ctx again once it
// holds l.mu. An empty result means no vault key: no storage, or a volume
// with a throwaway key.
func (l *Launcher) resolveVolumeKey(ctx context.Context, req LoadRequest, digest []byte, egressPlan string) (volumeKey, error) {
	var vk volumeKey
	if req.Storage == "" {
		return vk, nil
	}
	if l.volMgr == nil {
		return vk, fmt.Errorf("launcher: encrypted storage requested but no 'containers' VG available")
	}
	if req.Restore != nil {
		if req.KeyHandle == "" {
			return vk, fmt.Errorf("launcher: restore needs a vault-backed volume (no key handle)")
		}
		if l.volMgr.Exists(req.Name) {
			return vk, fmt.Errorf("launcher: restore of %q refused: the app already has a volume on this host, and a restore never overwrites data. Delete the volume first, then deploy with the restore", req.Name)
		}
	}
	if req.KeyHandle == "" {
		return vk, nil
	}
	// The owner's approved constellation wins over the request's: a key must
	// not be created or reconstructed anywhere else. A restore also needs
	// one: it fills the volume from the app's repository with a key the
	// request names, so that key must come from where the owner said it
	// lives.
	check := l.checkApprovedConstellation
	if req.Restore != nil {
		check = l.requireApprovedConstellation
	}
	if err := check(req.AppId, req.VaultMrenclave, req.VaultEndpoints); err != nil {
		return vk, fmt.Errorf("vault constellation: %w", err)
	}
	// A replacing load rebuilt and tested this key against the open volume
	// before the running app was stopped (PrepareReplace): use that very
	// key, so nothing changes between the check and its use.
	proven := true
	keyHex, origin, reconstructed := req.preparedKey, "vault:"+req.KeyHandle, true
	if keyHex == "" {
		vctx, vcancel := context.WithTimeout(ctx, vaultCallTimeout)
		var err error
		keyHex, origin, reconstructed, err = vaultkey.ResolveOrProvision(vctx, l.log, vaultkey.Config{
			Endpoints:                req.VaultEndpoints,
			MrenclaveHex:             req.VaultMrenclave,
			AttestationServerURL:     req.VaultAttestationServer,
			PinnedAttestationServers: l.pinnedVaultServers(),
			// The manager fetches the attestation-server bearer from
			// mgmt-service (it has no OIDC key); reuse the MGMT_URL +
			// ENCLAVE_ID + ENCLAVE_TOKEN it already holds for runtime-status.
			MgmtURL:      l.cfg.MgmtURL,
			EnclaveID:    l.cfg.EnclaveID,
			EnclaveToken: l.cfg.EnclaveToken,
			EgressFact:   egressPlan,
			// Shares that disagree: the volume tells which key is the right
			// one. What each vault answered goes to the status either way.
			TestKey: func(k string) error { return testVolumeKeyFn(l, req.Name, k) },
			OnRead: func(m vaultkey.Margin, err error) {
				l.noteMargin(req.Name, req.KeyHandle, m, err)
				var byCount bool
				if proven, byCount = m.Proven(); proven && !byCount {
					l.log.Warn("this group has no more vaults than its threshold: their shares cannot prove each other",
						zap.String("container", req.Name), zap.String("handle", req.KeyHandle))
				}
			},
			// Secure the LV BEFORE the DEK is created, so the two commit in an
			// order we can recover from. A key created for a volume that then
			// cannot be allocated (an exhausted pool is the common case) is
			// permanently poisoned: every retry reconstructs the key, expects
			// the data that implies, and fails closed against the missing LV,
			// and no rotate-key can clear it, because that needs the app
			// running. Reserving first means a capacity failure leaves no key
			// behind and the retry starts clean; the bare LV a later failure
			// may leave is harmless, since Create keys its format decision on
			// the LUKS header, not on existence.
			BeforeProvision: func() error {
				defer l.lockVolume(req.Name)()
				if err := refuseKeyOverData(l.volMgr.HoldsData, req.Name, req.KeyHandle); err != nil {
					return err
				}
				return l.volMgr.Reserve(req.Name, req.Storage)
			},
		}, req.KeyHandle, restoreNeverCreates(req), digest, oids.IDBytes(req.AppId))
		vcancel()
		if err != nil {
			return vk, fmt.Errorf("launcher: vault volume key: %w", err)
		}
	}
	vk.key, vk.origin, vk.reconstructed, vk.proven = keyHex, origin, reconstructed, proven
	// OID 6.2: whether a person may export this key, read from its policy for
	// this very handle. Read after the load, off the lock
	// (refreshKeyExportable); left out until then, and if the read fails:
	// never a default.
	vk.exportableCfg = &vaultkey.Config{
		Endpoints:                req.VaultEndpoints,
		MrenclaveHex:             req.VaultMrenclave,
		AttestationServerURL:     req.VaultAttestationServer,
		PinnedAttestationServers: l.pinnedVaultServers(),
		MgmtURL:                  l.cfg.MgmtURL,
		EnclaveID:                l.cfg.EnclaveID,
		EnclaveToken:             l.cfg.EnclaveToken,
		EgressFact:               egressPlan,
	}
	// One-way branches, derived while the DEK is in hand: version-bound
	// sovereign sealing keys (S_N), holder folders, direct domains, and the
	// key check, so none of them needs a vault round-trip later. The DEK
	// itself is still dropped after luksOpen.
	vk.sovereign = deriveSovereignBranch(keyHex)
	vk.holder = deriveHolderBranch(keyHex)
	vk.direct = deriveDirectBranch(keyHex)
	vk.check = volumeKeyCheck(keyHex)
	return vk, nil
}

// resolveSessionRelaySeed gets a session-relay identity seed from the vaults.
// Replaced in tests.
var resolveSessionRelaySeed = vaultkey.ResolveOrProvision
