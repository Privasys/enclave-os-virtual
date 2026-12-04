// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0.

package launcher

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"

	"crypto/hkdf"

	"github.com/Privasys/enclave-os-virtual/internal/container"
	"github.com/Privasys/enclave-os-virtual/internal/holders"
	"github.com/Privasys/enclave-os-virtual/internal/volume"
)

// Holder folders: one directory per holder inside the app's own encrypted
// volume, each under the holder's key, opened and closed by the manager on
// the app's behalf (internal/holders). The launcher's part is small:
//
//   - a one-way branch of the app's vault-backed volume DEK, derived while
//     the DEK is in hand exactly like the sovereign-seal branch, from which
//     the manager derives the key that WRAPS each holder's key beside the
//     approval record. Only the measured enclave OS of this app ever holds
//     the DEK, so only it can unwrap; a redeploy, a constellation move and
//     the owner's promote on an upgrade all follow the DEK as they do today,
//     and nothing exists per holder in the vault;
//   - enabling the layout at load (the ext4 feature, holders/, the immutable
//     flags) for an app whose manifest declares an app_storage resource.
//
// Only a vault-backed volume gets a branch: a throwaway DEK dies with the VM
// and a wrapped key under it would be lost with it, silently.

// holderFolderInfo is the HKDF label of the wrapping branch.
const holderFolderInfo = "privasys-holder-folders/v1"

// AppStorageKind is the resource kind the enclave OS serves itself.
const AppStorageKind = "app_storage"

func deriveHolderBranch(keyHex string) []byte {
	if keyHex == "" {
		return nil
	}
	secret, err := hex.DecodeString(keyHex)
	if err != nil || len(secret) == 0 {
		secret = []byte(keyHex)
	}
	branch, err := hkdf.Key(sha256.New, secret, []byte(holderFolderInfo), "branch", 32)
	if err != nil {
		return nil
	}
	return branch
}

// HolderFolders describes what the manager needs to serve holder folders
// for a loaded container.
type HolderFolders struct {
	// Mount is the runtime's PRIVATE writable view of the volume (folders
	// live under Mount/holders): every key, ownership and file operation of
	// the runtime goes through it. Exposed is the volume's own mount point,
	// which the container sees at /data (rslave): a read-only grant's bind is
	// made there.
	Mount, Exposed string
	// WrapKey is the key that wraps holder keys for this app (32 bytes),
	// derived from the DEK branch. Never the DEK.
	WrapKey []byte
	// NextWrapKey is the one of the volume key a rotation is moving to, from
	// its add phase until it is retired or the app is loaded again; nil
	// otherwise. Until then either key may be the one the next load gets, so
	// a holder's key is kept under both.
	NextWrapKey []byte
}

// declaresAppStorage reports whether a manifest declares holder folders.
func declaresAppStorage(decls []ResourceDecl) bool {
	for _, d := range decls {
		if d.Kind == AppStorageKind {
			return true
		}
	}
	return false
}

// HolderPaths are the runtime's private view of a container's volume and
// the volume's own mount point (HolderFolders.Mount and Exposed): a pure
// function of the name, so it needs no lock and no state.
func HolderPaths(name string) (mount, exposed string) {
	return volume.HolderViewBase + "/" + name, volume.MountBase + "/" + name
}

// HolderFolders returns the holder-folder context of a loaded container, or
// an error saying why the container cannot have any: no declaration, or no
// vault-backed encrypted volume.
func (l *Launcher) HolderFolders(name string) (HolderFolders, error) {
	l.mu.RLock()
	wrap, next := l.holderWrapKeys[name], l.holderNextWrapKeys[name]
	decls := l.resourceDecls[name]
	l.mu.RUnlock()
	if !declaresAppStorage(decls) {
		return HolderFolders{}, fmt.Errorf("launcher: container %q declares no %s resource", name, AppStorageKind)
	}
	if len(wrap) == 0 {
		return HolderFolders{}, fmt.Errorf("launcher: container %q has no vault-backed encrypted volume; holder folders require one", name)
	}
	mount, exposed := HolderPaths(name)
	return HolderFolders{Mount: mount, Exposed: exposed, WrapKey: append([]byte(nil), wrap...), NextWrapKey: append([]byte(nil), next...)}, nil
}

// holderWrapKey derives the key that wraps an app's holder keys from the
// holder branch of its volume key.
func holderWrapKey(branch []byte, appIDHex string) ([]byte, error) {
	wrap, err := hkdf.Key(sha256.New, branch, nil, holderFolderInfo+"|wrap|"+appIDHex, 32)
	if err != nil {
		return nil, fmt.Errorf("launcher: derive wrap key: %w", err)
	}
	return wrap, nil
}

// addHolderWrapKey records, in a rotation's add phase, the wrap keys of the
// volume key being left and of the one being moved to. Nothing for an app
// without holder folders. Must be called with l.mu held.
func (l *Launcher) addHolderWrapKey(name, oldKeyHex, newKeyHex string) error {
	if len(l.holderWrapKeys[name]) == 0 {
		return nil
	}
	oldBranch, newBranch := deriveHolderBranch(oldKeyHex), deriveHolderBranch(newKeyHex)
	if oldBranch == nil || newBranch == nil {
		return fmt.Errorf("launcher: no holder branch from the volume key of %q", name)
	}
	appIDHex := hex.EncodeToString(l.appIDs[name])
	oldWrap, err := holderWrapKey(oldBranch, appIDHex)
	if err != nil {
		return err
	}
	newWrap, err := holderWrapKey(newBranch, appIDHex)
	if err != nil {
		return err
	}
	l.holderWrapKeys[name], l.holderNextWrapKeys[name] = oldWrap, newWrap
	return nil
}

// retireHolderWrapKey drops the wrap key of the volume key a rotation has
// left. Must be called with l.mu held.
func (l *Launcher) retireHolderWrapKey(name string) {
	if next := l.holderNextWrapKeys[name]; len(next) > 0 {
		l.holderWrapKeys[name] = next
		delete(l.holderNextWrapKeys, name)
	}
}

// HostUID maps a uid inside the container to the host uid that owns its
// files: the id map under user-namespace remap, identity otherwise.
func (l *Launcher) HostUID(containerUID int) int {
	if l.cfg.IsolationUserns {
		return container.HostUIDFor(containerUID)
	}
	return containerUID
}

// enableHolderFolders prepares the volume at load for an app that declares
// app_storage: the layout (holders/, the ext4 feature, the immutable flags),
// the runtime's private view, and the key that wraps each holder's key,
// which it returns (nil for an app that declares none). A failure fails the
// load: an app that declared holder folders and got a plain volume would
// keep holder data unkeyed.
func (l *Launcher) enableHolderFolders(name string, decls []ResourceDecl, branch []byte, appIDHex string) ([]byte, error) {
	if !declaresAppStorage(decls) {
		return nil, nil
	}
	if len(branch) == 0 {
		return nil, fmt.Errorf("launcher: %s declares %s but has no vault-backed encrypted volume", name, AppStorageKind)
	}
	mount, exposed := HolderPaths(name)
	if err := holders.Enable(exposed, "/dev/mapper/container-"+name); err != nil {
		return nil, err
	}
	if err := holders.EnsureView(exposed, mount); err != nil {
		return nil, fmt.Errorf("launcher: holder view for %q: %w", name, err)
	}
	return holderWrapKey(branch, appIDHex)
}

// storageFact is the value of oids.WorkloadStorage for a container: empty
// for a plain volume or none (so certificates of existing apps do not
// change), otherwise what was attached.
func storageFact(volume, holderFolders bool) string {
	if !holderFolders {
		return ""
	}
	fact := "holder-folders,immutable-root"
	if volume {
		fact = "volume," + fact
	}
	return fact
}
