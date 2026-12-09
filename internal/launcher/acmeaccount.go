// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0.

package launcher

// The ACME account of an app's direct domains outlives its volume key.
//
// Adopters pin the account in CAA (accounturi), so the account must not move
// when the volume key does. It used to be derived at every load from the
// direct branch of the volume key, so a rotation (a fresh value) moved it,
// and every CAA pin broke at the next certificate renewal. Now the key is
// sealed once on the app's own volume, under a key derived from the direct
// branch, and carried across a rotation exactly as the holder folders' wrap
// keys are: the add phase seals it under the new volume key too, the retire
// phase drops the old envelope. Only the measured enclave OS of this app
// ever holds the volume key, so only it can open the file; nothing the
// control plane or the host chooses enters it.
//
// The first time (no file yet), the key sealed is the one derived from the
// branch as before, so an app keeps the account it has today. After that the
// key is never derived again: a file that no envelope opens is an error, not
// a reason to make another account.

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdsa"
	"crypto/hkdf"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sync"

	"github.com/Privasys/enclave-os-virtual/internal/directtls"
	"github.com/Privasys/enclave-os-virtual/internal/volume"
)

// acmeSealInfo is the HKDF label of the key that seals the account key.
const acmeSealInfo = "privasys-acme-account-seal/v1"

// acmeAccountPath is where a container's sealed account key lives: on the
// manager's /data, outside anything the app can reach. The envelope is
// sealed under a key derived from the app's own volume key, so the file
// opens only in this app's measured enclave OS wherever it is kept. (Kept
// on the app's volume at first, it could not be written where the runtime
// makes the volume root immutable, for holder folders, and the app could
// delete it.) Keyed by the app id, so a container name used again by
// another app never meets this app's file. A variable so tests can point it
// elsewhere.
var acmeAccountPath = func(appIDHex string) string {
	return filepath.Join("/data/manager-acme", appIDHex+".sealed")
}

// checkACMEAppID refuses an app id that is not exactly 32 lowercase hex
// characters (16 bytes), before it becomes part of a file name.
func checkACMEAppID(appIDHex string) error {
	if len(appIDHex) != 32 {
		return fmt.Errorf("launcher: app id %q is not 32 hex characters", appIDHex)
	}
	for _, c := range appIDHex {
		if (c < '0' || c > '9') && (c < 'a' || c > 'f') {
			return fmt.Errorf("launcher: app id %q is not lowercase hex", appIDHex)
		}
	}
	return nil
}

// legacyACMEAccountPath is where tdx-v0.2.164 sealed it, on the app's own
// volume (by container name): moved to acmeAccountPath at its next use.
var legacyACMEAccountPath = func(name string) string {
	return filepath.Join(volume.MountBase, name, ".privasys", "acme-account.sealed")
}

// migrateACMEAccount moves a container's sealed account from its volume to
// the manager's /data, once, and only if the file opens with one of this
// app's branches (the AEAD binds the app id): a file another app left under
// the same container name is never adopted, it is left where it is. The
// sealed bytes are copied as they are; the volume copy goes once the new one
// is written.
func migrateACMEAccount(name, appIDHex string, branches [][]byte) error {
	path := acmeAccountPath(appIDHex)
	if _, err := os.Stat(path); err == nil {
		return nil
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	legacy := legacyACMEAccountPath(name)
	s, err := readSealedAccount(legacy)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	if _, err := openSealedAccount(s, branches, appIDHex); err != nil {
		return nil // not this app's, or not under these keys: not moved
	}
	if err := writeSealedAccount(path, s); err != nil {
		return err
	}
	_ = os.Remove(legacy)
	return nil
}

// acmeRecordPath is the runtime's own record of which apps have a sealed
// account, and the SHA-256 of each account's public key. It is on the
// manager's /data, not on the app's volume, so an app (or anything with
// write access to its /data) cannot make the runtime forget an account by
// deleting the sealed file: with a record and no file, the load is refused.
var acmeRecordPath = "/data/manager-acme-accounts.json"

var acmeRecordMu sync.Mutex

func readACMERecord() (map[string]string, error) {
	raw, err := os.ReadFile(acmeRecordPath)
	if errors.Is(err, os.ErrNotExist) {
		return map[string]string{}, nil
	}
	if err != nil {
		return nil, err
	}
	rec := map[string]string{}
	if err := json.Unmarshal(raw, &rec); err != nil {
		return nil, fmt.Errorf("launcher: ACME account record: %w", err)
	}
	return rec, nil
}

func writeACMERecord(rec map[string]string) error {
	if err := os.MkdirAll(filepath.Dir(acmeRecordPath), 0o700); err != nil {
		return err
	}
	raw, err := json.Marshal(rec)
	if err != nil {
		return err
	}
	tmp := acmeRecordPath + ".tmp"
	if err := os.WriteFile(tmp, raw, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, acmeRecordPath)
}

// accountPublicHash is the SHA-256 (hex) of an account key's public key.
func accountPublicHash(key *ecdsa.PrivateKey) (string, error) {
	der, err := x509.MarshalPKIXPublicKey(&key.PublicKey)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(der)
	return hex.EncodeToString(sum[:]), nil
}

// recordACMEAccount notes that appIDHex has the sealed account key.
func recordACMEAccount(appIDHex string, key *ecdsa.PrivateKey) error {
	h, err := accountPublicHash(key)
	if err != nil {
		return err
	}
	acmeRecordMu.Lock()
	defer acmeRecordMu.Unlock()
	rec, err := readACMERecord()
	if err != nil {
		return err
	}
	rec[appIDHex] = h
	return writeACMERecord(rec)
}

// recordedACMEAccount returns the public-key hash recorded for appIDHex.
func recordedACMEAccount(appIDHex string) (string, bool, error) {
	acmeRecordMu.Lock()
	defer acmeRecordMu.Unlock()
	rec, err := readACMERecord()
	if err != nil {
		return "", false, err
	}
	h, ok := rec[appIDHex]
	return h, ok, nil
}

// ErrACMEAccountMissing is a load whose app has a recorded account but no
// sealed file: refused, never replaced by another account.
var ErrACMEAccountMissing = errors.New("launcher: the sealed ACME account is missing; refusing to make another account")

// ForgetACMEAccount is the deliberate reset of an app's ACME account (its
// owner re-pins CAA to the next one): the record and the sealed file go, and
// the next load seals a new account. Never a side effect of anything else.
func ForgetACMEAccount(name, appIDHex string) error {
	if err := checkACMEAppID(appIDHex); err != nil {
		return err
	}
	acmeRecordMu.Lock()
	defer acmeRecordMu.Unlock()
	rec, err := readACMERecord()
	if err != nil {
		return err
	}
	delete(rec, appIDHex)
	if err := writeACMERecord(rec); err != nil {
		return err
	}
	for _, p := range []string{acmeAccountPath(appIDHex), legacyACMEAccountPath(name)} {
		if err := os.Remove(p); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
	}
	return nil
}

// sealedAccount is the file: the account key (SEC 1 DER), sealed
// once per volume key it is carried under.
type sealedAccount struct {
	V         int               `json:"v"`
	Envelopes []accountEnvelope `json:"envelopes"`
}

type accountEnvelope struct {
	// Wrap names the sealing key (first 8 bytes of its SHA-256, hex).
	Wrap   string `json:"wrap"`
	Nonce  []byte `json:"nonce"`
	Sealed []byte `json:"sealed"`
}

// acmeWrapKey is the key sealing an app's account key under one direct
// branch of its volume key.
func acmeWrapKey(branch []byte, appIDHex string) ([]byte, error) {
	if len(branch) == 0 {
		return nil, errors.New("launcher: no direct branch to seal the ACME account under")
	}
	return hkdf.Key(sha256.New, branch, nil, acmeSealInfo+"|"+appIDHex, 32)
}

func wrapID(wrap []byte) string {
	sum := sha256.Sum256(wrap)
	return hex.EncodeToString(sum[:8])
}

func sealAccount(wrap []byte, appIDHex string, der []byte) (accountEnvelope, error) {
	block, err := aes.NewCipher(wrap)
	if err != nil {
		return accountEnvelope{}, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return accountEnvelope{}, err
	}
	nonce := make([]byte, gcm.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return accountEnvelope{}, err
	}
	return accountEnvelope{Wrap: wrapID(wrap), Nonce: nonce, Sealed: gcm.Seal(nil, nonce, der, []byte(appIDHex))}, nil
}

func openAccount(wrap []byte, appIDHex string, env accountEnvelope) ([]byte, error) {
	block, err := aes.NewCipher(wrap)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	return gcm.Open(nil, env.Nonce, env.Sealed, []byte(appIDHex))
}

func readSealedAccount(path string) (*sealedAccount, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var s sealedAccount
	if err := json.Unmarshal(raw, &s); err != nil {
		return nil, fmt.Errorf("launcher: sealed ACME account: %w", err)
	}
	if s.V != 1 {
		return nil, fmt.Errorf("launcher: sealed ACME account version %d", s.V)
	}
	return &s, nil
}

func writeSealedAccount(path string, s *sealedAccount) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	raw, err := json.Marshal(s)
	if err != nil {
		return err
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, raw, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

// openSealedAccount opens the account key with the first branch whose
// envelope is in the file.
func openSealedAccount(s *sealedAccount, branches [][]byte, appIDHex string) (*ecdsa.PrivateKey, error) {
	for _, b := range branches {
		wrap, err := acmeWrapKey(b, appIDHex)
		if err != nil {
			continue
		}
		id := wrapID(wrap)
		for _, env := range s.Envelopes {
			if env.Wrap != id {
				continue
			}
			der, err := openAccount(wrap, appIDHex, env)
			if err != nil {
				return nil, fmt.Errorf("launcher: sealed ACME account does not open: %w", err)
			}
			return x509.ParseECPrivateKey(der)
		}
	}
	return nil, errors.New("launcher: the sealed ACME account opens with no key of this volume; refusing to make another account")
}

// acmeAccountKey returns a container's ACME account key: the sealed one on
// its volume, or, the first time, the key derived from its direct branch as
// before, sealed now under every branch given (current first, then the one a
// rotation is moving to).
func acmeAccountKey(name, appIDHex string, branches [][]byte) (*ecdsa.PrivateKey, error) {
	if err := checkACMEAppID(appIDHex); err != nil {
		return nil, err
	}
	if len(branches) == 0 || len(branches[0]) == 0 {
		return nil, errors.New("launcher: direct domains need a vault-backed volume, so the ACME account survives upgrades")
	}
	if err := migrateACMEAccount(name, appIDHex, branches); err != nil {
		return nil, err
	}
	recorded, hasRecord, err := recordedACMEAccount(appIDHex)
	if err != nil {
		return nil, err
	}
	path := acmeAccountPath(appIDHex)
	s, err := readSealedAccount(path)
	switch {
	case err == nil:
		key, err := openSealedAccount(s, branches, appIDHex)
		if err != nil {
			return nil, err
		}
		h, err := accountPublicHash(key)
		if err != nil {
			return nil, err
		}
		if !hasRecord {
			// Sealed before the record existed: record it now.
			return key, recordACMEAccount(appIDHex, key)
		}
		if h != recorded {
			return nil, errors.New("launcher: the sealed ACME account is not the one this runtime recorded; refusing it")
		}
		return key, nil
	case !errors.Is(err, os.ErrNotExist):
		return nil, err
	case hasRecord:
		return nil, ErrACMEAccountMissing
	}
	key, err := directtls.AccountKey(branches[0])
	if err != nil {
		return nil, err
	}
	if err := sealAccountUnder(path, appIDHex, key, branches); err != nil {
		return nil, err
	}
	if err := recordACMEAccount(appIDHex, key); err != nil {
		return nil, err
	}
	return key, nil
}

func sealAccountUnder(path, appIDHex string, key *ecdsa.PrivateKey, branches [][]byte) error {
	der, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		return err
	}
	s := &sealedAccount{V: 1}
	for _, b := range branches {
		if len(b) == 0 {
			continue
		}
		wrap, err := acmeWrapKey(b, appIDHex)
		if err != nil {
			return err
		}
		env, err := sealAccount(wrap, appIDHex, der)
		if err != nil {
			return err
		}
		s.Envelopes = append(s.Envelopes, env)
	}
	return writeSealedAccount(path, s)
}

// carryACMEAccount is a rotation's add phase for the account key: sealed
// under the volume key being moved to as well, so the next load opens it
// whichever key it gets. An app with no sealed account and no direct domains
// has nothing to carry. Must be called with l.mu held.
func (l *Launcher) carryACMEAccount(name, oldKeyHex, newKeyHex string) error {
	oldBranch, newBranch := deriveDirectBranch(oldKeyHex), deriveDirectBranch(newKeyHex)
	if oldBranch == nil || newBranch == nil {
		return nil
	}
	appIDHex := hex.EncodeToString(l.appIDs[name])
	if err := checkACMEAppID(appIDHex); err != nil {
		return err
	}
	if err := migrateACMEAccount(name, appIDHex, [][]byte{oldBranch}); err != nil {
		return err
	}
	path := acmeAccountPath(appIDHex)
	s, err := readSealedAccount(path)
	switch {
	case errors.Is(err, os.ErrNotExist):
		if _, hasRecord, rerr := recordedACMEAccount(appIDHex); rerr != nil {
			return rerr
		} else if hasRecord {
			return ErrACMEAccountMissing
		}
		if len(l.directDomains[name]) == 0 {
			return nil
		}
		// Direct domains served on a key never sealed: seal the account they
		// use now under both keys before the volume key moves.
		key, err := directtls.AccountKey(oldBranch)
		if err != nil {
			return err
		}
		if err := sealAccountUnder(path, appIDHex, key, [][]byte{oldBranch, newBranch}); err != nil {
			return err
		}
		if err := recordACMEAccount(appIDHex, key); err != nil {
			return err
		}
	case err != nil:
		return err
	default:
		key, err := openSealedAccount(s, [][]byte{oldBranch}, appIDHex)
		if err != nil {
			return err
		}
		der, err := x509.MarshalECPrivateKey(key)
		if err != nil {
			return err
		}
		newWrap, err := acmeWrapKey(newBranch, appIDHex)
		if err != nil {
			return err
		}
		env, err := sealAccount(newWrap, appIDHex, der)
		if err != nil {
			return err
		}
		kept := s.Envelopes[:0]
		for _, e := range s.Envelopes {
			if e.Wrap != env.Wrap {
				kept = append(kept, e)
			}
		}
		s.Envelopes = append(kept, env)
		if err := writeSealedAccount(path, s); err != nil {
			return err
		}
	}
	l.directNextBranches[name] = newBranch
	return nil
}

// retireACMEAccount is a rotation's retire phase: the envelope under the
// volume key left is dropped, and the running app's branch moves to the new
// key. Must be called with l.mu held.
func (l *Launcher) retireACMEAccount(name string) error {
	next := l.directNextBranches[name]
	if len(next) == 0 {
		return nil
	}
	appIDHex := hex.EncodeToString(l.appIDs[name])
	if err := checkACMEAppID(appIDHex); err != nil {
		return err
	}
	if err := migrateACMEAccount(name, appIDHex, [][]byte{l.directBranches[name], next}); err != nil {
		return err
	}
	path := acmeAccountPath(appIDHex)
	if s, err := readSealedAccount(path); err == nil {
		newWrap, err := acmeWrapKey(next, appIDHex)
		if err != nil {
			return err
		}
		id := wrapID(newWrap)
		kept := s.Envelopes[:0]
		for _, e := range s.Envelopes {
			if e.Wrap == id {
				kept = append(kept, e)
			}
		}
		if len(kept) == 0 {
			return errors.New("launcher: retire: the sealed ACME account has no envelope under the new volume key")
		}
		s.Envelopes = kept
		if err := writeSealedAccount(path, s); err != nil {
			return err
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	l.directBranches[name] = next
	delete(l.directNextBranches, name)
	return nil
}
