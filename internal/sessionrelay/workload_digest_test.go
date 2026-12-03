// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0.

package sessionrelay

import (
	"context"
	"crypto/ecdsa"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"
)

// Workload-digest KAT. The same vector is pinned in the wallet jest test
// (auth/wallet/src/services/encauth.workload-digest.test.ts) and both must
// reproduce these digests byte-for-byte — this is the gate for arming the Sc 1
// per-app workload-digest wake (SetExpectedWorkloadDigest). The expected hex
// was computed independently (Python SHA-256 over the canonical string), so a
// match proves Go ↔ TS agreement, not mutual agreement on a wrong value.
//
// Canonical string (keys sorted ascending, `key=value`, '\n'-joined, then
// SHA-256), changing any pinned constant is a wire-format break — bump a
// version and add a new vector instead.
const (
	katWDConfigMerkleRoot = "1111111111111111111111111111111111111111111111111111111111111111"
	katWDCodeHash         = "2222222222222222222222222222222222222222222222222222222222222222"
	katWDImageRef         = "ghcr.io/privasys/container-app-example"
	katWDKeySource        = "generated"

	// All four fields present.
	katWDVec1Hex = "518939c94cf5980105541518a33140d99f7f19cffaeee131bdbe0bc3c9b851a3"
	// key_source empty -> dropped from the canonical string.
	katWDVec2Hex = "471017351a58db1e6e8ce4b70f8e68129b1444110d06229dc80998c39cef4f37"
)

func TestWorkloadDigestKAT(t *testing.T) {
	v1 := WorkloadDigest(map[string]string{
		WorkloadConfigMerkleRoot: katWDConfigMerkleRoot,
		WorkloadCodeHash:         katWDCodeHash,
		WorkloadImageRef:         katWDImageRef,
		WorkloadKeySource:        katWDKeySource,
	})
	if got := hex.EncodeToString(v1[:]); got != katWDVec1Hex {
		t.Fatalf("vec1 digest = %s, want %s", got, katWDVec1Hex)
	}

	// Empty value must be dropped (not rendered as `key=`), matching the
	// wallet's `value !== ''` filter.
	v2 := WorkloadDigest(map[string]string{
		WorkloadConfigMerkleRoot: katWDConfigMerkleRoot,
		WorkloadCodeHash:         katWDCodeHash,
		WorkloadImageRef:         katWDImageRef,
		WorkloadKeySource:        "",
	})
	if got := hex.EncodeToString(v2[:]); got != katWDVec2Hex {
		t.Fatalf("vec2 digest = %s, want %s", got, katWDVec2Hex)
	}

	// An absent key behaves identically to an empty value.
	v2b := WorkloadDigest(map[string]string{
		WorkloadConfigMerkleRoot: katWDConfigMerkleRoot,
		WorkloadCodeHash:         katWDCodeHash,
		WorkloadImageRef:         katWDImageRef,
	})
	if v2b != v2 {
		t.Fatal("absent key must equal empty value")
	}

	// Sensitivity: changing the 3.2 code hash changes the digest (the wake).
	v3 := WorkloadDigest(map[string]string{
		WorkloadConfigMerkleRoot: katWDConfigMerkleRoot,
		WorkloadCodeHash:         "3333333333333333333333333333333333333333333333333333333333333333",
		WorkloadImageRef:         katWDImageRef,
		WorkloadKeySource:        katWDKeySource,
	})
	if v3 == v1 {
		t.Fatal("a code-hash change must change the workload digest")
	}
}

// An app without a volume has no key source in its certificate. A voucher for
// it is accepted with the line left out and with "null" in it, as the released
// wallets write it, and no voucher of another workload is.
func TestWorkloadDigestsOfAnAppWithoutAVolume(t *testing.T) {
	fields := func(keySource string) map[string]string {
		return map[string]string{
			WorkloadConfigMerkleRoot: katWDConfigMerkleRoot, WorkloadCodeHash: katWDCodeHash,
			WorkloadImageRef: katWDImageRef, WorkloadKeySource: keySource,
		}
	}
	if got := WorkloadDigests(fields(katWDKeySource)); len(got) != 1 || got[0] != WorkloadDigest(fields(katWDKeySource)) {
		t.Fatalf("with a key source: %x", got)
	}
	// SHA-256 of the four lines, sorted, the last one "workload_key_source=null".
	lines := strings.Join([]string{
		"workload_code_hash=" + katWDCodeHash, "workload_config_merkle_root=" + katWDConfigMerkleRoot,
		"workload_image_ref=" + katWDImageRef, "workload_key_source=null",
	}, string(rune(10)))
	want := [][32]byte{WorkloadDigest(fields("")), sha256.Sum256([]byte(lines))}
	digests := WorkloadDigests(fields(""))
	if !slices.Equal(digests, want) {
		t.Fatalf("without a key source: %x, want %x", digests, want)
	}

	// The pinned voucher holds the digest a1…a1: any place in the list will do,
	// and a list without it refuses it.
	idpPub, err := sec1ToP256(mustHex(t, katEncAuthIdpPubHex))
	if err != nil {
		t.Fatal(err)
	}
	v := &DefaultEncAuthVerifier{Resolver: JWKSResolverFunc(
		func(context.Context, string) (*ecdsa.PublicKey, error) { return idpPub, nil },
	)}
	env := &EncAuthEnvelope{V: 1, Payload: katEncAuthPayloadB64, HwSig: katEncAuthHwSigB64, IdpSig: katEncAuthIdpSigB64}
	a1, c3 := to32(bytes32(0xa1)), to32(bytes32(0xc3))
	for _, tc := range []struct {
		digests [][32]byte
		ok      bool
	}{{[][32]byte{a1, c3}, true}, {[][32]byte{c3, a1}, true}, {[][32]byte{c3, want[0]}, false}} {
		_, err := v.Verify(env, VerifyContext{
			EncStaticPub: mustHex(t, katEncPubSec1Hex), Now: time.Unix(katEncAuthNow, 0), ExpectedWorkloadDigests: tc.digests,
		})
		if (err == nil) != tc.ok || (!tc.ok && !errors.Is(err, ErrWorkloadDigestMismatch)) {
			t.Errorf("%x: %v", tc.digests, err)
		}
	}
}

func mustHex(t *testing.T, s string) []byte {
	b, _ := hexDecode(t, s)
	return b
}
