// Package oids defines the X.509 OID extensions of Enclave OS (Virtual) RA-TLS
// certificates: the Privasys OID scheme v2, generated from
// ra-tls-clients/oids.json (docs/oids.md there is the reference), with the
// same numbering on Enclave OS Mini (SGX).
//
// Scheme v2 under 1.3.6.1.4.1.65230 (Privasys arc), platform arcs 1 to 3
// mirrored by workload arcs 4 to 6, then trust relationships and evidence types:
//
//	1.*  Platform identity
//	  1.1 Runtime Version Hash (containerd on Virtual, Wasmtime on Mini)
//	  1.2 Image Profile ("production" or "dev")
//	  1.3 Enclave Instance ID (management-service enclave_id, 16-byte UUID)
//	  1.4 Platform Hardware Identity (reserved)
//	2.*  Platform configuration
//	  2.1 Config Merkle Root
//	  2.2 Egress CA Bundle Hash (Mini only)
//	  2.3 Attestation Servers Hash
//	  2.4 Combined Workloads Hash
//	3.*  Platform keys and state
//	  3.1 Data Encryption Key Origin ("byok:<fingerprint>" or "generated")
//	  3.2 Authenticated State Root (Mini)
//	4.*  Workload identity
//	  4.1 Workload App ID (apps.id, raw 16-byte UUID)
//	  4.2 Workload Code Digest (SHA-256 of the OCI manifest)
//	  4.3 Workload Image Ref
//	  4.4 Workload Insights Block (Mini only; reserved, not used here)
//	5.*  Workload configuration
//	  5.1 Workload Config Merkle Root
//	  5.2 Workload Configuration Hash
//	  5.4.<n> App-defined extensions (SDK set-attestation-extension)
//	6.*  Workload keys and state
//	  6.1 Workload Key Source ("vault:<handle>", "byok:<fingerprint>", "generated")
//	  6.2 Workload Key Exportable (DER BOOLEAN)
//	  6.3 Workload State Root (reserved)
//	  6.4 Workload Storage
//	7.*  Trust relationships
//	  7.1 Attested Dependency Set
//	8.*  Evidence types (never certificate extensions)
//
// Attestation evidence (the TDX quote, GPU evidence) is not a certificate
// extension in v2: it is served after the handshake (caddy/ratls/attest.go).
package oids

import (
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/hex"
	"fmt"
	"strconv"
	"strings"
)

// privasysArc is the base OID arc for all Privasys extensions.
var privasysArc = asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 65230}

func oid(sub ...int) asn1.ObjectIdentifier {
	return append(append(asn1.ObjectIdentifier{}, privasysArc...), sub...)
}

// --- Arc 1, platform identity -------------------------------------------

// RuntimeVersionHash is the SHA-256 of the runtime version string (containerd).
var RuntimeVersionHash = oid(1, 1)

// ImageProfile is the build flavor of the VM image as a UTF-8 string:
// "production" (no SSH daemon, no debug tools) or "dev" (mkosi dev profile).
// Read from /etc/privasys/image-profile, a marker baked into the
// dm-verity-measured rootfs. Verifiers reject "dev" unless opted in.
var ImageProfile = oid(1, 2)

// EnclaveInstanceID is the management-service enclave_id of this VM (raw
// 16-byte UUID), received at registration. It pins WHICH enclave instance
// serves a connection.
var EnclaveInstanceID = oid(1, 3)

// --- Arc 2, platform configuration --------------------------------------

// ConfigMerkleRoot is the SHA-256 Merkle root of all platform configuration
// inputs (base image, CA certs, the combined state of all loaded containers).
var ConfigMerkleRoot = oid(2, 1)

// AttestationServersHash is the SHA-256 of the canonical attestation server
// URL list (sorted, newline-joined).
var AttestationServersHash = oid(2, 3)

// CombinedWorkloadsHash is the SHA-256 of all workload code hashes (sorted by
// name, concatenated): the container image digests.
var CombinedWorkloadsHash = oid(2, 4)

// --- Arc 3, platform keys and state -------------------------------------

// DataEncryptionKeyOrigin describes how the LUKS data-encryption key was
// provisioned: "byok:<fingerprint>" (hex SHA-256 of the passphrase bytes).
var DataEncryptionKeyOrigin = oid(3, 1)

// --- Arc 4, workload identity -------------------------------------------

// WorkloadAppID is the platform-assigned app identity (apps.id, raw 16-byte
// UUID) of a container. The platform assigns it; the measured manager stamps
// it on the serving leaf and on manager-minted client identities alike.
var WorkloadAppID = oid(4, 1)

// WorkloadCodeHash is the SHA-256 digest of the OCI image manifest of a container.
var WorkloadCodeHash = oid(4, 2)

// WorkloadImageRef is the image name and registry path (digest stripped).
var WorkloadImageRef = oid(4, 3)

// --- Arc 5, workload configuration --------------------------------------

// WorkloadConfigMerkleRoot is the SHA-256 Merkle root of a container's
// configuration (image digest, env vars, mounts).
var WorkloadConfigMerkleRoot = oid(5, 1)

// WorkloadConfigurationHash is the runtime-stamped hash of the workload
// configuration.
var WorkloadConfigurationHash = oid(5, 2)

// AppExtensionArcPrefix is the dot-notation prefix of the app-defined sub-arc:
// a workload publishes attested values at 1.3.6.1.4.1.65230.5.4.<n>[.<n>...]
// through the SDK set-attestation-extension call or the deployer's env-var
// pinning. The root 5.4 carries no value.
const AppExtensionArcPrefix = "1.3.6.1.4.1.65230.5.4."

// --- Arc 6, workload keys and state -------------------------------------

// WorkloadKeySource says how a container's volume key was obtained:
// "byok:<fingerprint>" (hex SHA-256 of the raw key bytes) or "generated".
// Omitted when no encrypted volume is attached.
var WorkloadKeySource = oid(6, 1)

// WorkloadStorage states what durable storage the manager ATTACHED to a
// container, never what the app claims, as a comma-separated UTF-8 list:
// "volume" (an encrypted app volume), "holder-folders" (per-holder folders
// under the holders' own keys, opened only by the manager), "immutable-root"
// (the app cannot write the volume root). Omitted for a plain volume, so
// existing certificates do not change. It was published at 6.2 until 6.2
// became Workload Key Exportable; both moved in the same release.
var WorkloadStorage = oid(6, 4)

// WorkloadNetworkEgress states the network confinement the runtime installed
// in the container's netns and read back, as UTF-8 "proxy-only sha256:<hex>"
// (the hash of the normalised iptables-save read-back, IPv4 then a NUL byte
// then IPv6; internal/network/egress.go). Never what the app claims: absent
// when the manifest asks for no confinement, and a container whose rules did
// not install never starts. The mode it asks for is also in the config Merkle
// root (container.network). Formerly reserved.
var WorkloadNetworkEgress = oid(5, 3)

// EgressExtensions is OID 5.3 for fact, or nothing when fact is empty.
func EgressExtensions(fact string) []pkix.Extension {
	if fact == "" {
		return nil
	}
	return []pkix.Extension{Extension(WorkloadNetworkEgress, []byte(fact))}
}

// WorkloadKeyExportable says whether a PERSON (the key's owner, or a member
// the owner chose) may export the container's volume key, as a DER BOOLEAN:
// exactly 01 01 FF (exportable) or 01 01 00 (no person can export it). It is
// taken only from the key's policy as the vaults answer it to this enclave,
// for the generation it opened, and omitted when that read fails or no
// encrypted volume is attached: absent means unknown, never "not exportable".
// 6.3 is reserved for the Workload State Root.
var WorkloadKeyExportable = oid(6, 2)

// --- Arc 7, trust relationships -----------------------------------------

// AttestedDependencySet carries a container's set of DIRECT attested
// cross-enclave dependency identities, in the canonical dependency-set
// encoding of the RA-TLS SDKs. Manager-owned; a container cannot write it.
var AttestedDependencySet = oid(7, 1)

// AttestedAppPolicy carries which owner-approved policy the container is
// enforcing: 8 bytes of big-endian sequence number, then the SHA-256 of the
// approved document. Manager-owned. 7.2 is reserved for allowed callers in the
// OID scheme, so this is 7.3.
//
// Without it, the dependency set (7.1) is the only part of an owner's policy a
// verifier can see, so a runtime given an older document would enforce older
// allowed callers and owners with nothing on the wire to show it. With it, any
// client can compare what the app enforces against the document the owner last
// signed, which is what makes a rolled-back policy visible rather than silent.
var AttestedAppPolicy = oid(7, 3)

// DirectDomainKeys binds each direct adopter hostname of a container to the
// key of its publicly trusted certificate, as UTF-8 lines
// "<hostname> sha256:<hex SHA-256 of the SubjectPublicKeyInfo>", sorted and
// newline-joined. A direct name is spliced to the enclave and served with a
// certificate the enclave obtained over ACME, its key born here; a browser
// cannot attest that, but anyone attesting the app host can compare this
// value with the certificate the adopter name presents. Manager-owned.
var DirectDomainKeys = oid(7, 4)

// ParseEnvVarOID parses an OID for an app-defined attestation extension. It
// accepts the full dot-notation OID under AppExtensionArcPrefix
// ("1.3.6.1.4.1.65230.5.4.1.2") or just the sub-arc tail ("1.2", "1").
func ParseEnvVarOID(s string) (asn1.ObjectIdentifier, error) {
	if s == "" {
		return nil, fmt.Errorf("oid is empty")
	}
	sub := s
	if strings.HasPrefix(s, AppExtensionArcPrefix) {
		sub = strings.TrimPrefix(s, AppExtensionArcPrefix)
	}
	if sub == "" {
		return nil, fmt.Errorf("oid %q is missing sub-arc components", s)
	}
	out := oid(5, 4)
	for _, p := range strings.Split(sub, ".") {
		if p == "" {
			return nil, fmt.Errorf("oid %q has empty sub-arc component", s)
		}
		n, err := strconv.Atoi(p)
		if err != nil || n < 0 {
			return nil, fmt.Errorf("oid %q sub-arc must be non-negative integers", s)
		}
		out = append(out, n)
	}
	return out, nil
}

// --- Extension builders --------------------------------------------------

// Extension creates a non-critical X.509 extension with the given OID and
// raw value bytes.
func Extension(oid asn1.ObjectIdentifier, value []byte) pkix.Extension {
	return pkix.Extension{Id: oid, Critical: false, Value: value}
}

// ContainerExtensions returns the workload extensions of a per-container leaf.
// keySource may be empty to omit 6.1; exportable nil omits 6.2; storage empty
// omits 6.4; appID (raw
// 16-byte UUID) empty omits 4.1. App-defined 5.4.* extensions are pulled
// from the container by the Caddy module at issuance and are not built here.
func ContainerExtensions(configMerkleRoot [32]byte, imageDigest []byte, imageRef string, keySource string, exportable *bool, storage string, appID []byte) []pkix.Extension {
	if i := strings.Index(imageRef, "@"); i >= 0 {
		imageRef = imageRef[:i]
	}
	exts := []pkix.Extension{
		Extension(WorkloadConfigMerkleRoot, configMerkleRoot[:]),
		Extension(WorkloadCodeHash, imageDigest),
		Extension(WorkloadImageRef, []byte(imageRef)),
	}
	if keySource != "" {
		exts = append(exts, Extension(WorkloadKeySource, []byte(keySource)))
	}
	if exportable != nil {
		exts = append(exts, Extension(WorkloadKeyExportable, DERBool(*exportable)))
	}
	if storage != "" {
		exts = append(exts, Extension(WorkloadStorage, []byte(storage)))
	}
	if len(appID) > 0 {
		exts = append(exts, Extension(WorkloadAppID, appID))
	}
	return exts
}

// DERBool is the DER encoding of a BOOLEAN: 01 01 FF for true, 01 01 00 for
// false, the only two forms a strict reader accepts.
func DERBool(v bool) []byte {
	if v {
		return []byte{0x01, 0x01, 0xFF}
	}
	return []byte{0x01, 0x01, 0x00}
}

// IDBytes decodes an id the platform writes as a UUID (with or without
// hyphens) into the 16 raw bytes the identity extensions carry: the enclave
// id at 1.3, the app id at 3.6. It is nil for anything that is not one.
func IDBytes(s string) []byte {
	b, err := hex.DecodeString(strings.ReplaceAll(strings.TrimSpace(s), "-", ""))
	if err != nil || len(b) != 16 {
		return nil
	}
	return b
}
