// Package launcher orchestrates the container workload lifecycle.
//
// Unlike the previous manifest-at-boot model, the launcher starts with
// zero containers and exposes methods for dynamic load/unload operations.
// This is how Enclave OS (Mini) works - containers are loaded at runtime
// via the management API.
//
// The boot sequence is now:
//
//  1. Manager starts, connects to containerd
//  2. Management API comes online (OIDC authentication)
//  3. Operator calls POST /api/v1/containers with a container spec
//  4. Launcher pulls image, verifies digest, starts container
//  5. Attestation Merkle trees are recomputed
//  6. Any RA-TLS certificate issued after this point includes the new state
//
// Authentication:
//
//   - All API requests require an OIDC bearer token with the appropriate
//     role (manager for mutations, monitoring for read-only).
package launcher

import (
	"bytes"
	"cmp"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/x509/pkix"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"os"
	"os/signal"
	"path/filepath"
	"runtime"
	"slices"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	ratls "enclave-os-mini/clients/go/ratls"

	"go.uber.org/zap"

	"github.com/Privasys/enclave-os-virtual/internal/apifees"
	"github.com/Privasys/enclave-os-virtual/internal/appmanifest"
	"github.com/Privasys/enclave-os-virtual/internal/apppolicy"
	"github.com/Privasys/enclave-os-virtual/internal/backup"
	"github.com/Privasys/enclave-os-virtual/internal/caddy"
	"github.com/Privasys/enclave-os-virtual/internal/container"
	"github.com/Privasys/enclave-os-virtual/internal/directtls"
	"github.com/Privasys/enclave-os-virtual/internal/extensions"
	"github.com/Privasys/enclave-os-virtual/internal/manifest"
	"github.com/Privasys/enclave-os-virtual/internal/merkle"
	"github.com/Privasys/enclave-os-virtual/internal/network"
	"github.com/Privasys/enclave-os-virtual/internal/oids"
	"github.com/Privasys/enclave-os-virtual/internal/sessionrelay"
	"github.com/Privasys/enclave-os-virtual/internal/stalekeys"
	"github.com/Privasys/enclave-os-virtual/internal/tpm"
	"github.com/Privasys/enclave-os-virtual/internal/trustedtime"
	"github.com/Privasys/enclave-os-virtual/internal/ttlmap"
	"github.com/Privasys/enclave-os-virtual/internal/vaultkey"
	"github.com/Privasys/enclave-os-virtual/internal/volume"
	"github.com/Privasys/enclave-os-virtual/pkg/routeauth"
	"github.com/Privasys/enclave-os-virtual/pkg/surfaces"

	"github.com/containerd/containerd/v2/client"
)

// Config holds the launcher configuration.
type Config struct {
	// ContainerdSocket is the containerd socket path (default: /run/containerd/containerd.sock).
	ContainerdSocket string

	// StaleKeys records carried key generations a failed move could not
	// discard (internal/stalekeys); nil records nothing.
	StaleKeys *stalekeys.Store

	// CaddyAdminAddr is the Caddy admin API address (e.g. "localhost:2019"
	// or "unix//run/caddy/admin.sock").
	CaddyAdminAddr string

	// CaddyListenAddr is the external HTTPS listen address for Caddy
	// (default: ":443").
	CaddyListenAddr string

	// ExtensionsDir is the directory where the launcher writes per-hostname
	// OID extension JSON files for Caddy's RA-TLS module. If empty, OID extensions
	// are not written and Caddy integration is disabled.
	ExtensionsDir string

	// DirectStorage is the storage root (on the encrypted /data volume)
	// shared with Caddy for direct-domain certificates. Empty disables
	// direct domains. DirectCA is the ACME directory (empty: Let's Encrypt).
	DirectStorage string
	DirectCA      string

	// ProxyProtocolFrom are the platform gateways' addresses, from which a
	// PROXY protocol v2 header (the client of a direct splice) is accepted.
	ProxyProtocolFrom []string
	// ProxyProtocolStatePath keeps the list the control plane pushed (on
	// /data), which replaces ProxyProtocolFrom once present.
	ProxyProtocolStatePath string

	// PlatformHostname is the FQDN for the management API route in Caddy
	// (e.g. "v-fr-1.example.com").  Set by the caller via --platform-hostname.
	PlatformHostname string

	// ImageProfile is the measured image profile ("production" or "dev",
	// internal/pinned), stamped at OID 2.8.
	ImageProfile string

	// ManagerHostname is the control plane's name for this manager
	// (<enclave name>-mgr.<app domain>, internal/mgrname), whose certificate
	// carries the platform extensions too, and which no app may serve. Empty:
	// no such name, or it is the platform hostname.
	ManagerHostname string

	// AppDomain is the image profile's pinned app domain (pinned.Settings):
	// an app's hostname is one label under it, and no direct domain is.
	AppDomain string

	// ManagementPort is the local port for the management API
	// (default: "9443").  Caddy reverse-proxies to this port.
	ManagementPort string

	// CACertPath is the path to the PEM-encoded CA certificate for
	// platform attestation. Optional - if empty, the platform Merkle
	// tree will not include a CA cert leaf.
	CACertPath string

	// CAKeyPath is the intermediary CA private key for RA-TLS.
	CAKeyPath string

	// AttestationServers is a list of attestation server URLs for remote
	// quote verification.  The list is hashed (sorted, newline-joined,
	// SHA-256) into the platform Merkle tree and published as OID 2.7.
	//
	// Aligned with enclave-os-mini's attestation_servers configuration.
	AttestationServers []string

	// DEKOriginFile is the path to a file containing the data-encryption key
	// origin string ("external" or "enclave-generated").  Written by
	// luks-setup at boot.  If empty or the file does not exist, OID 2.6
	// is omitted from RA-TLS certificates (data partition is unencrypted).
	DEKOriginFile string

	// MgmtURL, EnclaveID and EnclaveToken are the control plane and this
	// enclave's identity and credential towards it (--mgmt-url, --enclave-id,
	// --enclave-token). They feed the tool catalogue, backups, vault keys and
	// the enclave id at OID 1.3; any empty one is a pre-registration enclave.
	MgmtURL      string
	EnclaveID    string
	EnclaveToken string

	// Issuer is the platform identity provider (the manager's OIDC
	// issuer), injected as PRIVASYS_ISSUER so an app fetches spend tokens
	// from the IdP this fleet trusts without per-app configuration.
	Issuer string

	// Audience is the platform audience this fleet's tokens carry (the
	// manager's OIDC audience), injected as PRIVASYS_AUDIENCE so an app that
	// verifies user or owner tokens itself accepts exactly this one, from host
	// configuration rather than anything a caller sends. Empty: not injected.
	Audience string

	// IsolationUserns enables per-container user-namespace remapping (see
	// container.Manager.usernsRemap). Set ONLY on shared, multi-tenant VMs;
	// dedicated VMs (incl. all GPU) leave it off. Sourced from the manager's
	// --isolation-userns flag / PRIVASYS_ISOLATION_USERNS. Defaults off, and is
	// EXPERIMENTAL/UNVALIDATED on real enclaves — see the container-side doc.
	IsolationUserns bool
}

// ConfigAPISpec describes a post-load configuration endpoint that the
// runtime must call (or accept a call to) before unfreezing other
// paths. Sourced from a Dockerfile LABEL `org.privasys.config_api` (the
// container case) — these win because they are part of the
// measurement — with `privasys.json` as a fallback. When non-nil, the
// management API server returns HTTP 503 for every other (Method, Path)
// pair until a request matching this spec returns a 2xx.
type ConfigAPISpec struct {
	Method string `json:"method"` // e.g. "POST"
	Path   string `json:"path"`   // e.g. "/configure"

	// Optional marks a configure endpoint that has a usable default: the
	// owner/admin-only authz gate still guards it on every call, but the
	// freeze never engages: the app serves from the start. An optional
	// configure endpoint is still armed, or its surface would be open to any
	// caller the transport lets through.
	Optional bool `json:"optional,omitempty"`
}

// LoadRequest is the API request to load a container.
type LoadRequest struct {
	// Name is a unique identifier for this container.
	Name string `json:"name"`

	// Image is the full OCI image reference WITH digest pinning.
	// Example: "ghcr.io/example/myapp@sha256:abc123..."
	Image string `json:"image"`

	// Port is the container's listening port.
	Port int `json:"port"`

	// preparedKey is the volume key PrepareReplace rebuilt and tested against
	// the open volume; set by the runtime, never from JSON.
	preparedKey string

	// Volumes must be empty: a load request mounts no host path (Validate).
	// Kept so a request naming one is refused rather than silently dropped.
	Volumes []string `json:"volumes,omitempty"`

	// Command must be empty: what runs is the image's own entrypoint and
	// command, bound by the image digest (Validate). Kept so a request
	// naming one is refused rather than silently dropped.
	Command []string `json:"command,omitempty"`

	// MaintenanceMessage is the owner's plain-text notice for the
	// maintenance page its direct names show between an unload and the
	// next load (maintenance.go). Escaped; ignored when the image names its
	// own page.
	MaintenanceMessage string `json:"maintenance_message,omitempty"`

	// Internal marks this container as not externally accessible.
	Internal bool `json:"internal,omitempty"`

	// IngressAllowedCallers, when non-empty, enables ingress mutual RA-TLS:
	// only callers whose attested identity matches one of these entries may
	// reach the app, and every request is annotated with verified
	// X-Privasys-Peer-* identity headers (see manifest.Container). Platform-
	// supplied and manager-owned; the app can never self-declare it.
	IngressAllowedCallers *ratls.DependencySet `json:"ingress_allowed_callers,omitempty"`
	// IngressAllowedPlatforms is the owner's platform allow-list for the
	// callers above: the physical machines (Platform Instance ID, else PPID
	// or CHIP_ID, as the attestation server reports them) a caller's quote
	// may come from. Required when IngressAllowedCallers holds the "*" entry
	// (any attested caller): a quote proves a genuine TEE, not whose, and
	// the app id in a caller's certificate is asserted by that caller's own
	// runtime, so without the platform check any TEE anywhere could name an
	// app, and a paying user, of its choosing.
	IngressAllowedPlatforms []string `json:"ingress_allowed_platforms,omitempty"`
	// IngressAttestationServer is the owner's own attestation server for the
	// callers above: when set, their quotes are verified there too, with no
	// platform credential, in addition to every platform server; a caller
	// is admitted only when all of them verify it. A URL the owner may not
	// name fails the callers closed; it never leaves them to the platform's
	// servers alone.
	IngressAttestationServer string `json:"ingress_attestation_server,omitempty"`

	// Dependencies is the container's DIRECT attested dependency set,
	// stamped into the serving leaf at OID 65230.6.1 (see
	// manifest.Container.Dependencies). Platform-supplied and
	// manager-owned; updatable at runtime via the set-dependencies API,
	// which re-mints the leaf without restarting the container.
	Dependencies *ratls.DependencySet `json:"dependencies,omitempty"`
	// ResourceDecls: user-owned resources the app declares (P1); consent is the
	// runtime's (P2). Recorded on the spec; nothing is granted by loading.
	ResourceDecls []ResourceDecl `json:"resource_decls,omitempty"`

	// HealthCheck defines how to verify the container is ready.
	HealthCheck *manifest.HealthCheck `json:"health_check,omitempty"`

	// Network is the confinement the app's manifest asks for
	// (manifest.Network). Measured, and enforced by the runtime in the
	// container's netns before the task starts (internal/network/egress.go):
	// a request the runtime cannot enforce is refused, never run open.
	Network *manifest.Network `json:"network,omitempty"`

	// Storage is the requested size for a per-container encrypted volume
	// (e.g. "1G", "500M"). If non-empty a LUKS2+AEAD logical volume of
	// this size is created on the "containers" VG and bind-mounted into
	// the container at /data.
	//
	// NOT measured: the size is capacity, not workload identity — only the
	// injected /data mount lands in the config Merkle tree (via Volumes),
	// so growing a volume never changes the attested container identity.
	Storage string `json:"storage,omitempty"`

	// Resources caps the container's CPU and memory (the Confidential-*
	// instance size chosen at deploy). Enforced via cgroups (CPU CFS quota
	// + memory limit). Absent = no limits (pre-sizing deployments and old
	// registry entries replayed on boot).
	//
	// NOT measured: sizing affects availability and cost, never code
	// identity — a resize (redeploy with a new size) must not change the
	// attested identity or re-prompt session-relay users.
	Resources *ResourceLimits `json:"resources,omitempty"`

	// KeyHandle names the vault key holding this container's volume DEK,
	// e.g. "apps.privasys.org/<app-id>/storage-kek/v1". When set, the DEK is
	// reconstructed from (or, on first boot, generated in-enclave and created
	// on) the vault constellation — see internal/vaultkey. The handle is not a
	// secret; the platform never sees the DEK. When empty and Storage is set, a
	// throwaway DEK is generated in-enclave (key_origin "generated"): the volume
	// does not survive a host reboot.
	KeyHandle string `json:"key_handle,omitempty"`

	// KeyCreationGrant is the platform-minted grant (JWT) the TEE presents to
	// create the key on first boot (scoped to apps.privasys.org/<app-id>, bound
	// to this TEE's attested app-id). Only needed on first boot; ignored once
	// the key exists.
	KeyCreationGrant string `json:"key_creation_grant,omitempty"`

	// Restore fills the app's volume from one of its backups before the
	// container starts (backup.go). Only onto an ABSENT volume, which is then
	// created with the app's key: it never overwrites data. One-shot: the
	// manager drops it from the request it persists for replay.
	Restore *RestoreSpec `json:"restore,omitempty"`

	// NewVolume is the platform's assertion that this app has never had a
	// volume. Needed when the owner created the app's key (BYOK): the key then
	// exists before any data does, and an absent volume would otherwise read as
	// lost data and be refused. Ignored when the volume exists (it attaches).
	NewVolume bool `json:"new_volume,omitempty"`

	// Backup is the owner's backup schedule for this app's volume (backup.go):
	// the manager runs it itself, so it keeps going through reboots and
	// control-plane outages. Persisted with the request; changed live with
	// SetBackupPolicy.
	Backup *BackupPolicy `json:"backup,omitempty"`

	// VaultEndpoints, VaultMrenclave and VaultAttestationServer address
	// and pin the vault constellation for KeyHandle resolution. Supplied
	// by the platform; untrusted (each vault is verified by attestation
	// at dial time, the MRENCLAVE pin and AS are part of what this VM
	// will accept, not secrets).
	VaultEndpoints         []string `json:"vault_endpoints,omitempty"`
	VaultMrenclave         string   `json:"vault_mrenclave,omitempty"`
	VaultAttestationServer string   `json:"vault_attestation_server,omitempty"`

	// RegistrySecretHandle names a vault key holding the pull credential for a
	// PRIVATE image, e.g. "users/<sub>/registry-creds/<name>". When set, the
	// manager exports the credential from the constellation (the owner's key
	// policy must grant THIS manager measurement ExportKey) and uses it to pull
	// the image — so a customer's private image bytes and its pull token never
	// leave the TEE. Resolved against the same Vault* addressing above. Empty =
	// an anonymous (public) pull, the existing behaviour. Not a secret; never
	// measured (deployment plumbing, like the other vault addressing).
	RegistrySecretHandle string `json:"registry_secret_handle,omitempty"`

	// SessionRelayKeyHandle names the vault key holding the platform
	// session-relay identity key (enc_pub), e.g.
	// "apps.privasys.org/<app-id>/session-encpub/<meas>". When set, the
	// manager reconstructs it from (or, on first boot, generates + creates
	// on) the constellation under a NON-PROMOTABLE, platform-measurement-
	// pinned policy and installs it as the session-relay identity key, so
	// enc_pub is stable across same-measurement restarts and rotates only
	// on a platform upgrade (enc-pub-plan.md, Sc 2). Resolved against the
	// same Vault* addressing above, presenting this app's id (OID 3.6) and
	// image digest; the policy omits the image digest, so it survives app
	// upgrades. Empty keeps the legacy ephemeral key (restart forces
	// re-auth). Fail-safe: a resolve error keeps the ephemeral key.
	SessionRelayKeyHandle string `json:"session_relay_key_handle,omitempty"`

	// SessionRelayKeyGrant is the platform-minted grant (JWT) for creating
	// SessionRelayKeyHandle on first boot (non-promotable policy; scoped to
	// apps.privasys.org/<app-id>). Only needed on first boot; ignored once
	// the key exists.
	SessionRelayKeyGrant string `json:"session_relay_key_grant,omitempty"`

	// AppId is the platform-assigned app identity (apps.id, a UUID string). When
	// set, the manager stamps it (raw 16 bytes) at OID 3.6 on the vault client
	// identity, so an MR_APP-sealed key is bound to THIS app and a same-image peer
	// with a different app-id cannot unseal it (the MR_APP / promote-step-up design). Empty keeps the
	// old MR_ENCLAVE behaviour (enclave + code digest only).
	AppId string `json:"app_id,omitempty"`

	// Hostname is the external FQDN for this container's Caddy route
	// and extension files. If set, it overrides the auto-derived
	// <name>.<machine_name>.<hostname> scheme. This should match the
	// gateway hostname (e.g. "myapp.apps.privasys.org").
	Hostname string `json:"hostname,omitempty"`

	// Devices is a list of host device paths to pass into the container
	// (e.g. "/dev/nvidia0"): GPU device nodes only, refused otherwise
	// (container devices.go).
	Devices []string `json:"devices,omitempty"`

	// WaitReady, when true, causes Load() to block until the container's
	// health check endpoint returns 200.  This is intended for GPU/LLM
	// containers where the model takes several minutes to load and the
	// caller wants deployment to complete only when the service is ready.
	//
	// If HealthCheck is nil, this field is ignored.
	WaitReady bool `json:"wait_ready,omitempty"`

	// ConfigAPI, when non-nil, freezes all non-configure paths with HTTP
	// 503 until a request matching {Method, Path} returns 2xx. The flag
	// is in-process only; after a restart the container is frozen again.
	// The app's responsibility is to persist its config on the encrypted
	// volume and to re-deliver it via this endpoint after each restart.
	ConfigAPI *ConfigAPISpec `json:"config_api,omitempty"`

	// Owners is the per-app owners team (platform OIDC subs), the
	// TRANSITIONAL fallback for the configure-authz gate: the manager
	// admits a configure caller whose verified sub is on this list when
	// the token carries no per-app config role yet. Primary authz is the
	// <audience>:app:<hex>:owner|admin role on the caller's token; this
	// list goes away once the IdP role backfill is verified. Persisted
	// with the registry entry like every other LoadRequest field.
	Owners []string `json:"owners,omitempty"`
}

// reservedHostPort is the platform's own host port (the management proxy /
// runtime-status feed). Containers run with host networking, so a container's
// listen port IS the host port; an app that binds 8080 collides with the
// platform and crash-loops co-located apps (this is what took down the KYC
// enclave). The management-service allocates a unique port per app from the
// 10000-32000 range and injects it as $PORT — apps must listen on that, never
// a fixed 8080.
const reservedHostPort = 8080

// ResourceLimits is the per-container CPU/memory cap (see
// LoadRequest.Resources).
type ResourceLimits struct {
	// VCPUs caps average CPU consumption at N cores (CFS quota, not
	// cpuset pinning — bursty co-tenants still share cores fairly).
	VCPUs int `json:"vcpus"`
	// MemoryMB is the hard memory limit in MiB (swap capped to the same
	// value; the CVMs run swapless anyway).
	MemoryMB int64 `json:"memory_mb"`
}

// Validate checks the load request for required fields.
func (r *LoadRequest) Validate() error {
	if r.Name == "" {
		return fmt.Errorf("name is required")
	}
	// The name builds the container id, the volume's LV and mapper names and
	// its mount path: refused here, before any of them exists.
	if err := volume.ValidName(r.Name); err != nil {
		return err
	}
	if r.Resources != nil {
		if r.Resources.VCPUs < 0 || r.Resources.MemoryMB < 0 {
			return fmt.Errorf("resources must be non-negative (vcpus=%d, memory_mb=%d)",
				r.Resources.VCPUs, r.Resources.MemoryMB)
		}
	}
	if r.Image == "" {
		return fmt.Errorf("image is required")
	}
	if r.Port <= 0 || r.Port > 65535 {
		return fmt.Errorf("port must be 1-65535, got %d", r.Port)
	}
	if len(r.Volumes) > 0 {
		// A load request mounts nothing from the host. No disk is assigned to a
		// deployment, so nothing could say which host path a request may have,
		// and a bind of another app's volume, /data or / would hand it over.
		// The container's own /data is added by the runtime after this check.
		return fmt.Errorf("volume %q: a load request mounts no host path", r.Volumes[0])
	}
	if len(r.Command) > 0 {
		// What runs is the image's own entrypoint and command, which the image
		// digest binds (OID 4.2) and the vault key's release checks. A command
		// set here would change the code path the same image runs, visible
		// only in the config Merkle root, which no key release checks. The
		// platform never sets one.
		return fmt.Errorf("command: a load request runs the image's own entrypoint and sets no command")
	}
	if r.Port == reservedHostPort {
		return fmt.Errorf("port %d is reserved for the platform; the app must "+
			"listen on the injected $PORT (allocated from 10000-32000), not a fixed 8080", r.Port)
	}
	if r.ConfigAPI != nil {
		if r.ConfigAPI.Path == "" {
			return fmt.Errorf("config_api.path is required")
		}
	}
	// The network block is refused here when the runtime could not build its
	// rules (an unknown mode, no proxy uid, a health check without a port),
	// so a confined app is never loaded open.
	if err := r.Network.Validate(); err != nil {
		return err
	}
	if _, err := network.EgressFor(r.Network, r.Port, r.HealthCheck); err != nil {
		return err
	}
	return validateResourceDecls(r.ResourceDecls)
}

// toContainerSpec converts a LoadRequest to a manifest.Container spec
// that the container manager understands.
//
// Note: the vault addressing fields (KeyHandle, VaultEndpoints, ...)
// are deliberately NOT included here — they are deployment plumbing,
// not workload identity. The volume's key origin is attested
// separately via OID 3.4.
func (r *LoadRequest) toContainerSpec() manifest.Container {
	spec := manifest.Container{
		Name:                     r.Name,
		Image:                    r.Image,
		Port:                     r.Port,
		Volumes:                  r.Volumes,
		Command:                  r.Command,
		Internal:                 r.Internal,
		HealthCheck:              rewriteHealthCheckHost(r.HealthCheck, r.Port),
		Storage:                  r.Storage,
		Devices:                  r.Devices,
		IngressAllowedCallers:    r.IngressAllowedCallers,
		IngressAllowedPlatforms:  r.IngressAllowedPlatforms,
		IngressAttestationServer: r.IngressAttestationServer,
		Dependencies:             r.Dependencies,
		Network:                  r.Network,
	}
	if r.Resources != nil {
		spec.ResourceVCPUs = r.Resources.VCPUs
		spec.ResourceMemoryMB = r.Resources.MemoryMB
	}
	return spec
}

// rewriteHealthCheckHost retargets a control-plane health check (sent as
// localhost:<port>, from the host-networking era) at the container's private
// bridge IP (#45). The manager probes from the host netns, so it must dial
// <container-ip>:<port>, not localhost. Returns a copy; nil in → nil out.
func rewriteHealthCheckHost(hc *manifest.HealthCheck, port int) *manifest.HealthCheck {
	if hc == nil || port <= 0 {
		return hc
	}
	ip := network.ContainerIP(port)
	repl := func(s string) string {
		s = strings.ReplaceAll(s, "127.0.0.1", ip)
		s = strings.ReplaceAll(s, "localhost", ip)
		return s
	}
	out := *hc
	out.HTTP = repl(out.HTTP)
	out.TCP = repl(out.TCP)
	return &out
}

// AppIDHex normalises an app id string (a UUID, with or without hyphens) to the
// canonical 32-char lowercase hex encoding: the form the per-app IdP roles use
// (<audience>:app:<hex>:owner|admin, which the IdP pins to [0-9a-f]{32}) and the
// same encoding pinned at OID 3.6. The control plane sends app_id as a hyphenated
// UUID, so the role string must be built from this — never from the raw field.
// Returns "" for empty or malformed input.
func AppIDHex(s string) string {
	b := oids.IDBytes(s)
	if b == nil {
		return ""
	}
	return hex.EncodeToString(b)
}

// runtimeEnv returns additional environment variables that should be
// injected at container creation time but NOT measured into attestation.
func (r *LoadRequest) runtimeEnv() map[string]string {
	return make(map[string]string)
}

// Launcher is the main workload orchestrator.
type Launcher struct {
	cfg Config
	log *zap.Logger
	mgr *container.Manager
	// taskPreStart is the hook for every new container task
	// (SetTaskPreStart). Kept here because the manager installs it before
	// Run creates the container manager.
	taskPreStart func(name string, pid int) error

	// caddyClient manages Caddy routes via the admin API.  Nil when
	// Caddy integration is disabled (no ExtensionsDir configured).
	caddyClient *caddy.Client

	// tpmExtender extends vTPM PCR 16 (RTMR[3]) with application-level
	// measurements on container load/unload. Nil-safe (no-ops when TPM
	// is unavailable).
	tpmExtender *tpm.Extender

	// volMgr manages per-container encrypted volumes (LVM + LUKS2).
	// Nil when the "containers" VG is not available.
	volMgr *volume.Manager

	// Content backups of vault-backed volumes (backup.go): the kopia runner,
	// one backup at a time per host (backupRun), and the latest job per
	// container (backupJobs, under backupMu).
	backupRunner   backupRunnerAPI
	backupRun      sync.Mutex
	backupMu       sync.Mutex
	backupJobs     map[string]*BackupJob
	backupReporter BackupReporter // under backupMu
	// Scheduled backups (backup.go), under backupMu: each loaded vault-backed
	// app's identity, and the schedule of those with a policy.
	backupBases map[string]LoadRequest
	// keyMargins is the last margin seen per vault-backed volume key (Part 0):
	// how many members gave it, at a stop or before a replacing load.
	keyMargins      map[string]KeyMargin
	backupSchedules map[string]*scheduledBackup

	// Computed attestation data - recomputed on every load/unload.
	platformTree   *merkle.Tree
	containerTrees map[string]*merkle.Tree
	imageDigests   map[string][]byte
	appIDs         map[string][]byte // container name → raw 16-byte app id (OID 3.6)
	appPolicy      map[string][]byte // container name → OID 7.3 value (seq || sha256(document))
	// approvedConstellations answers where an app's key may live. nil while
	// signed policy is not configured, which leaves the request's own values.
	//
	// It has its own mutex: it is consulted from Load, which already holds
	// l.mu, and sync.Mutex is not reentrant: taking l.mu here would deadlock
	// every vault-backed load.
	approvedMu             sync.Mutex
	approvedConstellations ApprovedConstellations
	approvedDomains        ApprovedDomains
	approvedBackups        ApprovedBackupDestinations
	signedPolicy           SignedPolicy

	// direct obtains the certificates of adopter hostnames whose TLS ends
	// here (direct.go); nil when direct domains are not configured.
	// directBranches holds each container's direct-TLS branch of its volume
	// key, directDomains the names it serves now.
	direct         *directtls.Service
	directBranches map[string][]byte
	// directNextBranches holds the direct branch of the volume key a rotation
	// is moving to, from its add phase until it is retired (acmeaccount.go).
	directNextBranches map[string][]byte
	directDomains      map[string][]string
	directView         sync.Map // container -> []string, readable without l.mu
	// maint holds each container's maintenance page and the direct names
	// left in maintenance between an unload and the next load
	// (maintenance.go).
	maint maintenance
	// directMu serialises direct-domain changes and unloads (taken before
	// l.mu), so a name is never claimed while its last owner removes it.
	directMu        sync.Mutex
	containerdHash  []byte
	combinedImgHash [32]byte

	// attestationServersHash is the SHA-256 of the canonical attestation
	// server URL list (sorted, newline-joined).  Nil-like (zero) when no
	// servers are configured.
	attestationServersHash [32]byte
	hasAttestationServers  bool
	// pinnedAttestationServers are the attestation servers given at boot
	// (Config.AttestationServers at New, the image's pinned server on an
	// Enclave OS image), without empties or repeats. They are always in
	// cfg.AttestationServers: SetAttestationServers may only add to them.
	// Never changed after New, so read without l.mu.
	pinnedAttestationServers []string

	// attestationTokens holds optional Bearer tokens for each attestation
	// server URL.  Tokens are runtime secrets and are NOT hashed into the
	// Merkle tree — only the server URL list feeds OID 2.7.
	attestationTokens map[string]string

	// ingressAttTok caches the mgmt-fetched attestation-server bearer used by
	// the ingress mutual-RA-TLS verifier (see ingressAttestationToken), with
	// ingressAttExp its refresh deadline.
	ingressAttTok string
	ingressAttExp time.Time

	// tokenSource provides dynamically refreshed tokens (OIDC bootstrap).
	// Takes precedence over attestationTokens when set.
	tokenSource TokenSource

	// appHostRouter, when non-nil, receives container Host→upstream
	// registrations so the manager API server can reverse-proxy app
	// traffic through the session-relay middleware.
	appHostRouter AppHostRouter

	// srKeyMu guards srKeyResolved, the set of Hosts whose session-relay
	// identity key (enc_pub) has been resolved + installed from the vault.
	// Keyed by Host so each app is resolved independently; an entry is added
	// only on a successful install, so a transient vault failure retries on
	// the next Load (enc-pub-plan.md, Sc 2).
	srKeyMu       sync.Mutex
	srKeyResolved map[string]string

	// dekOrigin is the data-encryption key origin string
	// ("byok:<fingerprint>").  Empty when the data partition is not
	// encrypted.
	dekOrigin string

	// volumeEncryption tracks per-container volume encryption status.
	// Values: "byok:<fingerprint>" or "generated".  Absent when no volume.
	volumeEncryption map[string]string

	// persistentVolume marks containers whose encrypted volume is backed by
	// a vault key (the LoadRequest carried a KeyHandle). Such volumes are
	// LUKS-encrypted at rest with the DEK held in the vault constellation —
	// never on this box — so they MUST survive an unload/upgrade and be
	// reattached on the next load. Unload must NOT lvremove them (that would
	// destroy customer data on every stop). Ephemeral volumes (generated
	// in-enclave key, no handle) are removed on unload as before: their key
	// dies with the process, so a leftover LV would only block the next
	// load's reattach.
	persistentVolume map[string]bool

	// rotating marks an app whose volume key a RotateVolumeKey phase is
	// working on: one at a time per app, since the vault calls run without
	// l.mu. Guarded by mu.
	rotating map[string]bool

	// instances numbers each committed load of an app (loadSeq, under mu), so
	// a rotation can tell the instance it read from one reloaded meanwhile on
	// the same image. Guarded by mu.
	instances map[string]uint64
	loadSeq   uint64

	// insightsApps is each app's usage insights (insights.go): its block, and
	// its open store and counter when it has them. Guarded by mu.
	insightsApps map[string]*appInsights

	// oidExts is the per-container set of X.509 attestation extensions
	// under 1.3.6.1.4.1.65230.3.5.* installed at Load time and updated
	// in-place via the SDK setAttestationExtension API. Map shape is
	// container-name → oid → raw value bytes (already base64-decoded).
	oidExts map[string]map[string][]byte

	// sovereignBranches holds, per container, the one-way HKDF branch of the
	// app's vault-backed volume DEK from which version-bound sovereign
	// sealing keys (S_N) are derived on demand (the sovereign-data
	// framework, Phase 1). Exposing S_N can never reveal the DEK. Only
	// vault-backed volumes get a branch: an ephemeral DEK would make S_N
	// die with the VM and silently defeat its purpose.
	sovereignBranches map[string][]byte

	// volumeKeyChecks holds, per vault-backed container, a one-way check
	// value of the key its volume opens with now (volumeKeyCheck): set at load
	// and moved by a rotation. A backup, list or move refuses a resolved key
	// whose check value differs. Never the key itself.
	volumeKeyChecks map[string][]byte

	// holderWrapKeys holds, per container, the key wrapping each holder's
	// folder key (holderfolders.go), derived at load from a one-way branch of
	// the same DEK. Same rule: vault-backed volumes only.
	holderWrapKeys map[string][]byte

	// holderNextWrapKeys is the same key of the volume key a rotation is
	// moving to, between its add and retire phases (HolderFolders.NextWrapKey).
	holderNextWrapKeys map[string][]byte

	// storageFacts is the attested storage statement per container (OID
	// 6.2, oids.WorkloadStorage): what the manager attached, never what the
	// app claims. Empty for a plain volume.
	storageFacts map[string]string

	// egressFacts is OID 5.3 per container: the network confinement the
	// runtime installed in its netns and read back (network.EgressFact).
	// Absent when the manifest asks for none.
	egressFacts map[string]string
	// egressPlans is the OID 5.3 each loaded instance planned before its vault
	// calls (plannedEgressFact): what its later key calls (rotation, renewal)
	// carry on the vault leg. Equal to egressFacts once loaded (Create refuses
	// otherwise).
	egressPlans map[string]string

	// keyExportable is OID 6.2 per container: whether a person may export its
	// volume key, from the key's policy read for the generation it opened.
	// Absent when that read failed (6.2 is then left out).
	keyExportable map[string]*bool
	// exportablePending names the 6.2 read in flight per container
	// (refreshKeyExportable): a result is applied only while its number is
	// still the container's, so a newer key generation or an unload wins.
	exportablePending map[string]uint64
	exportableReads   uint64

	// configAPI tracks the optional config-API decoration per container.
	// nil entries (or a missing key) mean the container is not frozen.
	// Guarded by freezeMu (NOT l.mu): Statuses() must stay readable while
	// Load holds l.mu across a multi-minute image import — the status
	// endpoint previously blocked for the whole load and the control
	// plane read the enclave as unreachable.
	configAPI map[string]*ConfigAPISpec

	// configured records whether the freeze gate has been opened for
	// each container. true when no ConfigAPI is set, or when a
	// matching successful call has been observed since (re)load.
	// Guarded by freezeMu.
	configured map[string]bool

	// configOwners is the per-container owners team from the load
	// envelope — the configure-authz gate's transitional sub-list
	// fallback (primary authz is the per-app config role on the caller's
	// token). Guarded by freezeMu, like configAPI.
	configOwners map[string][]string

	// prices is the per-container API-fee table (path → priced tool),
	// parsed at Load time from the image's org.privasys.manifest label —
	// a measured input (the label is inside the digest-pinned image
	// config). Guarded by freezeMu, like configAPI: the manager reads it
	// on every app request and must not block on l.mu across a
	// multi-minute image import.
	prices map[string]apifees.Table

	// attributeProviders is the marketplace namespace each container
	// attests for, from the same measured label. Empty for every app that
	// is not an attester, which is all but one of them. Guarded by
	// freezeMu, alongside prices, and read on the same request path.
	attributeProviders map[string]string
	// routeAuth is each container's guarded routes: the x-privasys.auth
	// annotations of its measured manifest tools. Guarded by freezeMu.
	routeAuth map[string][]routeauth.RouteAuth
	// surfaces is what each container declared it serves in the clear
	// (manifest "surfaces" plus the legacy static label), for the status
	// report the control plane reads. Guarded by freezeMu.
	surfaces map[string]*surfaces.Surfaces

	// freezeMu guards configAPI + configured. Always acquired AFTER l.mu
	// when both are held (writers inside Load/Unload); Statuses takes it
	// alone.
	freezeMu sync.RWMutex

	// failures records why a container load failed, keyed by name, so the
	// control plane sees status=failed + a reason instead of the container
	// silently vanishing from the status list (a failed pull removes the
	// containerd stub). Cleared on the next successful Load or an Unload.
	// Guarded by failMu (standalone).
	failMu   sync.Mutex
	failures map[string]string
	// failMarks and loadedMarks say which load each failure or loaded
	// instance belongs to (loadidentity.go), and loadCounter numbers this
	// boot's loads. Guarded by failMu.
	failMarks   map[string]loadMark
	loadedMarks map[string]loadMark
	// volumeFormatted: see ContainerStatus.VolumeFormattedAt. Under failMu,
	// kept for the life of this manager.
	volumeFormatted map[string]time.Time
	loadCounter     uint64
	// shuttingDownSince is when the manager received SIGTERM or SIGINT (unix
	// nanoseconds), 0 while it runs. Set once, only by waitForShutdown.
	shuttingDownSince atomic.Int64

	// loading counts the loads announced per container and not finished yet,
	// and loadTurns runs one load per container at a time. Guarded by failMu.
	loading   map[string]*pendingLoad
	loadTurns map[string]*sync.Mutex

	// reserved holds the loads past their checks whose image is still being
	// fetched, so l.mu is not held across the download. Guarded by l.mu.
	reserved map[string]loadReservation

	// billingFrozen tracks the host-driven billing freeze per container
	// (name → reason, e.g. "credits_exhausted"). A present entry means the
	// container's task is paused (cgroup freezer) and the manager returns 503
	// for its traffic. Independent of the config gate; set/cleared by the
	// management-service over the manager freeze endpoint. In-memory only —
	// re-asserted by the usage feed within one sweep after a restart.
	billingFrozen map[string]string

	// containerTokens maps container name → launcher-minted bearer
	// token. The token is injected into the container at start time as
	// PRIVASYS_CONTAINER_TOKEN and bound to the container's name (also
	// injected as PRIVASYS_CONTAINER_NAME). It is NOT an OIDC token —
	// it only serves to bind self-targeted manager API calls
	// (attestation-extensions, config-complete) to the calling
	// container's identity. Loopback-only enforcement in the manager.
	containerTokens map[string]string
	// resourceDecls maps container name → the user-owned resources its
	// manifest declares (P1). The manager brokers consent for them (P2):
	// only a declared resource can be requested, and only for a container
	// that declared it.
	resourceDecls map[string][]ResourceDecl

	// mintedIdentities maps container name → SPKI hash of each client
	// identity minted for it → expiry (MintIdentity, ContainerOwnsIdentity).
	mintedIdentities map[string]*ttlmap.Map[[32]byte, *vaultkey.Identity]
	// keptIdentity is each container's current identity for the routes that
	// never hand the key out (key-free header evidence, the egress proxy):
	// reused while it has keptMinLife left, so those routes do not mint per
	// call. Guarded by mu.
	keptIdentity map[string]*vaultkey.Identity

	// Loaded container specs (mirrors what is running).
	specs map[string]manifest.Container

	// Runtime state.
	pulledImages map[string]client.Image

	// desiredImages returns the image refs of EVERY app the manager intends
	// to run (its full registry), independent of load order. The image GC
	// (PruneImages, before each pull) must keep these, or a concurrent replay
	// — apps load in parallel goroutines — would prune a not-yet-loaded app's
	// cached image, forcing a re-pull that hangs forever on a full disk.
	// Nil = keep only
	// currently-loaded specs (dev/test).
	desiredImages func() []string

	// readyCh is closed by Run() once containerd is connected and l.mgr
	// is non-nil. Other components (notably the management API replay
	// path) call WaitReady() to avoid racing into Load() with a nil mgr.
	readyCh chan struct{}

	mu sync.RWMutex
}

// SetDesiredImages wires a provider for the full set of image refs the manager
// intends to run (its registry). Used by the image GC so a concurrent replay
// never prunes an app's cached image before that app has loaded.
func (l *Launcher) SetDesiredImages(fn func() []string) {
	l.mu.Lock()
	l.desiredImages = fn
	l.mu.Unlock()
}

// New creates a new Launcher with the given config.
func New(cfg Config, log *zap.Logger) *Launcher {
	l := &Launcher{
		cfg:                cfg,
		log:                log.Named("launcher"),
		containerTrees:     make(map[string]*merkle.Tree),
		imageDigests:       make(map[string][]byte),
		appIDs:             make(map[string][]byte),
		appPolicy:          make(map[string][]byte),
		pulledImages:       make(map[string]client.Image),
		specs:              make(map[string]manifest.Container),
		volumeEncryption:   make(map[string]string),
		persistentVolume:   make(map[string]bool),
		rotating:           make(map[string]bool),
		instances:          make(map[string]uint64),
		insightsApps:       make(map[string]*appInsights),
		oidExts:            make(map[string]map[string][]byte),
		configAPI:          make(map[string]*ConfigAPISpec),
		configured:         make(map[string]bool),
		configOwners:       make(map[string][]string),
		prices:             make(map[string]apifees.Table),
		attributeProviders: make(map[string]string),
		routeAuth:          make(map[string][]routeauth.RouteAuth),
		surfaces:           make(map[string]*surfaces.Surfaces),
		failures:           make(map[string]string),
		loading:            make(map[string]*pendingLoad),
		loadTurns:          make(map[string]*sync.Mutex),
		reserved:           make(map[string]loadReservation),
		billingFrozen:      make(map[string]string),
		containerTokens:    make(map[string]string),
		resourceDecls:      make(map[string][]ResourceDecl),
		mintedIdentities:   make(map[string]*ttlmap.Map[[32]byte, *vaultkey.Identity]),
		keptIdentity:       make(map[string]*vaultkey.Identity),
		attestationTokens:  make(map[string]string),
		sovereignBranches:  make(map[string][]byte),
		volumeKeyChecks:    make(map[string][]byte),
		holderWrapKeys:     make(map[string][]byte),
		holderNextWrapKeys: make(map[string][]byte),
		directBranches:     make(map[string][]byte),
		directNextBranches: make(map[string][]byte),
		directDomains:      make(map[string][]string),
		storageFacts:       make(map[string]string),
		egressFacts:        make(map[string]string),
		egressPlans:        make(map[string]string),
		keyExportable:      make(map[string]*bool),
		exportablePending:  make(map[string]uint64),
		backupRunner:       backup.NewRunner(log),
		backupJobs:         make(map[string]*BackupJob),
		backupBases:        make(map[string]LoadRequest),
		keyMargins:         make(map[string]KeyMargin),
		backupSchedules:    make(map[string]*scheduledBackup),
		readyCh:            make(chan struct{}),
	}

	for _, u := range cfg.AttestationServers {
		if u != "" && !slices.Contains(l.pinnedAttestationServers, u) {
			l.pinnedAttestationServers = append(l.pinnedAttestationServers, u)
		}
	}
	if len(l.pinnedAttestationServers) == 0 {
		log.Warn("no boot-pinned attestation server: attested callers and runtime vault calls are refused")
	}

	// Compute attestation servers hash (sorted, newline-joined, SHA-256)
	// matching the canonical form used in enclave-os-mini.
	if len(cfg.AttestationServers) > 0 {
		sorted := make([]string, len(cfg.AttestationServers))
		copy(sorted, cfg.AttestationServers)
		sort.Strings(sorted)
		canonical := strings.Join(sorted, "\n")
		l.attestationServersHash = sha256.Sum256([]byte(canonical))
		l.hasAttestationServers = true
	}

	// Initialise per-container volume manager.
	vm := volume.NewManager(log)
	if vm.IsVGReady() {
		l.volMgr = vm
		l.log.Info("per-container encrypted volumes enabled (VG 'containers' found)")
	} else {
		l.log.Info("per-container encrypted volumes disabled (no VG 'containers')")
	}

	// Initialise TPM extender for RTMR[3] application measurements.
	l.tpmExtender = tpm.NewExtender(log)

	// Auto-detect TEE backend from hardware.
	backend := detectTEEBackend()
	log.Info("detected TEE backend", zap.String("backend", backend))

	// Initialise Caddy client when extensions_dir is configured.
	if cfg.ExtensionsDir != "" {
		caddyCfg := caddy.Config{
			AdminAddr:     cfg.CaddyAdminAddr,
			ListenAddr:    cfg.CaddyListenAddr,
			Backend:       backend,
			CACertPath:    cfg.CACertPath,
			CAKeyPath:     cfg.CAKeyPath,
			ExtensionsDir: cfg.ExtensionsDir,
			// A handshake naming no host served here gets the manager's
			// own leaf: the name the control plane dials it by, carrying
			// the platform extensions (writePlatformExtensions).
			DefaultName: cmp.Or(cfg.ManagerHostname, cfg.PlatformHostname),

			ProxyProtocolFrom: cfg.ProxyProtocolFrom,
		}
		if from, ok := loadProxyProtocolFrom(cfg.ProxyProtocolStatePath); ok {
			caddyCfg.ProxyProtocolFrom = from
		}
		if cfg.DirectStorage != "" {
			l.direct = directtls.New(directtls.Config{
				StorageRoot: cfg.DirectStorage,
				CA:          cfg.DirectCA,
				OnChange:    l.directChanged,
			}, log)
			caddyCfg.DirectStorage = cfg.DirectStorage
			caddyCfg.DirectIssuerDir = l.direct.IssuerDir()
			caddyCfg.DirectCA = l.direct.CA()
		}
		l.caddyClient = caddy.NewClient(caddyCfg, log)
	}

	return l
}

// attachContainerManager makes mgr the launcher's container manager and
// hands it the task pre-start hook installed before it existed
// (SetTaskPreStart).
func (l *Launcher) attachContainerManager(mgr *container.Manager) {
	l.mu.Lock()
	l.mgr = mgr
	f := l.taskPreStart
	l.mu.Unlock()
	if f != nil {
		mgr.SetPreStart(f)
	}
}

// Run is the main entry point. It connects to containerd, computes initial
// (empty) attestation data, and blocks until shutdown.
func (l *Launcher) Run(ctx context.Context) error {
	// 1. Connect to containerd.
	l.log.Info("connecting to containerd")
	mgr, err := container.NewManager(l.log, l.cfg.ContainerdSocket, l.cfg.IsolationUserns)
	if err != nil {
		return err
	}
	defer mgr.Close()
	l.attachContainerManager(mgr)

	// Get containerd version hash for OID 2.4.
	l.containerdHash, err = mgr.ContainerdVersionHash(ctx)
	if err != nil {
		return err
	}
	l.log.Info("containerd connected",
		zap.String("version_hash", hex.EncodeToString(l.containerdHash)),
	)

	// Signal that l.mgr (and l.containerdHash) are now safe to read.
	// The management API's replay-from-registry path waits on this so it
	// doesn't dereference a nil l.mgr inside Load().
	close(l.readyCh)

	// 1b. Read DEK origin if the LUKS setup service wrote one.
	if l.cfg.DEKOriginFile != "" {
		if raw, err := os.ReadFile(l.cfg.DEKOriginFile); err == nil {
			origin := strings.TrimSpace(string(raw))
			switch {
			case strings.HasPrefix(origin, "byok:"), strings.HasPrefix(origin, "vault:"):
				// byok:<sha256(passphrase)> (metadata passphrase) or
				// vault:<handle> (constellation-held manager /data DEK — the
				// enclave pre-approval flow).
				l.dekOrigin = origin
				l.log.Info("LUKS DEK origin loaded (OID 2.6)",
					zap.String("dek_origin", origin))
			default:
				l.log.Warn("ignoring unknown DEK origin value",
					zap.String("path", l.cfg.DEKOriginFile),
					zap.String("value", origin))
			}
		} else {
			l.log.Info("no DEK origin file found — data partition is not LUKS-encrypted",
				zap.String("path", l.cfg.DEKOriginFile))
		}
	}

	// 2. Compute initial attestation data (empty - no containers).
	l.recomputeAttestation()

	platformRoot := l.platformTree.Root()
	l.log.Info("manager ready (no containers loaded)",
		zap.String("platform_merkle_root", hex.EncodeToString(platformRoot[:])),
		zap.Int("attestation_servers", len(l.cfg.AttestationServers)),
		zap.String("platform_hostname", l.cfg.PlatformHostname),
	)
	// 3. Set up Caddy routes if configured.
	if l.caddyClient != nil {
		// Write the platform OID extensions for the management API hostname.
		if err := l.writePlatformExtensions(); err != nil {
			return fmt.Errorf("launcher: failed to write platform extensions: %w", err)
		}

		mgmtPort := l.cfg.ManagementPort
		if mgmtPort == "" {
			mgmtPort = "9443"
		}

		// Register the management API route in Caddy (named host route).
		// Kept for explicit logging and back-compat with old SNI values, but
		// the catch-all fallback below means an empty PlatformHostname is
		// fine — every TLS SNI now resolves to the management mux.
		if l.cfg.PlatformHostname != "" {
			// The management API is server-auth only (operators/mgmt-service
			// verify the platform cert; there is no attested caller to require).
			if err := l.caddyClient.AddRoute(l.cfg.PlatformHostname, "localhost:"+mgmtPort, false); err != nil {
				return fmt.Errorf("launcher: failed to add management API Caddy route: %w", err)
			}
			l.log.Info("management API route registered in Caddy",
				zap.String("hostname", l.cfg.PlatformHostname),
				zap.String("upstream", "localhost:"+mgmtPort))
		}

		// Catch-all fallback so mgmt-service can connect by IP without
		// hitting Caddy's strict SNI host-matcher. The dispatcher in the
		// management mux is app-match-wins, so any SNI that doesn't match
		// a registered container app is routed to the platform API.
		if err := l.caddyClient.SetFallback("localhost:" + mgmtPort); err != nil {
			return fmt.Errorf("launcher: failed to set Caddy fallback: %w", err)
		}
		l.log.Info("management API catch-all fallback registered in Caddy",
			zap.String("upstream", "localhost:"+mgmtPort))
	}

	// 4. Wait for shutdown signal.
	return l.waitForShutdown(ctx)
}

// WaitReady blocks until Run() has connected to containerd and l.mgr is
// safe to use, or until ctx is done. Returns ctx.Err() if cancelled.
func (l *Launcher) WaitReady(ctx context.Context) error {
	select {
	case <-l.readyCh:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

// MarkFailed sets a container's status to "failed" and records why. Load
// registers a "pulling" stub before the network pull; if Load later errors
// (e.g. the vault DEK reconstruction fails), the stub would otherwise stay
// "pulling" forever — or, when the failed pull removed the stub entirely,
// the container would vanish from status reports and the control plane
// would blindly auto-redeploy in a loop. The failure record keeps a
// synthetic failed entry (with the reason) in Statuses either way; prod
// enclaves expose no journal, so this is the operator's only error channel.
func (l *Launcher) MarkFailed(name, reason string) {
	l.failMu.Lock()
	l.failures[name] = reason
	l.failMu.Unlock()
	if l.mgr == nil {
		return
	}
	if mc, ok := l.mgr.Get(name); ok {
		mc.SetFailure(reason)
	}
}

// clearFailure drops a recorded load failure (on successful Load/Unload).
func (l *Launcher) clearFailure(name string) {
	l.failMu.Lock()
	delete(l.failures, name)
	delete(l.failMarks, name)
	delete(l.loadedMarks, name)
	l.failMu.Unlock()
}

// pendingLoad is a load the manager has accepted but not finished.
type pendingLoad struct {
	image string
	// loadID is the id of the most recently announced load (loadidentity.go).
	loadID string
	// cancels holds one entry per announced load, so a stop can end them all.
	cancels map[*int]context.CancelCauseFunc
}

// ErrLoadCancelled is why a load ends when its container is stopped while the
// load is still on its way.
var ErrLoadCancelled = errors.New("load cancelled: the container was stopped")

// AnnounceLoad records that a load of this container is on its way. It returns
// the context the load must run under, which CancelLoads ends, and the function
// that ends the record. A load of one app queues behind the one before it, so a
// replayed or redeployed container can wait minutes before anything else
// mentions it. Until then the status report lists it as pulling: the control
// plane repairs a container it finds absent by redeploying it, which would
// restart the wait.
func (l *Launcher) AnnounceLoad(name, image string) (ctx context.Context, done func()) {
	ctx, cancel := context.WithCancelCause(context.Background())
	key := new(int)
	l.failMu.Lock()
	defer l.failMu.Unlock()
	p := l.loading[name]
	if p == nil {
		p = &pendingLoad{cancels: make(map[*int]context.CancelCauseFunc)}
		l.loading[name] = p
	}
	p.image = image
	p.loadID = l.nextLoadIDLocked()
	ctx = context.WithValue(ctx, loadIDKey{}, p.loadID)
	p.cancels[key] = cancel
	var once sync.Once
	return ctx, func() {
		once.Do(func() {
			l.failMu.Lock()
			defer l.failMu.Unlock()
			delete(p.cancels, key)
			if len(p.cancels) == 0 {
				delete(l.loading, name)
			}
			cancel(nil)
		})
	}
}

// CancelLoads ends every announced load of this container: the one running and
// the ones queued behind it. A stop must win over a load still on its way, or a
// stuck pull could only be cleared by restarting the host.
func (l *Launcher) CancelLoads(name string) int {
	l.failMu.Lock()
	defer l.failMu.Unlock()
	p := l.loading[name]
	if p == nil {
		return 0
	}
	for _, cancel := range p.cancels {
		cancel(ErrLoadCancelled)
	}
	return len(p.cancels)
}

// CommitLoad runs commit (recording a finished load, so it replays at boot)
// unless the load was cancelled, and reports whether it ran. It is atomic with
// CancelLoads: a stop that cancels first is never undone by the commit, and one
// that comes after it finds the record to remove.
func (l *Launcher) CommitLoad(ctx context.Context, commit func()) bool {
	l.failMu.Lock()
	defer l.failMu.Unlock()
	if ctx.Err() != nil {
		return false
	}
	commit()
	return true
}

// TakeLoadTurn blocks until no other load of this container is running, and
// returns the function that gives the turn back. Two overlapping loads of one
// container would otherwise have the loser fail as "already loaded" and mark
// the winner's healthy container failed.
func (l *Launcher) TakeLoadTurn(name string) (release func()) {
	l.failMu.Lock()
	turn := l.loadTurns[name]
	if turn == nil {
		turn = &sync.Mutex{}
		l.loadTurns[name] = turn
	}
	l.failMu.Unlock()
	turn.Lock()
	return turn.Unlock
}

// ContainerCount returns the number of running containers.
func (l *Launcher) ContainerCount() int {
	l.mu.RLock()
	defer l.mu.RUnlock()
	return len(l.specs)
}

// ResolveAIProxyURL resolves the runtime-status proxy feed URL under
// per-container network namespaces (#45): a raw URL addressing
// localhost/127.0.0.1 is rewritten to the AI container's private bridge IP,
// dialling the container's ACTUAL allocated port (Spec.Port) where the
// multi-model fleet server serves /v1/models/status — not the retired
// single-model :8080 proxy the raw URL still names.
// Container preference: a running "confidential-ai*" by name, else the single
// running container (GPU enclaves are effectively dedicated). Returns "" when
// nothing is resolvable yet (containerd still starting, no container up, or
// several ambiguous candidates) — the sender skips the proxy feed for that
// sample and retries on the next tick. Non-loopback URLs pass through
// untouched (explicit operator override).
func (l *Launcher) ResolveAIProxyURL(raw string) string {
	u, err := url.Parse(raw)
	if err != nil || raw == "" {
		return raw
	}
	host := u.Hostname()
	if host != "localhost" && host != "127.0.0.1" {
		return raw
	}
	if l.mgr == nil {
		return ""
	}
	var candidates []*container.ManagedContainer
	for _, mc := range l.mgr.List() {
		if mc.Status == container.StatusRunning && mc.IP != "" {
			candidates = append(candidates, mc)
		}
	}
	var chosen *container.ManagedContainer
	for _, mc := range candidates {
		if strings.HasPrefix(mc.Name, "confidential-ai") {
			chosen = mc
			break
		}
	}
	if chosen == nil && len(candidates) == 1 {
		chosen = candidates[0]
	}
	if chosen == nil {
		return ""
	}
	// Dial the AI container at its ACTUAL allocated port (Spec.Port), not the
	// placeholder :8080 the caller passes. That :8080 dates to the
	// single-model era when the fleet ran a fixed in-container :8080 proxy;
	// the multi-model fleet server now binds its main $PORT (config Listen
	// defaults to :$PORT) and serves /v1/models/status there. Keeping the
	// stale :8080 meant the runtime-status sender never reached the model
	// state, so the fleet reported no loaded model (chat stuck "reserved").
	if chosen.Spec.Port > 0 {
		return fmt.Sprintf("%s://%s:%d", u.Scheme, chosen.IP, chosen.Spec.Port)
	}
	port := u.Port()
	if port == "" {
		port = "8080"
	}
	return fmt.Sprintf("%s://%s:%s", u.Scheme, chosen.IP, port)
}

// CACertPath returns the configured path to the intermediary CA certificate.
func (l *Launcher) CACertPath() string {
	return l.cfg.CACertPath
}

// ReloadCA writes the new CA certificate and key to the configured paths,
// reloads the Caddy configuration so the RA-TLS module picks up the new CA, and
// recomputes all attestation data (the platform Merkle tree includes the CA
// cert as a leaf, so changing it changes the attestation root).
func (l *Launcher) ReloadCA(certPEM, keyPEM []byte) error {
	l.mu.Lock()
	defer l.mu.Unlock()

	// Write certificate atomically (tmp + rename).
	if err := atomicWrite(l.cfg.CACertPath, certPEM); err != nil {
		return fmt.Errorf("launcher: failed to write CA cert: %w", err)
	}
	if err := atomicWrite(l.cfg.CAKeyPath, keyPEM); err != nil {
		return fmt.Errorf("launcher: failed to write CA key: %w", err)
	}

	l.log.Info("CA certificate updated, recomputing attestation",
		zap.String("cert_path", l.cfg.CACertPath),
		zap.String("key_path", l.cfg.CAKeyPath),
	)

	// Recompute all attestation (CA cert leaf changes).
	l.recomputeAttestation()

	// Reload Caddy so it picks up the new CA.
	if l.caddyClient != nil {
		if err := l.caddyClient.ReloadForce(); err != nil {
			l.log.Warn("failed to reload Caddy after CA update (tried again in the background)",
				zap.Error(err),
			)
		}
	}

	return nil
}

// TokenSource provides dynamic tokens for attestation servers.
// Used by the OIDC bootstrap manager to supply auto-refreshed tokens.
type TokenSource interface {
	Token(serverURL string) string
}

// AppHostRouter is implemented by the management API server. The launcher
// calls Register/Unregister so that container Host → loopback upstream
// mappings reach the same in-process router that owns the session-relay
// middleware. Caddy points every RA-TLS host (platform + container) at the
// manager port; the manager then dispatches by Host. See docs/ra-tls.md.
// ApprovedConstellations reports where an app's owner approved its data key to
// live. The launcher refuses to resolve a key anywhere else, so a load request
// cannot steer a key onto a constellation the owner never approved.
type ApprovedConstellations interface {
	ConstellationFor(appIDHex string) *apppolicy.Constellation
}

type AppHostRouter interface {
	RegisterAppHost(hostname, upstream string)
	UnregisterAppHost(hostname string)

	// RegisterIngressPolicy installs the per-host allowed-caller policy for an
	// ingress mutual-RA-TLS app. The manager verifies each request's attested
	// caller certificate (handed over by Caddy as X-Privasys-Peer-Cert-Der +
	// X-Privasys-Peer-Channel-Binder) against this policy and annotates the
	// request with verified X-Privasys-Peer-* identity headers, or rejects it.
	// A policy with no Callers disables ingress verification for the host.
	RegisterIngressPolicy(hostname string, policy IngressPolicy)
	// SetSessionRelayIdentityKeySeed installs the vault-resolved
	// session-relay identity key (enc_pub) for an app's Host from its
	// 32-byte seed, so that app's enc_pub is stable across same-measurement
	// restarts (enc-pub-plan.md, Sc 2). The launcher resolves it on the
	// container Load that carries a session-relay handle and hands the
	// (host, seed) to the manager. Each app has its own enc_pub.
	SetSessionRelayIdentityKeySeed(host string, seed []byte) error
	// ClearSessionRelayIdentityKey forgets a Host's session-relay identity
	// key when the app behind it goes, so the next app on that Host never
	// serves with it.
	ClearSessionRelayIdentityKey(host string)

	// SetExpectedWorkloadDigest arms the per-app workload-digest wake for a
	// Host (enc-pub-plan.md, Sc 1): a silent-rebind voucher whose field-4
	// digest doesn't match this app's measurement is rejected, so an app
	// code/config change wakes the user. The launcher computes the digest
	// from the container's stamped OID values on Load.
	SetExpectedWorkloadDigest(host string, digests ...[32]byte)

	// SetSurfaces declares what a Host serves in the CLEAR on the
	// gateway-terminated leg, overriding the require-sealed default for
	// exactly those routes: the app's static browser shell (GET/HEAD prefixes
	// of measured code, so the page can load before a sealed session exists)
	// and its explicit public routes (data it publishes, inbound webhooks).
	// Read from the measured manifest (privasys.json "surfaces") with the
	// older org.privasys.static-unsealed-prefixes label as an alias, so a
	// verifier sees exactly what the app serves in the clear. The manager
	// serves those routes anonymous by construction and keeps everything
	// else sealed. nil clears the declaration.
	SetSurfaces(host string, s *surfaces.Surfaces)
}

// SetAppHostRouter wires the manager API server's host router. When set,
// container loads register their loopback upstream with it so traffic
// flows: Caddy → manager → container, instead of Caddy → container.
func (l *Launcher) SetAppHostRouter(r AppHostRouter) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.appHostRouter = r
}

// resolveSessionRelayKey reconstructs (or, on first boot, provisions) THIS
// app's session-relay identity key (enc_pub) from the constellation and
// installs it on the manager under the app's Host, so the app's enc_pub is
// stable across same-measurement restarts and rotates only on a platform
// upgrade (enc-pub-plan.md, Sc 2).
//
// It reuses req's vault addressing + this app's attested identity (image
// digest + app-id): the key's policy pins the platform measurement and the
// app-id but OMITS the image digest, so it survives app-code upgrades.
// Resolved once per Host for one app id and handle; best-effort, so any
// failure keeps the host's ephemeral key and the worst case is today's
// behaviour (a restart forces a re-auth for that app). It reports whether
// this call installed a key, so a load that then fails can undo it.
//
// A Host whose key was installed for another app id or handle has that key
// forgotten first, whatever happens next: sessions to a Host are sealed to
// its key, so one app must never serve with another's.
func (l *Launcher) resolveSessionRelayKey(ctx context.Context, req LoadRequest, host string, imageDigest []byte, egressPlan string) bool {
	if l.appHostRouter == nil || host == "" {
		return false
	}
	id := srKeyID(req)
	l.srKeyMu.Lock()
	if l.srKeyResolved == nil {
		l.srKeyResolved = make(map[string]string)
	}
	prev, had := l.srKeyResolved[host]
	l.srKeyMu.Unlock()
	if had && prev == id && req.SessionRelayKeyHandle != "" {
		return false
	}
	if had {
		l.forgetSessionRelayKey(host)
	}
	if req.SessionRelayKeyHandle == "" {
		return false
	}

	// Load calls this before it takes l.mu; the deadline still bounds a vault
	// that never answers.
	ctx, cancel := context.WithTimeout(ctx, vaultCallTimeout)
	defer cancel()
	seedHex, _, _, err := resolveSessionRelaySeed(ctx, l.log, vaultkey.Config{
		Endpoints:                req.VaultEndpoints,
		MrenclaveHex:             req.VaultMrenclave,
		AttestationServerURL:     req.VaultAttestationServer,
		PinnedAttestationServers: l.pinnedVaultServers(),
		MgmtURL:                  l.cfg.MgmtURL,
		EnclaveID:                l.cfg.EnclaveID,
		EnclaveToken:             l.cfg.EnclaveToken,
		EgressFact:               egressPlan,
	}, req.SessionRelayKeyHandle, req.SessionRelayKeyGrant, imageDigest, oids.IDBytes(req.AppId))
	if err != nil {
		l.log.Warn("session-relay identity key: vault resolve failed; keeping ephemeral key (restarts force re-auth)",
			zap.String("host", host), zap.String("handle", req.SessionRelayKeyHandle), zap.Error(err))
		return false
	}
	seed, err := hex.DecodeString(seedHex)
	if err != nil {
		l.log.Warn("session-relay identity key: bad seed encoding; keeping ephemeral key", zap.Error(err))
		return false
	}
	if err := l.appHostRouter.SetSessionRelayIdentityKeySeed(host, seed); err != nil {
		l.log.Warn("session-relay identity key: install failed; keeping ephemeral key", zap.Error(err))
		return false
	}
	l.srKeyMu.Lock()
	l.srKeyResolved[host] = id
	l.srKeyMu.Unlock()
	return true
}

// srKeyID is what a Host's installed session-relay key belongs to: the app id
// and the key's handle.
func srKeyID(req LoadRequest) string {
	return AppIDHex(req.AppId) + "|" + req.SessionRelayKeyHandle
}

// forgetSessionRelayKey drops a Host's session-relay identity key from the
// manager and from the cache, so the next app on the Host resolves its own.
func (l *Launcher) forgetSessionRelayKey(host string) {
	if host == "" {
		return
	}
	l.srKeyMu.Lock()
	delete(l.srKeyResolved, host)
	l.srKeyMu.Unlock()
	if l.appHostRouter != nil {
		l.appHostRouter.ClearSessionRelayIdentityKey(host)
	}
}

// armSessionRelayWorkloadDigest computes this container's workload digest
// (voucher field 4) from the SAME OID values stamped into its RA-TLS leaf and
// arms the manager's per-app check, so an app code/config change wakes the
// user (enc-pub-plan.md, Sc 1). The value encodings match the wallet's RA-TLS
// parser byte-for-byte (auth/wallet .../oid-digest.ts, native parser uses
// hex::encode for 3.1/3.2 and the raw UTF-8 string for 3.3/3.4), and the KAT
// (sessionrelay/workload_digest_test.go ↔ wallet jest) pins the serialisation.
//
// LOCKING: the caller (Load) already holds l.mu for writing. This reads the
// launcher maps directly and MUST NOT re-acquire l.mu — sync.RWMutex is not
// reentrant, so a writer taking the read lock blocks forever, wedging every
// subsequent Load/Unload behind the held write lock (it presents as the host
// silently refusing to bring up any app with a public hostname).
func (l *Launcher) armSessionRelayWorkloadDigest(containerName, host string) {
	if l.appHostRouter == nil || host == "" {
		return
	}
	// NB: l.mu is held for writing by the caller — do not RLock here.
	spec, ok := l.specs[containerName]
	imageDigest := l.imageDigests[containerName]
	volEnc := l.volumeEncryption[containerName]
	if !ok || len(imageDigest) == 0 {
		return
	}
	// Compute the config-merkle root (OID 3.1) directly from the spec — the
	// SAME computation oids.ContainerExtensions / recomputeAttestation use
	// (Container.ContainerMerkleTree). Do NOT read l.containerTrees here: on
	// Load it is only populated by recomputeAttestation, which runs before this
	// container is in containerList(), so the lookup misses and Sc 1 never arms.
	root := spec.ContainerMerkleTree(imageDigest).Root()
	// Match oids.ContainerExtensions: the leaf carries the image ref with any
	// @sha256:… suffix stripped (the digest is at OID 3.2).
	imageRef := spec.Image
	if i := strings.Index(imageRef, "@"); i >= 0 {
		imageRef = imageRef[:i]
	}
	digests := sessionrelay.WorkloadDigests(map[string]string{
		sessionrelay.WorkloadConfigMerkleRoot: hex.EncodeToString(root[:]),
		sessionrelay.WorkloadCodeHash:         hex.EncodeToString(imageDigest),
		sessionrelay.WorkloadImageRef:         imageRef,
		sessionrelay.WorkloadKeySource:        volEnc,
	})
	l.appHostRouter.SetExpectedWorkloadDigest(host, digests...)
	l.log.Info("session-relay workload-digest wake armed",
		zap.String("host", host), zap.String("workload_digest", hex.EncodeToString(digests[0][:])))
}

// rearmWorkloadDigest re-arms a running container's workload digest after a
// value it hashes changed in place (the volume key's generation, OID 3.4).
//
// Must be called with l.mu held.
func (l *Launcher) rearmWorkloadDigest(containerName string) {
	spec, ok := l.specs[containerName]
	if !ok || spec.Hostname == "" || spec.Internal {
		return
	}
	l.armSessionRelayWorkloadDigest(containerName, spec.Hostname)
}

// armSurfaces hands the app's declared surfaces (parsed and checked at Load
// from the measured labels) to the manager, which serves exactly those
// routes in the clear on the gateway-terminated leg, anonymous by
// construction, and keeps everything else sealed. Nothing declared leaves
// the app fully sealed, which only costs an enclave-served UI its browser
// reachability, never confidentiality.
func (l *Launcher) armSurfaces(host string, surf *surfaces.Surfaces) {
	if l.appHostRouter == nil || host == "" {
		return
	}
	l.appHostRouter.SetSurfaces(host, surf)
	if !surf.Empty() {
		l.log.Info("surfaces armed: served in the clear on the gateway-terminated leg",
			zap.String("host", host), zap.String("surfaces", surf.Summary()))
	}
}

// SetTokenSource sets a dynamic token source that takes precedence over
// static tokens for attestation servers.
func (l *Launcher) SetTokenSource(ts TokenSource) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.tokenSource = ts
}

// AttestationServer represents an attestation server with an optional bearer
// token.  Mirrors the enclave-os-mini common::protocol::AttestationServer type.
type AttestationServer struct {
	URL   string `json:"url"`
	Token string `json:"token,omitempty"`
}

// SetAttestationServers sets the attestation servers beyond the boot-pinned
// ones (URLs and optional bearer tokens, a token for a pinned server
// included) and recomputes the attestation hash + OID extensions so that the
// change is visible in subsequent RA-TLS certificates. The boot-pinned
// servers always stay, first: a list that leaves one out only adds to them,
// never removes or replaces them.
//
// Returns (server_count, hex-encoded hash of canonical URL list), both of the
// resulting full list.
func (l *Launcher) SetAttestationServers(servers []AttestationServer) (int, string) {
	l.mu.Lock()
	defer l.mu.Unlock()

	// Rebuild URL list and token map: the pinned servers, then the others.
	urls := slices.Clone(l.pinnedAttestationServers)
	tokens := make(map[string]string, len(servers))
	for _, s := range servers {
		if s.URL == "" {
			continue
		}
		if !slices.Contains(urls, s.URL) {
			urls = append(urls, s.URL)
		}
		if s.Token != "" {
			tokens[s.URL] = s.Token
		}
	}
	for _, p := range l.pinnedAttestationServers {
		if !slices.ContainsFunc(servers, func(s AttestationServer) bool { return s.URL == p }) {
			l.log.Warn("attestation servers update left out a boot-pinned server; it is kept",
				zap.String("server", p))
		}
	}
	l.cfg.AttestationServers = urls
	l.attestationTokens = tokens

	// Recompute hash.
	var hashHex string
	if len(urls) > 0 {
		sorted := make([]string, len(urls))
		copy(sorted, urls)
		sort.Strings(sorted)
		canonical := strings.Join(sorted, "\n")
		l.attestationServersHash = sha256.Sum256([]byte(canonical))
		l.hasAttestationServers = true
		hashHex = fmt.Sprintf("%x", l.attestationServersHash)
	} else {
		l.attestationServersHash = [32]byte{}
		l.hasAttestationServers = false
	}

	// Recompute Merkle tree + OID extensions so new certs reflect the change.
	l.recomputeAttestation()
	if err := l.writePlatformExtensions(); err != nil {
		l.log.Warn("failed to write platform extensions after attestation servers update", zap.Error(err))
	}

	l.log.Info("attestation servers updated",
		zap.Int("server_count", len(urls)),
		zap.String("hash", hashHex),
	)

	return len(urls), hashHex
}

// pinnedVaultServers are the attestation servers that verify every vault this
// launcher calls at runtime: the boot-pinned ones, a copy. A request's
// VaultAttestationServer is asked in addition to them, never instead
// (vaultkey.Config.PinnedAttestationServers); with none, vaultkey refuses.
func (l *Launcher) pinnedVaultServers() []string {
	return slices.Clone(l.pinnedAttestationServers)
}

// PlatformAttestationServers returns every configured attestation server, the
// boot-pinned ones first, each with its bearer token: the platform bearer
// only for a boot-pinned server, and for an added one only a token given for
// it, or none. The ingress mutual-RA-TLS verifier asks each of them to verify
// a caller's TDX quote signature, and admits the caller only when all of
// them do. Returns nil when none is configured.
func (l *Launcher) PlatformAttestationServers() []AttestationServer {
	l.mu.RLock()
	urls := slices.Clone(l.cfg.AttestationServers)
	l.mu.RUnlock()
	out := make([]AttestationServer, 0, len(urls))
	var mgmtTok string
	fetched := false
	for _, u := range urls {
		if u == "" || slices.ContainsFunc(out, func(s AttestationServer) bool { return s.URL == u }) {
			continue
		}
		// A token goes only to the servers pinned at boot. A server added
		// later gets only a token given for it in the same update, never
		// the platform's bearer.
		pinned := slices.Contains(l.pinnedAttestationServers, u)
		tok := l.AttestationToken(u)
		if !pinned {
			l.mu.RLock()
			tok = l.attestationTokens[u]
			l.mu.RUnlock()
		}
		if tok == "" && pinned {
			// The static token map / OIDC token source has nothing for this
			// server; fetch a short-lived attestation-server bearer from
			// mgmt-service with the per-enclave credential, exactly as the
			// vault path does (the attestation server requires an OIDC bearer
			// and the manager has no OIDC key of its own). Cached briefly so
			// ingress verification does not fetch on every request.
			if !fetched {
				mgmtTok, fetched = l.ingressAttestationToken(), true
			}
			tok = mgmtTok
		}
		out = append(out, AttestationServer{URL: u, Token: tok})
	}
	return out
}

// ingressAttestationToken returns a cached, mgmt-fetched attestation-server
// bearer for the ingress mutual-RA-TLS verifier, refreshing well within the
// token's lifetime. Returns "" when the enclave credential is not configured or
// the fetch fails (the verifier then fails closed).
func (l *Launcher) ingressAttestationToken() string {
	// Read before taking l.mu: a trusted-time read can wait on an NTS fetch.
	now, nowErr := trustedtime.Now()
	l.mu.Lock()
	if nowErr == nil && l.ingressAttTok != "" && now.Before(l.ingressAttExp) {
		tok := l.ingressAttTok
		l.mu.Unlock()
		return tok
	}
	mgmtURL, encID, encTok := l.cfg.MgmtURL, l.cfg.EnclaveID, l.cfg.EnclaveToken
	l.mu.Unlock()
	if mgmtURL == "" || encID == "" || encTok == "" {
		return ""
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	tok, err := vaultkey.FetchAttestationToken(ctx, mgmtURL, encID, encTok)
	if err != nil {
		l.log.Warn("ingress verifier: failed to fetch attestation-server token", zap.Error(err))
		return ""
	}
	// Cache for at most 5 minutes, and never past the token's own expiry:
	// mgmt vends its cached service token, which may have only a minute
	// left, and a verifier that kept it for 5 minutes presented an expired
	// bearer to the attestation server (401) and refused every caller.
	// The deadline is in trusted time (the token's exp is wall time); with no
	// trusted time the token is used once and not cached.
	var exp time.Time
	if now, err := trustedtime.Now(); err == nil {
		exp = now.Add(5 * time.Minute)
	}
	if exp.IsZero() {
		return tok
	}
	if tokExp, ok := bearerExpiry(tok); ok {
		if early := tokExp.Add(-30 * time.Second); early.Before(exp) {
			exp = early
		}
	}
	l.mu.Lock()
	l.ingressAttTok = tok
	l.ingressAttExp = exp
	l.mu.Unlock()
	return tok
}

// AttestationToken returns the bearer token for the given attestation server
// URL, or empty string if none is set.
//
// If a TokenSource is configured (via SetTokenSource), it takes precedence
// over the static attestationTokens map.
func (l *Launcher) AttestationToken(url string) string {
	l.mu.RLock()
	defer l.mu.RUnlock()
	if l.tokenSource != nil {
		if tok := l.tokenSource.Token(url); tok != "" {
			return tok
		}
	}
	return l.attestationTokens[url]
}

// atomicWrite writes data to a file atomically by writing to a temporary
// file in the same directory and renaming.
// atomicWrite writes data to path via a temporary file in the same directory.
//
// The temporary name comes from os.CreateTemp rather than path+".tmp": the
// fixed name was fully predictable and os.WriteFile opens without O_EXCL, so
// anyone able to create files in the target directory could pre-create it as a
// symlink and redirect the write. That matters here because the callers are
// the CA certificate and the CA private key. The precondition is write access
// to the directory, so on a correctly-permissioned host this is hardening.
func atomicWrite(path string, data []byte) error {
	f, err := os.CreateTemp(filepath.Dir(path), "."+filepath.Base(path)+".tmp")
	if err != nil {
		return err
	}
	tmp := f.Name()
	// Best-effort cleanup on every failure path below; a successful Rename
	// makes the Remove a no-op miss, which is harmless.
	defer func() {
		_ = os.Remove(tmp)
	}()
	if err := f.Chmod(0600); err != nil {
		f.Close()
		return err
	}
	if _, err := f.Write(data); err != nil {
		f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

// Load pulls, verifies, and starts a container. Returns the resolved image
// digest. The caller is responsible for authentication.
func (l *Launcher) Load(ctx context.Context, req LoadRequest) ([]byte, error) {
	if err := req.Validate(); err != nil {
		return nil, fmt.Errorf("launcher: invalid load request: %w", err)
	}

	// Cap the CPU limit at the machine: a mis-sized request degrades
	// gracefully instead of bricking the deploy (the CFS quota cannot
	// exceed the cores that exist anyway).
	if req.Resources != nil && req.Resources.VCPUs > runtime.NumCPU() {
		l.log.Warn("requested vCPUs exceed the machine; capping",
			zap.String("container", req.Name),
			zap.Int("requested", req.Resources.VCPUs),
			zap.Int("machine", runtime.NumCPU()))
		req.Resources.VCPUs = runtime.NumCPU()
	}

	// A digest-pinned disk:// ref whose image disk is gone fails here, and
	// the platform redeploys the version it wants (see RequireDiskPresent).
	if err := container.RequireDiskPresent(req.Image); err != nil {
		return nil, fmt.Errorf("launcher: %w", err)
	}

	// The owner's signed policy wins over the control plane's copy of it.
	l.applySignedPolicy(&req)

	spec := req.toContainerSpec()

	// The network confinement the app will run under, planned before any
	// vault call: every vault leg of this load carries it (OID 5.3), so a key
	// profile that requires it can be met, and the container manager refuses
	// the start if the rules installed read back to anything else.
	egressPlan, err := plannedEgressFact(req)
	if err != nil {
		return nil, fmt.Errorf("launcher: %s: %w", req.Name, err)
	}

	// Use the hostname from the deploy request for the Caddy route
	// and extension files (e.g. "myapp.apps.privasys.org").
	if req.Hostname != "" {
		spec.Hostname = req.Hostname
	}
	// One concrete name under the app domain, never a platform name: the
	// manager's name carries the platform's extensions, and a pattern would
	// become a Caddy host matcher ahead of other apps' routes. Who holds the
	// name is checked under l.mu below (hostnames.go).
	if err := l.ValidateLoadHostname(spec.Hostname); err != nil {
		return nil, fmt.Errorf("launcher: %s: %w", req.Name, err)
	}

	// Under l.mu: the checks against the containers loaded and the loads on
	// their way, a reservation of the name, hostname and port, and the image
	// prune. The image download that follows runs WITHOUT l.mu, because every
	// app call that reads launcher state waits on it: a stalled pull under it
	// would stop every app on the host answering.
	l.mu.Lock()
	if err := l.reserveLoadLocked(req.Name, loadReservation{image: req.Image, hostname: spec.Hostname, port: req.Port}); err != nil {
		l.mu.Unlock()
		return nil, err
	}
	defer l.releaseLoad(req.Name)

	// Reclaim disk BEFORE pulling: the containerd image store lives on the
	// small persistent /data PD, images from every previously-deployed app
	// version accumulate with no host to prune from, and a full store hangs
	// the pull at "pulling" forever. Keep the
	// image about to be pulled, every currently-loaded container's image, the
	// image of every load on its way (reserved), AND every image in the
	// manager's registry (`desiredImages`) — the last is essential because
	// replay loads apps CONCURRENTLY, so pruning on only the specs loaded so
	// far would evict a sibling app's cached image mid-replay and, on a full
	// disk, that re-pull never completes. Best-effort — a running image
	// refuses delete and is skipped. It runs under l.mu, so a load that
	// reserves after it cannot lose its image to it.
	keep := map[string]bool{req.Image: true}
	for _, s := range l.specs {
		keep[s.Image] = true
	}
	for _, r := range l.reserved {
		keep[r.image] = true
	}
	if l.desiredImages != nil {
		for _, img := range l.desiredImages() {
			keep[img] = true
		}
	}
	if n, perr := l.mgr.PruneImages(ctx, keep); perr != nil {
		l.log.Warn("image prune before pull failed (continuing)", zap.Error(perr))
	} else if n > 0 {
		l.log.Info("pruned unused images before pull", zap.Int("removed", n))
	}
	l.mu.Unlock()

	// For a private image, export the pull credential from the owner's vault
	// FIRST (the requested digest is known from the pinned ref, so we can stamp
	// this TEE's vault identity before the pull). The credential is reconstructed
	// in-TEE and used only to authenticate the pull; the host and the platform
	// never see it.
	var regAuth *container.RegistryAuth
	if req.RegistrySecretHandle != "" {
		reqDigest, derr := pinnedDigestBytes(req.Image)
		if derr != nil {
			return nil, fmt.Errorf("launcher: %w", derr)
		}
		vctx, vcancel := context.WithTimeout(ctx, vaultCallTimeout)
		credBytes, err := vaultkey.Export(vctx, l.log, vaultkey.Config{
			Endpoints:                req.VaultEndpoints,
			MrenclaveHex:             req.VaultMrenclave,
			AttestationServerURL:     req.VaultAttestationServer,
			PinnedAttestationServers: l.pinnedVaultServers(),
			MgmtURL:                  l.cfg.MgmtURL,
			EnclaveID:                l.cfg.EnclaveID,
			EnclaveToken:             l.cfg.EnclaveToken,
			EgressFact:               egressPlan,
		}, req.RegistrySecretHandle, reqDigest, oids.IDBytes(req.AppId))
		vcancel()
		if err != nil {
			return nil, fmt.Errorf("launcher: registry credential: %w", err)
		}
		regAuth, err = parseRegistryAuth(credBytes)
		if err != nil {
			return nil, fmt.Errorf("launcher: registry credential: %w", err)
		}
		l.log.Info("private image: pull credential fetched from vault",
			zap.String("name", req.Name), zap.String("handle", req.RegistrySecretHandle))
	}

	// Pull image (without l.mu; it ends by itself if it stalls).
	l.log.Info("pulling image",
		zap.String("name", req.Name),
		zap.String("image", req.Image),
		zap.String("hostname", spec.Hostname),
	)
	img, digest, err := l.mgr.Pull(ctx, spec, regAuth)
	if err != nil {
		return nil, err
	}

	// Verify digest pin.
	if err := verifyPinnedDigest(req.Image, digest); err != nil {
		return nil, fmt.Errorf("launcher: %w", err)
	}
	l.log.Info("image verified",
		zap.String("name", req.Name),
		zap.String("digest", hex.EncodeToString(digest)),
	)

	// Per-endpoint API fees (x-privasys.price): read the app's MCP manifest
	// from the image's org.privasys.manifest label. The label is inside the
	// digest-pinned image config we just verified, so the enforced price set
	// is measured — changing a price changes the attested image digest, the
	// container counterpart of a wasm price moving configuration_hash. A
	// missing or unparsable label prices nothing (unpriced is safe,
	// mis-priced is not).
	var priceTable apifees.Table
	// The marketplace namespace this app attests for, from the same measured
	// label. Only an app that declares one may consume a disclosure voucher,
	// so that an ordinary app cannot spend an attester's.
	var attributeProvider string
	// The guarded routes: each tool's x-privasys.auth, from the same label.
	// An annotation that does not parse refuses the load.
	var routeAuth []routeauth.RouteAuth
	// What the app serves in the clear (surfaces): from the same measured
	// label, plus the older static-prefixes label as an alias. A malformed
	// declaration refuses the load (the developer must see it), and so does
	// one that would put a priced or the configure route in the clear.
	var surf *surfaces.Surfaces
	labels, lerr := l.mgr.ImageLabels(ctx, img)
	if lerr != nil {
		l.log.Warn("image labels unreadable; app runs unpriced and fully sealed",
			zap.String("name", req.Name), zap.Error(lerr))
	} else {
		parsed, serr := surfaces.Parse(labels[appmanifest.Label])
		if serr != nil {
			return nil, fmt.Errorf("launcher: %s: %w", req.Name, serr)
		}
		surf = surfaces.AddLegacyStatic(parsed, labels[surfaces.StaticLabel])
	}
	// The maintenance page its direct names show at the next unload: the
	// image's own file (measured), or the default with the owner's notice.
	var labelPage []byte
	if p := strings.TrimSpace(labels[MaintenancePageLabel]); lerr == nil && p != "" {
		b, perr := l.mgr.ReadImageFile(ctx, img, p, maxMaintenancePage)
		if perr != nil {
			l.log.Warn("maintenance page not read from the image; the default page is used",
				zap.String("name", req.Name), zap.Error(perr))
		} else if _, ok := labelMaintenancePage(b); !ok {
			l.log.Warn("maintenance page in the image refused (empty, over 64 KiB, or not UTF-8); the default page is used",
				zap.String("name", req.Name))
		} else {
			labelPage = b
		}
	}
	l.setMaintenancePage(req.Name, labelPage, req.MaintenanceMessage)
	// Usage insights: the block in the measured manifest label (insights.go).
	var appIns *appInsights
	if lerr == nil {
		b, v, ierr := insightsBlockFromLabel(labels[appmanifest.Label])
		if ierr != nil {
			return nil, fmt.Errorf("launcher: %s: %w", req.Name, ierr)
		}
		if b != nil {
			if insightsVolumeOK(req) {
				appIns = &appInsights{block: b, vocab: v}
			} else {
				l.log.Warn("insights declared but the app has no vault-backed volume: insights off", zap.String("name", req.Name))
			}
		}
	}
	if raw := labels[appmanifest.Label]; lerr == nil && raw != "" {
		ra, aerr := routeauth.Parse(raw)
		if aerr != nil {
			return nil, fmt.Errorf("launcher: %s: %w", req.Name, aerr)
		}
		routeAuth = ra
		if ns := appmanifest.AttributeProvider(raw); ns != "" {
			attributeProvider = ns
			l.log.Info("attribute provider declared",
				zap.String("name", req.Name), zap.String("namespace", ns))
		}
		tbl, perr := apifees.ParseManifest(raw)
		if perr != nil {
			l.log.Warn("org.privasys.manifest label unparsable; app runs unpriced",
				zap.String("name", req.Name), zap.Error(perr))
		} else if len(tbl) > 0 {
			priceTable = tbl
			for path, pt := range tbl {
				l.log.Info("priced endpoint armed",
					zap.String("name", req.Name),
					zap.String("path", path),
					zap.String("tool", pt.Tool),
					zap.Uint64("credits", pt.Rule.Credits))
			}
		}
	}
	if !surf.Empty() {
		priced := make([]string, 0, len(priceTable))
		for path := range priceTable {
			priced = append(priced, path)
		}
		if err := surf.CheckPriced(priced); err != nil {
			return nil, fmt.Errorf("launcher: %s: %w", req.Name, err)
		}
		if req.ConfigAPI != nil {
			if err := surf.CheckConfigAPI(req.ConfigAPI.Method, req.ConfigAPI.Path); err != nil {
				return nil, fmt.Errorf("launcher: %s: %w", req.Name, err)
			}
		}
		// A guarded route served in the clear could never be checked: the
		// clear leg is anonymous and strips the bearer.
		if err := routeauth.CheckSurfaces(routeAuth, surf); err != nil {
			return nil, fmt.Errorf("launcher: %s: %w", req.Name, err)
		}
	}

	// The volume key, from the vaults, before l.mu (resolveVolumeKey says why).
	vk, err := l.resolveVolumeKey(ctx, req, digest, egressPlan)
	if err != nil {
		return nil, err
	}
	// This app's session-relay identity key (enc_pub), installed under its
	// Host, also before l.mu: another vault round-trip. It reuses the app's
	// vault addressing and attested identity, and is best-effort (a failure
	// keeps the host's ephemeral key, enc-pub-plan.md, Sc 2). Installing it
	// before the route exists is harmless: the Host serves nothing until
	// the route is added under l.mu below.
	// A load that fails after installing it takes it away again: the
	// hostname claim is released with the failed load, and the next app to
	// claim the Host must not serve with this one's key.
	srInstalled, loaded := false, false
	// An insights store opened by a load that then fails is closed again.
	defer func() {
		if !loaded && appIns != nil {
			appIns.close()
		}
	}()
	if l.caddyClient != nil && spec.Hostname != "" && !req.Internal {
		srInstalled = l.resolveSessionRelayKey(ctx, req, spec.Hostname, digest, egressPlan)
	}
	defer func() {
		if srInstalled && !loaded {
			l.forgetSessionRelayKey(spec.Hostname)
		}
	}()

	// The rest changes launcher state, so it runs under l.mu again. A stop
	// that came while the image was downloading ends the load here (the
	// unload handler cancels ctx before it takes l.mu, so it cannot slip in
	// between this check and the state recorded below).
	l.mu.Lock()
	defer l.mu.Unlock()
	if ctx.Err() != nil {
		return nil, fmt.Errorf("launcher: %s: %w", req.Name, context.Cause(ctx))
	}

	// Provision per-container encrypted volume if requested. With a
	// KeyHandle the DEK comes from (or, on first boot, is filled into)
	// the vault constellation, so the volume survives host reboots and
	// enclave upgrades without the platform ever seeing the key. Without
	// one, a throwaway in-enclave DEK is generated (volume dies with the
	// VM).
	var volEncryption string
	// keyExportableCfg is set when the volume key came from the vaults: OID
	// 6.2 is then read for it once the load is recorded, off the lock.
	var keyExportableCfg *vaultkey.Config
	var sovereignBranch []byte
	var holderBranch, holderWrap []byte
	var directBranch []byte
	var keyCheck []byte
	if req.Storage != "" {
		if l.volMgr == nil {
			return nil, fmt.Errorf("launcher: encrypted storage requested but no 'containers' VG available")
		}
		// The key was resolved before l.mu was taken (resolveVolumeKey).
		volumeKey, volOrigin, volReconstructed := vk.key, vk.origin, vk.reconstructed
		keyExportableCfg = vk.exportableCfg
		sovereignBranch, holderBranch, directBranch, keyCheck = vk.sovereign, vk.holder, vk.direct, vk.check
		// A restore creates the volume afresh with the app's existing key: the
		// data the key implies is about to come from the backup, not the disk.
		// So does a first deploy on an owner-created key (NewVolume).
		vi, err := l.volMgr.Create(req.Name, req.Storage, volumeKey, volReconstructed && req.Restore == nil && !req.NewVolume, volumeKey == "" || vk.proven)
		if err != nil {
			return nil, fmt.Errorf("launcher: failed to create encrypted volume: %w", err)
		}
		// Before anything else can fail: a volume that was given an empty
		// filesystem says so in the status, whatever becomes of this load.
		l.noteVolumeFormatted(req.Name, vi.FormattedAt)
		if req.Restore != nil {
			if err := l.restoreVolume(ctx, req, volumeKey, vi.MountPath); err != nil {
				// The volume was created for this restore and holds nothing
				// else: remove it, so a retry starts from an absent volume.
				if rerr := l.volMgr.Remove(req.Name); rerr != nil {
					l.log.Error("restore failed and its fresh volume could not be removed",
						zap.String("container", req.Name), zap.Error(rerr))
				}
				return nil, err
			}
		}
		// The runtime's directory on the volume, for every app with one: the
		// container masks it (container.MaskedDataStore), and the mask covers
		// only a directory that exists, so it is made (or set right) first.
		var moved []string
		if err := volumeRootMutable(vi.MountPath, func() error {
			var perr error
			moved, perr = insightsPrepareDir(vi.MountPath)
			return perr
		}); err != nil {
			return nil, fmt.Errorf("launcher: %s: the runtime directory on the volume: %w", req.Name, err)
		} else {
			for _, m := range moved {
				l.log.Warn("runtime directory on the volume moved aside", zap.String("container", req.Name), zap.String("why", m))
			}
		}
		// The insights store, on the volume just opened, for lists the
		// manifest names; lists from the configuration wait for it (§3).
		if appIns != nil && appIns.vocab != nil {
			if err := l.openInsightsStore(req.Name, vi.MountPath, appIns); err != nil {
				return nil, err
			}
		}
		volEncryption = vi.KeyOrigin
		if volOrigin != "" {
			// Attested key origin (OID 3.4): vault-backed, named handle.
			volEncryption = volOrigin
		}
		// Auto-inject the volume mount: /run/containers/<name>:/data
		spec.Volumes = append(spec.Volumes, vi.MountPath+":/data")
		// Holder folders (holderfolders.go): the layout an app_storage
		// declaration needs, or a failed load.
		if holderWrap, err = l.enableHolderFolders(req.Name, req.ResourceDecls, holderBranch, hex.EncodeToString(oids.IDBytes(req.AppId))); err != nil {
			return nil, err
		}
	}

	// Start container. Inject runtime env vars (vault token, manager
	// callback identity) into a copy of the spec — these are NOT stored
	// in l.specs and therefore NOT included in the attestation Merkle
	// tree.
	runtimeSpec := spec
	runtimeEnv := req.runtimeEnv()

	// Mint a per-container manager-callback token. Containers share
	// the host network namespace and reach the manager at
	// 127.0.0.1:9443; the token + name pair lets the manager bind
	// self-targeted calls (POST /api/v1/containers/{name}/...) to
	// the calling container's identity. The token is a runtime secret
	// (NOT in the attested spec).
	containerToken, err := mintContainerToken()
	if err != nil {
		// Never remove a vault-keyed (persistent) volume on cleanup — see below.
		if req.Storage != "" && l.volMgr != nil && req.KeyHandle == "" {
			_ = l.volMgr.Remove(req.Name)
		}
		return nil, fmt.Errorf("launcher: mint container token: %w", err)
	}
	if runtimeEnv == nil {
		runtimeEnv = make(map[string]string)
	}
	runtimeEnv["PRIVASYS_CONTAINER_NAME"] = req.Name
	runtimeEnv["PRIVASYS_CONTAINER_TOKEN"] = containerToken
	// Manager callback URL. Under the per-container netns model (#45) the
	// container can no longer reach the manager at 127.0.0.1:9443 (that is now
	// its OWN private loopback); it reaches it at the bridge gateway. The SDK
	// reads PRIVASYS_MANAGER_URL and MUST be rebuilt into app images before this
	// runtime ships — an image with the old hard-coded 127.0.0.1:9443 fallback
	// will not reach the manager once it is in its own netns.
	runtimeEnv["PRIVASYS_MANAGER_URL"] = network.ManagerURL()
	// The platform-assigned app id (apps.id). Apps that authenticate to the vault
	// as themselves use it to ask the platform to delegate key ops to their TEE.
	if req.AppId != "" {
		runtimeEnv["PRIVASYS_APP_ID"] = req.AppId
	}
	l.stampPlatformEnv(runtimeEnv)
	// The verified image digest (hex SHA-256) — the same value attested at
	// OID 3.2. Lets an app stamp its own measurement into artifacts it signs
	// (e.g. the identity verifier's IVR) without a self-attestation
	// round-trip; clients can cross-check it against the RA-TLS leaf.
	runtimeEnv["PRIVASYS_IMAGE_DIGEST"] = hex.EncodeToString(digest)

	// PaaS port contract (12-factor): the management-service allocates a
	// unique port per app and routes Caddy -> localhost:req.Port. With host
	// networking the listen port IS the host port, so the app must bind the
	// port we hand it. Inject it as $PORT (platform value wins over any
	// app-declared PORT). Apps listen on os.Getenv("PORT"); see the
	// container build contract.
	if req.Port > 0 {
		runtimeEnv["PORT"] = fmt.Sprintf("%d", req.Port)
	}

	// Synthesise puller env vars when the manager itself knows where to
	// fetch tool specs from. Containers that don't care will ignore
	// these; confidential-ai picks them up via envOr("TOOL_SPEC_URL",...)
	// and starts polling the tool spec. Before registration (no control
	// plane, id or credential yet) nothing is injected and the puller stays
	// idle.
	//
	// The puller asks the manager, never the control plane: TOOL_SPEC_TOKEN is
	// the container's own token, which the manager checks before it fetches
	// the spec with the enclave credential (toolspec.go). That credential is
	// fleet-wide and gates every workload's management endpoints, and a
	// container can read its own environment, so it never enters one.
	if l.cfg.MgmtURL != "" && l.cfg.EnclaveID != "" && l.cfg.EnclaveToken != "" {
		runtimeEnv["TOOL_SPEC_URL"] = network.ManagerURL() +
			"/api/v1/containers/" + url.PathEscape(req.Name) + "/tool-spec"
		runtimeEnv["TOOL_SPEC_TOKEN"] = containerToken
		runtimeEnv["TOOL_SPEC_INTERVAL"] = "30s"
	}

	// LOAD_TOKEN is no longer injected. It was an instance-wide static
	// credential gating /v1/models/{load,unload}, so one container's copy
	// opened another's model endpoints. It could not simply be withheld,
	// because confidential-ai served those endpoints with NO authentication
	// when both it and the OIDC verifier were absent — withholding the token
	// opened the endpoint rather than closing it.
	//
	// That inversion is fixed at the source: confidential-ai now requires a
	// platform bearer carrying the app's owner/admin role and refuses when it
	// has no verifier, with no static fallback. Nothing reads this variable
	// any more.
	//
	// ORDER MATTERS on rollout: ship the confidential-ai build that drops the
	// break-glass BEFORE a runtime that stops injecting, so no window exists
	// where an old binary sees neither a token nor a verifier.

	if len(runtimeEnv) > 0 {
		runtimeSpec.Env = make(map[string]string, len(runtimeEnv))
		for k, v := range runtimeEnv {
			runtimeSpec.Env[k] = v
		}
	}
	mc, err := l.mgr.Create(ctx, runtimeSpec, img, egressPlan)
	if err != nil {
		// Refused over its confinement: the volume key was released for rules
		// that are not in place, so nothing of it stays in reach: the volume
		// is closed and the branches derived from the key are zeroed.
		if l.refusedOverConfinement(req, err) {
			l.closeRefusedVolume(req.Name, appIns, sovereignBranch, holderBranch, directBranch, keyCheck)
			appIns = nil
		}
		// Clean up the volume if container creation fails — but NEVER for a
		// vault-keyed volume. It holds customer data, is encrypted at rest,
		// and reattaches on the next load; lvremove'ing it here on a
		// transient failure (e.g. a stale containerd container) would destroy
		// that data. Ephemeral (no-handle) volumes are safe to remove.
		if req.Storage != "" && l.volMgr != nil && req.KeyHandle == "" {
			_ = l.volMgr.Remove(req.Name)
		}
		return nil, err
	}
	mc.ImageDigest = digest

	// Start health checks.
	// Use a background context: the request ctx is cancelled when the
	// HTTP handler returns, which would terminate the goroutine before
	// the first interval tick and leave the container stuck in "running"
	// state forever.
	//
	// The readiness-timeout callback fully unloads a container that never
	// becomes healthy (frees its host port, drops its Caddy route + registry
	// entry), so an app that ignores $PORT can't linger and collide.
	name := req.Name
	l.mgr.StartHealthChecks(context.Background(), mc, func() {
		if err := l.Unload(context.Background(), name); err != nil {
			l.log.Warn("readiness-timeout unload failed",
				zap.String("name", name), zap.Error(err))
		}
	})

	// Record state.
	l.specs[req.Name] = spec
	// The policy stamp comes from the accepted policy itself, so a restart or
	// a redeploy advertises what the app enforces without any re-delivery.
	l.restorePolicyStampLocked(req.Name, oids.IDBytes(req.AppId))
	l.pulledImages[req.Name] = img
	l.imageDigests[req.Name] = digest
	l.egressPlans[req.Name] = egressPlan
	if appID := oids.IDBytes(req.AppId); appID != nil {
		l.appIDs[req.Name] = appID
	}
	if len(req.ResourceDecls) > 0 {
		l.resourceDecls[req.Name] = req.ResourceDecls
	} else {
		delete(l.resourceDecls, req.Name) // idempotent reload with the block removed
	}
	if volEncryption != "" {
		l.volumeEncryption[req.Name] = volEncryption
	}
	if keyExportableCfg != nil {
		l.refreshKeyExportable(req.Name, *keyExportableCfg, req.KeyHandle, digest, oids.IDBytes(req.AppId))
	} else {
		delete(l.keyExportable, req.Name)
		delete(l.exportablePending, req.Name)
	}
	// A vault-keyed volume persists across unload/upgrade (see Unload).
	if req.KeyHandle != "" {
		l.persistentVolume[req.Name] = true
		// Its backup schedule, if the owner set one (backup.go).
		l.armBackupSchedule(req, req.Backup)
	}
	if sovereignBranch != nil {
		l.sovereignBranches[req.Name] = sovereignBranch
	}
	if holderWrap != nil {
		l.holderWrapKeys[req.Name] = holderWrap
	}
	if keyCheck != nil {
		l.volumeKeyChecks[req.Name] = keyCheck
	} else {
		delete(l.volumeKeyChecks, req.Name)
	}
	if directBranch != nil {
		l.directBranches[req.Name] = directBranch
	}
	if fact := storageFact(req.Storage != "", declaresAppStorage(req.ResourceDecls)); fact != "" {
		l.storageFacts[req.Name] = fact
	}
	if mc.EgressFact != "" {
		l.egressFacts[req.Name] = mc.EgressFact
	} else {
		delete(l.egressFacts, req.Name)
	}
	l.loadSeq++
	if l.instances == nil {
		l.instances = make(map[string]uint64)
	}
	l.instances[req.Name] = l.loadSeq
	if old := l.insightsApps[req.Name]; old != nil && old != appIns {
		old.close()
	}
	if appIns != nil {
		l.insightsApps[req.Name] = appIns
	} else {
		delete(l.insightsApps, req.Name)
	}
	l.freezeMu.Lock()
	if req.ConfigAPI != nil {
		l.configAPI[req.Name] = req.ConfigAPI
		l.configured[req.Name] = false
	} else {
		l.configured[req.Name] = true
	}
	l.configOwners[req.Name] = req.Owners
	if len(priceTable) > 0 {
		l.prices[req.Name] = priceTable
	} else {
		delete(l.prices, req.Name) // idempotent reload with prices removed
	}
	if attributeProvider != "" {
		l.attributeProviders[req.Name] = attributeProvider
	} else {
		delete(l.attributeProviders, req.Name)
	}
	if len(routeAuth) > 0 {
		l.routeAuth[req.Name] = routeAuth
	} else {
		delete(l.routeAuth, req.Name)
	}
	if !surf.Empty() {
		l.surfaces[req.Name] = surf
	} else {
		delete(l.surfaces, req.Name)
	}
	l.freezeMu.Unlock()
	l.failMu.Lock()
	l.noteLoadedLocked(req.Name, LoadIDFrom(ctx))
	l.failMu.Unlock()
	l.containerTokens[req.Name] = containerToken

	// Recompute attestation.
	l.recomputeAttestation()

	// Write OID extensions and register Caddy route.
	if l.caddyClient != nil {
		// Update the platform extensions (reflects new container set).
		if err := l.writePlatformExtensions(); err != nil {
			l.log.Warn("failed to update platform extensions", zap.Error(err))
		}

		// Write per-container extensions and add Caddy route if hostname is set.
		if spec.Hostname != "" && !req.Internal {
			if err := l.writeContainerExtensions(req.Name, spec.Hostname, req.Port); err != nil {
				l.log.Warn("failed to write container extensions",
					zap.String("name", req.Name), zap.Error(err))
			}
			// The container now lives in its own netns on a private bridge IP
			//, so the manager reverse-proxies to
			// <container-ip>:<port> instead of localhost:<port>.
			containerUpstream := fmt.Sprintf("%s:%d", network.ContainerIP(req.Port), req.Port)
			// Route external TLS-terminated traffic to the manager so the
			// session-relay middleware can intercept sealed-CBOR requests
			// before they reach the container. Falls back to the container
			// upstream when no app-host router is wired (legacy path).
			caddyUpstream := containerUpstream
			if l.appHostRouter != nil {
				mgmtPort := l.cfg.ManagementPort
				if mgmtPort == "" {
					mgmtPort = "9443"
				}
				// The manager now binds on the bridge gateway (not localhost),
				// so Caddy (host netns) reaches it at <gateway>:<mgmtPort>.
				caddyUpstream = network.GatewayIP + ":" + mgmtPort
				l.appHostRouter.RegisterAppHost(spec.Hostname, containerUpstream)
				// This app's session-relay identity key was resolved and
				// installed under its Host before l.mu was taken (Load,
				// before the lock).
				// Arm the per-app workload-digest wake (Sc 1): a voucher whose
				// field-4 digest no longer matches this app's measurement is
				// rejected, so an app code/config change re-prompts the user.
				l.armSessionRelayWorkloadDigest(req.Name, spec.Hostname)
				// Arm the declared surfaces (static shell + public routes) the
				// manager serves in the clear on the gateway-terminated leg.
				l.armSurfaces(spec.Hostname, surf)
			}
			// Ingress mutual RA-TLS is enabled for this app when it declares an
			// allowed-caller set (manager-owned, never self-declared by the app).
			mutualAuth := spec.IngressAllowedCallers != nil && len(spec.IngressAllowedCallers.Entries) > 0
			// A maintenance window from this container's last unload ends
			// here: its markers and maintenance route go before the real
			// route takes the hostname, and the direct names are applied
			// again below.
			l.closeMaintenance(req.Name, nil)
			if err := l.caddyClient.AddRoute(spec.Hostname, caddyUpstream, mutualAuth); err != nil {
				l.log.Warn("failed to add Caddy route",
					zap.String("hostname", spec.Hostname), zap.Error(err))
			}
			// The owner-approved direct domains, once this load has finished
			// (the launcher lock is held here).
			if l.direct != nil {
				go l.applyApprovedDomains(req.Name)
			}
			if mutualAuth {
				// Register the per-host allowed-caller policy so the manager can
				// verify the attested caller identity on every request to this app.
				l.appHostRouter.RegisterIngressPolicy(spec.Hostname, ingressPolicyOf(spec))
			}
		}
	}

	platformRoot := l.platformTree.Root()
	l.log.Info("container loaded",
		zap.String("name", req.Name),
		zap.String("image", req.Image),
		zap.String("digest", hex.EncodeToString(digest)),
		zap.String("platform_merkle_root", hex.EncodeToString(platformRoot[:])),
		zap.Int("total_containers", len(l.specs)),
	)

	loaded = true
	return digest, nil
}

// ErrNotLoaded reports that no live spec exists for the named container.
// Callers distinguish it because it is not always a failure: a container whose
// load never completed leaves a PERSISTED registry entry with no live spec, and
// the only way to stop it replaying on every boot is to purge that entry — see
// the unload handler.
var ErrNotLoaded = errors.New("container not loaded")

// Unload stops and removes a container, then recomputes attestation.
func (l *Launcher) Unload(ctx context.Context, name string) error {
	return l.unload(ctx, name, false)
}

// unload stops a container. keepOpen leaves a vault-keyed volume open
// (unmounted) instead of closing it (keepvolume.go).
func (l *Launcher) unload(ctx context.Context, name string, keepOpen bool) error {
	// directMu before l.mu, as SetDirectDomains takes them: an unload's
	// direct names are not claimed by another app while they are removed.
	l.directMu.Lock()
	defer l.directMu.Unlock()
	l.mu.Lock()
	defer l.mu.Unlock()

	if _, exists := l.specs[name]; !exists {
		return fmt.Errorf("launcher: container %q: %w", name, ErrNotLoaded)
	}

	// Remove Caddy route and extensions before cleaning state.
	removedSpec := l.specs[name]

	// Stop the container.
	if err := l.mgr.Stop(ctx, name); err != nil {
		return err
	}

	// Tear down per-container encrypted volume if one was provisioned —
	// but NEVER for a vault-keyed (persistent) volume. Those hold customer
	// data, are LUKS-encrypted at rest, and have their DEK in the vault (not
	// on this box), so they must survive unload/upgrade and be reattached on
	// the next load. lvremove'ing one here would destroy customer data on
	// every stop/redeploy. The container manager has already closed the
	// dm-crypt mapping via Stop; leaving the encrypted LV in place is safe.
	if l.volumeEncryption[name] != "" && l.volMgr != nil {
		if l.persistentVolume[name] {
			if keepOpen {
				_ = l.volMgr.Release(name)
			} else {
				l.log.Info("preserving vault-keyed volume across unload (data persists)",
					zap.String("container", name))
				if err := l.volMgr.Close(name); err != nil {
					l.log.Warn("failed to close persistent volume mapping",
						zap.String("container", name), zap.Error(err))
				}
			}
		} else if err := l.volMgr.Remove(name); err != nil {
			l.log.Warn("failed to remove encrypted volume (data may leak)",
				zap.String("container", name), zap.Error(err))
		}
	}

	// Capture the image before clearing state so we can reclaim its disk once
	// it is no longer referenced (unload = delete intent; this also frees the
	// previous version's image on every upgrade).
	unloadedImg := l.pulledImages[name]

	// Clean up state.
	delete(l.specs, name)
	delete(l.pulledImages, name)
	delete(l.imageDigests, name)
	delete(l.appIDs, name)
	delete(l.containerTrees, name)
	delete(l.volumeEncryption, name)
	delete(l.persistentVolume, name)
	l.disarmBackupSchedule(name)
	delete(l.oidExts, name)
	// A removed app never advertises a policy it no longer enforces.
	delete(l.appPolicy, name)
	delete(l.sovereignBranches, name)
	delete(l.volumeKeyChecks, name)
	delete(l.holderWrapKeys, name)
	delete(l.holderNextWrapKeys, name)
	delete(l.storageFacts, name)
	delete(l.egressFacts, name)
	delete(l.egressPlans, name)
	delete(l.instances, name)
	l.insightsApps[name].close()
	delete(l.insightsApps, name)
	delete(l.keyExportable, name)
	delete(l.exportablePending, name)
	l.freezeMu.Lock()
	delete(l.configAPI, name)
	delete(l.configured, name)
	delete(l.configOwners, name)
	delete(l.prices, name)
	l.freezeMu.Unlock()
	l.clearFailure(name)
	delete(l.containerTokens, name)
	delete(l.resourceDecls, name)
	// The container's identities, private keys included, go with it: a later
	// container of the same name must never sign or quote with them.
	delete(l.mintedIdentities, name)
	delete(l.keptIdentity, name)

	// Garbage-collect the image if no other loaded container references it.
	// Frees disk on the enclave so old/abandoned images do not accumulate.
	if unloadedImg != nil && l.mgr != nil {
		ref := unloadedImg.Name()
		stillUsed := false
		for _, img := range l.pulledImages {
			if img != nil && img.Name() == ref {
				stillUsed = true
				break
			}
		}
		if !stillUsed {
			if err := l.mgr.RemoveImage(ctx, ref); err != nil {
				l.log.Warn("failed to remove unreferenced image", zap.String("image", ref), zap.Error(err))
			} else {
				l.log.Info("removed unreferenced image after unload", zap.String("container", name), zap.String("image", ref))
			}
		}
	}

	// Recompute attestation.
	l.recomputeAttestation()

	// Update Caddy configuration.
	if l.caddyClient != nil {
		// Update platform extensions (reflects removed container).
		if err := l.writePlatformExtensions(); err != nil {
			l.log.Warn("failed to update platform extensions", zap.Error(err))
		}

		// Remove per-container route and extensions.
		if removedSpec.Hostname != "" && !removedSpec.Internal {
			// Direct names stay served, with a maintenance page, until the
			// next load (maintenance.go); otherwise they go with the route.
			if !l.openMaintenance(name, removedSpec.Hostname) {
				l.removeDirect(name, removedSpec.Hostname)
				if err := l.caddyClient.RemoveRoute(removedSpec.Hostname); err != nil {
					l.log.Warn("failed to remove Caddy route",
						zap.String("hostname", removedSpec.Hostname), zap.Error(err))
				}
			}
			if l.appHostRouter != nil {
				l.appHostRouter.UnregisterAppHost(removedSpec.Hostname)
				// The app goes with its session-relay key: the next app on this
				// Host resolves its own.
				l.forgetSessionRelayKey(removedSpec.Hostname)
			}
			if l.hostOwnerLocked(removedSpec.Hostname) == "" {
				if err := extensions.Remove(l.cfg.ExtensionsDir, removedSpec.Hostname); err != nil {
					l.log.Warn("failed to remove container extensions",
						zap.String("hostname", removedSpec.Hostname), zap.Error(err))
				}
			}
		}
	}

	platformRoot := l.platformTree.Root()
	l.log.Info("container unloaded",
		zap.String("name", name),
		zap.String("platform_merkle_root", hex.EncodeToString(platformRoot[:])),
		zap.Int("total_containers", len(l.specs)),
	)

	return nil
}

// RotatePhase selects which half of an online KEK rotation to run.
type RotatePhase string

const (
	// RotatePhaseAdd adds the new key to a free LUKS keyslot. After it, BOTH
	// the old and new vault DEKs unlock the volume — the caller advances the
	// app's key-handle pointer here, while either still works.
	RotatePhaseAdd RotatePhase = "add"
	// RotatePhaseRetire kills the slot holding the old DEK, after the pointer
	// has been advanced to the new handle.
	RotatePhaseRetire RotatePhase = "retire"
	// RotatePhaseRenew re-creates the CURRENT DEK under the new handle (same
	// value, fresh vault TTL), on the new constellation when one is given. The
	// LUKS slot, the backup repository and the owner's copy of a BYOK key all
	// stay valid; there is nothing to retire (the old handle expires).
	RotatePhaseRenew RotatePhase = "renew"
	// RotatePhaseRenewRetire deletes the previous generation after a renew,
	// with no owner approval. The control plane calls it once it has recorded
	// the new handle, so a lost renew answer never leaves it pointing at a
	// deleted key. Skipped (the old key then expires) unless the app runs on
	// the new handle and every target vault holds it.
	RotatePhaseRenewRetire RotatePhase = "renew-retire"
)

// RotateRequest drives one phase of an online volume-key rotation. The vault
// addressing fields mirror LoadRequest's: deployment plumbing the platform
// re-supplies, untrusted (each vault is verified by attestation at dial time),
// never secret. See the key-rotation design.
type RotateRequest struct {
	Name      string      `json:"name"`
	Phase     RotatePhase `json:"phase"`
	OldHandle string      `json:"old_handle"`
	NewHandle string      `json:"new_handle"`

	// Vault addressing for the OLD handle (the constellation the volume's
	// current DEK lives on).
	VaultEndpoints         []string `json:"vault_endpoints,omitempty"`
	VaultMrenclave         string   `json:"vault_mrenclave,omitempty"`
	VaultAttestationServer string   `json:"vault_attestation_server,omitempty"`
	// Vault addressing for the NEW handle. Empty = same constellation as the old
	// (intra-constellation KEK rotation). Set to a DIFFERENT constellation to
	// migrate the volume key across constellations without re-encrypting data
	// (graceful vault rotation): the add phase reconstructs the old DEK from the
	// old constellation and provisions the new DEK on the new one, so both open
	// the volume across the pointer flip. See the enclave-upgrade plan, OPEN
	// DESIGN — graceful constellation migration.
	NewVaultEndpoints         []string `json:"new_vault_endpoints,omitempty"`
	NewVaultMrenclave         string   `json:"new_vault_mrenclave,omitempty"`
	NewVaultAttestationServer string   `json:"new_vault_attestation_server,omitempty"`

	// NewKeyCreationGrant is the grant the TEE presents to create the NEW
	// generation's key during the "add" phase.
	NewKeyCreationGrant string `json:"new_key_creation_grant,omitempty"`

	AppId string `json:"app_id,omitempty"`

	// BackupTarget, set for an app with backups, makes the add phase also move
	// the backup repository's password from the old key to the new one, so
	// every backup keeps opening with the app's current key.
	BackupTarget *backup.Target `json:"backup_target,omitempty"`

	// Narrow, on the renew phase, asks for the new generation on the grant's
	// narrower policy (the app key export roles roll); see vaultkey.Renew.
	Narrow bool `json:"narrow,omitempty"`

	// Narrowed, when the caller sets it, receives whether the renew phase
	// created the new generation narrowed, and why not when it was asked to.
	// Never read from the wire.
	Narrowed *vaultkey.NarrowResult `json:"-"`
}

// RotateVolumeKey performs one phase of a vault-key (KEK) rotation on a
// running, vault-backed container's encrypted volume. It re-wraps the LUKS2
// master key under a new vault generation; the data on disk never moves and the
// volume stays mounted (online). The two phases bracket the platform's
// key-handle pointer advance so a crash mid-rotation always leaves the volume
// openable (see the key-rotation design):
//
//	add    : reconstruct the OLD DEK + provision the NEW DEK from the
//	         constellation, then luksAddKey the new slot (both keys now open).
//	retire : reconstruct the OLD DEK and luksRemoveKey its slot (new only).
//
// The container must be loaded: rotation needs its live image digest to stamp
// the vault client identity (OID 3.2/3.6) so the constellation authorises this
// measurement to export the DEK.
func (l *Launcher) RotateVolumeKey(ctx context.Context, req RotateRequest) error {
	if l.volMgr == nil {
		return fmt.Errorf("launcher: rotate: no 'containers' VG; volume key rotation unavailable")
	}
	if req.Name == "" {
		return fmt.Errorf("launcher: rotate: name is required")
	}
	if req.OldHandle == "" {
		return fmt.Errorf("launcher: rotate: old_handle is required")
	}
	if (req.Phase == RotatePhaseAdd || req.Phase == RotatePhaseRenew || req.Phase == RotatePhaseRenewRetire) && req.NewHandle == "" {
		return fmt.Errorf("launcher: rotate: new_handle is required for the %s phase", req.Phase)
	}

	// The vault round-trips of a rotation (seconds each, up to
	// vaultCallTimeout) run WITHOUT l.mu: every app's call to the manager
	// reads launcher state under it, and a key move renews every app on the
	// host one after another (2026-12-17: the dev monitor's calls timed out
	// for twenty minutes during a dev vault roll). l.mu is held only to read
	// the app's state and to apply each change, after checking the app is
	// still loaded with the same image. One rotation per app at a time.
	l.mu.Lock()
	if !l.persistentVolume[req.Name] {
		l.mu.Unlock()
		return fmt.Errorf("launcher: rotate: %q is not a loaded vault-backed app", req.Name)
	}
	digest := slices.Clone(l.imageDigests[req.Name])
	// The vault leg carries the confinement this instance was loaded under.
	egressPlan := l.egressPlans[req.Name]
	if len(digest) == 0 {
		l.mu.Unlock()
		return fmt.Errorf("launcher: rotate: no image digest recorded for %q", req.Name)
	}
	if l.rotating[req.Name] {
		l.mu.Unlock()
		return fmt.Errorf("launcher: rotate: a key rotation of %q is already running", req.Name)
	}
	if l.rotating == nil {
		l.rotating = make(map[string]bool)
	}
	l.rotating[req.Name] = true
	runningOn := l.volumeEncryption[req.Name]
	instance := l.instances[req.Name]
	l.mu.Unlock()
	defer func() {
		l.mu.Lock()
		delete(l.rotating, req.Name)
		l.mu.Unlock()
	}()
	// locked runs f under l.mu once the app is still the one this rotation
	// read: loaded, vault-backed, on the same image, and the same load of it
	// (an unload and reload of the same image opened its volume key on its
	// own). Anything else stops the rotation before it changes the volume or
	// the launcher's state.
	locked := func(f func() error) error {
		l.mu.Lock()
		defer l.mu.Unlock()
		if !l.persistentVolume[req.Name] || !bytes.Equal(l.imageDigests[req.Name], digest) || l.instances[req.Name] != instance {
			return fmt.Errorf("launcher: rotate: %q was unloaded or replaced while its key was being rotated; nothing applied", req.Name)
		}
		return f()
	}
	appID := oids.IDBytes(req.AppId)
	mkCfg := func(endpoints []string, mrenclave, attServer string) vaultkey.Config {
		return vaultkey.Config{
			Endpoints:                endpoints,
			MrenclaveHex:             mrenclave,
			AttestationServerURL:     attServer,
			PinnedAttestationServers: l.pinnedVaultServers(),
			MgmtURL:                  l.cfg.MgmtURL,
			EnclaveID:                l.cfg.EnclaveID,
			EnclaveToken:             l.cfg.EnclaveToken,
			EgressFact:               egressPlan,
		}
	}
	oldCfg := mkCfg(req.VaultEndpoints, req.VaultMrenclave, req.VaultAttestationServer)
	// The old key opens this volume: if its shares disagree, the volume tells
	// which key is the right one.
	oldCfg.TestKey = func(k string) error {
		return locked(func() error { return testVolumeKeyFn(l, req.Name, k) })
	}
	// The new handle's constellation: distinct fields when migrating across
	// constellations, else the same set as the old (intra-constellation rotate).
	newEndpoints, newMre, newAtt := req.NewVaultEndpoints, req.NewVaultMrenclave, req.NewVaultAttestationServer
	if len(newEndpoints) == 0 {
		newEndpoints, newMre, newAtt = req.VaultEndpoints, req.VaultMrenclave, req.VaultAttestationServer
	}
	newCfg := mkCfg(newEndpoints, newMre, newAtt)

	// These phases test a key on the header. Short of memory they stop here,
	// with no vault asked and nothing changed, and can be sent again.
	switch req.Phase {
	case RotatePhaseAdd, RotatePhaseRenew, RotatePhaseRetire:
		if err := enoughMemoryFn(); err != nil {
			return fmt.Errorf("launcher: %s: %w; nothing changed", req.Phase, err)
		}
	}

	switch req.Phase {
	case RotatePhaseAdd:
		oldDEK, _, _, err := renewResolveFn(ctx, l.log, oldCfg, req.OldHandle, "", digest, appID)
		if err != nil {
			return fmt.Errorf("launcher: rotate add: reconstruct old key: %w", err)
		}
		// A new value under the key's current policy, read now from the
		// vaults that hold the old key and carried to the new one.
		newDEK, newOrigin, _, err := rotateFn(ctx, l.log, oldCfg, newCfg, req.OldHandle, req.NewHandle, req.NewKeyCreationGrant, digest, appID)
		if err != nil {
			l.recordStale(err)
			return fmt.Errorf("launcher: rotate add: provision new key: %w", err)
		}
		// The new generation may exist already with the old value: made from
		// the same material by its owner, or left by an unfinished renewal.
		if subtle.ConstantTimeCompare([]byte(newDEK), []byte(oldDEK)) == 1 {
			return fmt.Errorf("launcher: rotate add: %s and %s: %w; nothing changed", req.OldHandle, req.NewHandle, vaultkey.ErrSameKeyValue)
		}
		// A renewal onto another group leaves the old generation (same bytes,
		// older rules) there until that group is retired or the key expires:
		// record where, so 6.2 counts it until it is gone. Read from its
		// vaults, so before l.mu; recorded even if the add then stops, which
		// only keeps 6.2 out longer.
		if !sameVaultGroup(oldCfg, newCfg) {
			l.recordMovedPredecessor(ctx, req, oldCfg, digest, appID)
		}
		return locked(func() error {
			// The phase may be sent again: a key that opens the volume already
			// has its slot, and a second one would outlive its removal.
			if err := testVolumeKeyFn(l, req.Name, newDEK); errors.Is(err, volume.ErrKeyOpensNothing) {
				if err := addVolumeKeyFn(l, req.Name, oldDEK, newDEK); err != nil {
					return fmt.Errorf("launcher: rotate add: %w", err)
				}
			} else if err != nil {
				return fmt.Errorf("launcher: rotate add: %w", err)
			}
			// Every vault gave this key back (vaultkey.Rotate): it must also
			// open the volume before anything moves to it.
			if err := testVolumeKeyFn(l, req.Name, newDEK); err != nil {
				return fmt.Errorf("launcher: rotate add: the new key does not open the volume; staying on %s: %w", req.OldHandle, err)
			}
			// The backup repository's password derives from the app key: move it
			// now, while both keys are in hand. On failure the platform does not
			// advance the key pointer, so the volume and the repository both stay
			// on the old key (the new slot is harmless) and the add is retried.
			if req.BackupTarget != nil {
				l.checkBackupDestination(req.Name, l.recordedAppID(req.Name), *req.BackupTarget, backupOpRotateKey)
				oldPw, perr := backup.RepositoryPassword(oldDEK)
				if perr != nil {
					return fmt.Errorf("launcher: rotate add: %w", perr)
				}
				newPw, perr := backup.RepositoryPassword(newDEK)
				if perr != nil {
					return fmt.Errorf("launcher: rotate add: %w", perr)
				}
				if err := l.backupRunner.ChangePassword(ctx, req.Name, oldPw, newPw, *req.BackupTarget); err != nil {
					return fmt.Errorf("launcher: rotate add: backup repository password: %w", err)
				}
			}
			// Holders' keys are wrapped under a key of the app key too: the manager
			// wraps them under the new one before the platform moves to it.
			if err := l.addHolderWrapKey(req.Name, oldDEK, newDEK); err != nil {
				return fmt.Errorf("launcher: rotate add: %w", err)
			}
			// The ACME account of its direct domains is sealed under the new key
			// too, so CAA pins on it survive the rotation.
			if err := l.carryACMEAccount(req.Name, oldDEK, newDEK); err != nil {
				return fmt.Errorf("launcher: rotate add: ACME account: %w", err)
			}
			// The new handle is now a live keyslot; reflect it as the volume's
			// attested key origin (OID 3.4) for the running app.
			l.volumeEncryption[req.Name] = newOrigin
			// OID 6.2 follows the generation the app now runs on.
			l.refreshKeyExportable(req.Name, newCfg, req.NewHandle, digest, appID)
			l.noteKeyMoved(req.Name, req.NewHandle, newEndpoints, newMre, newAtt)
			// Backups now resolve the new handle: they must find the new key.
			l.volumeKeyChecks[req.Name] = volumeKeyCheck(newDEK)
			l.recomputeAttestation()
			if err := l.remintServingExtensions(req.Name); err != nil {
				l.log.Warn("rotate add: rewrite extensions failed", zap.String("name", req.Name), zap.Error(err))
			}
			// The key source is hashed into the voucher digest armed at Load: re-arm
			// it, or every wallet sign-in is refused as workload-changed until a
			// redeploy.
			l.rearmWorkloadDigest(req.Name)
			l.log.Info("volume key rotation: new slot added", zap.String("name", req.Name), zap.String("new_handle", req.NewHandle))
			return nil
		})

	case RotatePhaseRetire:
		// Whether the vaults' answers alone show that this is the old key: see
		// the slot removal below.
		oldProven := false
		oldCfg.OnRead = func(m vaultkey.Margin, _ error) { oldProven, _ = m.Proven() }
		oldDEK, _, _, err := renewResolveFn(ctx, l.log, oldCfg, req.OldHandle, "", digest, appID)
		if err != nil {
			return fmt.Errorf("launcher: rotate retire: reconstruct old key: %w", err)
		}
		current, err := l.currentKeyReadBack(ctx, req.Name, req.OldHandle, digest)
		if err != nil {
			return fmt.Errorf("launcher: rotate retire: the old key stays on the volume: %w", err)
		}
		if subtle.ConstantTimeCompare([]byte(current), []byte(oldDEK)) == 1 {
			return fmt.Errorf("launcher: rotate retire: %s: %w; no slot removed", req.OldHandle, vaultkey.ErrSameKeyValue)
		}
		return locked(func() error {
			// The phase may be sent again: a slot already gone is done. But a
			// key rebuilt from a wrong share opens no slot either, and the old
			// one would still be there: only a proven key shows it is gone.
			err := removeVolumeKeyFn(l, req.Name, oldDEK)
			if errors.Is(err, volume.ErrKeyOpensNothing) {
				if !oldProven {
					return fmt.Errorf("launcher: rotate retire: too few vaults answered to prove the old key %s, so its slot may still be on the volume; try again when every vault answers: %w", req.OldHandle, err)
				}
				l.log.Info("volume key rotation: old slot already gone", zap.String("name", req.Name), zap.String("old_handle", req.OldHandle))
			} else if err != nil {
				return fmt.Errorf("launcher: rotate retire: %w", err)
			}
			l.retireHolderWrapKey(req.Name)
			if err := l.retireACMEAccount(req.Name); err != nil {
				l.log.Warn("rotate retire: ACME account envelope kept", zap.String("name", req.Name), zap.Error(err))
			}
			l.log.Info("volume key rotation: old slot retired", zap.String("name", req.Name), zap.String("old_handle", req.OldHandle))
			return nil
		})

	case RotatePhaseRenew:
		// Moving the key to another constellation must not leave the owner's
		// signed policy pointing at the old one: the next load would refuse it.
		if len(req.NewVaultEndpoints) > 0 {
			if err := l.checkApprovedConstellation(req.AppId, newMre, newEndpoints); err != nil {
				return fmt.Errorf("launcher: renew: %w", err)
			}
		}
		oldHex, _, _, err := renewResolveFn(ctx, l.log, oldCfg, req.OldHandle, "", digest, appID)
		if err != nil {
			return fmt.Errorf("launcher: renew: reconstruct current key: %w", err)
		}
		// The old handle and its vaults come from the request: the key they
		// give must be the one that opens this volume, or the renewal would
		// record vaults that hold some other key as this volume's.
		if err := locked(func() error { return testVolumeKeyFn(l, req.Name, oldHex) }); err != nil {
			return fmt.Errorf("launcher: renew: the key at %s does not open this volume; not renewing it: %w", req.OldHandle, err)
		}
		oldDEK, err := hex.DecodeString(oldHex)
		if err != nil {
			return fmt.Errorf("launcher: renew: %w", err)
		}
		// The next generation keeps the key's policy: copied by the vault in
		// place, read now and carried on a move. A retried renew finds the new
		// handle already created: it must hold the same value, which the
		// comparison below checks either way.
		newHex, newOrigin, narrowed, err := renewFn(ctx, l.log, oldCfg, newCfg, req.OldHandle, req.NewHandle, req.NewKeyCreationGrant, oldDEK, digest, appID, req.Narrow)
		if err != nil {
			l.recordStale(err)
			return fmt.Errorf("launcher: renew: create the new generation: %w", err)
		}
		if req.Narrowed != nil {
			*req.Narrowed = narrowed
		}
		if subtle.ConstantTimeCompare([]byte(newHex), []byte(oldHex)) != 1 {
			return fmt.Errorf("launcher: renew: %s holds a different key than %s; not switching to it", req.NewHandle, req.OldHandle)
		}
		return locked(func() error {
			l.volumeEncryption[req.Name] = newOrigin
			// OID 6.2 follows the generation the app now runs on.
			l.refreshKeyExportable(req.Name, newCfg, req.NewHandle, digest, appID)
			l.noteKeyMoved(req.Name, req.NewHandle, newEndpoints, newMre, newAtt)
			// The key check value is left as it is: a renewal keeps the key, which
			// was tested against the volume's header above.
			l.recomputeAttestation()
			if err := l.remintServingExtensions(req.Name); err != nil {
				l.log.Warn("renew: rewrite extensions failed", zap.String("name", req.Name), zap.Error(err))
			}
			// The key source is hashed into the voucher digest armed at Load: re-arm
			// it, or every wallet sign-in is refused as workload-changed until a
			// redeploy.
			l.rearmWorkloadDigest(req.Name)
			l.log.Info("volume key renewed under a new generation", zap.String("name", req.Name), zap.String("new_handle", req.NewHandle))
			return nil
		})

	case RotatePhaseRenewRetire:
		// The running app must already use the new generation.
		if runningOn != "vault:"+req.NewHandle {
			return fmt.Errorf("%w: %s does not run on %s", vaultkey.ErrNotRetired, req.Name, req.NewHandle)
		}
		if err := vaultkey.RetirePredecessor(ctx, l.log, oldCfg, newCfg, req.OldHandle, req.NewHandle, digest, appID); err != nil {
			return err
		}
		return locked(func() error {
			// The old generation is gone: 6.2 may now say what the new one allows.
			l.refreshKeyExportable(req.Name, newCfg, req.NewHandle, digest, appID)
			l.recomputeAttestation()
			if err := l.remintServingExtensions(req.Name); err != nil {
				l.log.Warn("renew retire: rewrite extensions failed", zap.String("name", req.Name), zap.Error(err))
			}
			return nil
		})

	default:
		return fmt.Errorf("launcher: rotate: unknown phase %q", req.Phase)
	}
}

// recomputeAttestation rebuilds all Merkle trees from current state.
// Must be called with l.mu held.
func (l *Launcher) recomputeAttestation() {
	// Read CA cert if configured.
	var caCertDER []byte
	if l.cfg.CACertPath != "" {
		var err error
		caCertDER, err = os.ReadFile(l.cfg.CACertPath)
		if err != nil {
			l.log.Warn("failed to read CA cert for merkle tree", zap.Error(err))
		}
	}

	// Build the list of containers in current state.
	containers := l.containerList()

	// Platform Merkle tree.
	var leaves []merkle.Leaf

	// CA certificate leaf.
	leaves = append(leaves, merkle.Leaf{
		Name: "platform.ca_cert",
		Data: caCertDER,
	})

	// Attestation servers (sorted, newline-joined canonical form).
	if l.hasAttestationServers {
		sorted := make([]string, len(l.cfg.AttestationServers))
		copy(sorted, l.cfg.AttestationServers)
		sort.Strings(sorted)
		canonical := strings.Join(sorted, "\n")
		leaves = append(leaves, merkle.Leaf{
			Name: "platform.attestation_servers",
			Data: []byte(canonical),
		})
	}

	// Per-container image digests.
	for _, c := range containers {
		digest := l.imageDigests[c.Name]
		leaves = append(leaves, merkle.Leaf{
			Name: fmt.Sprintf("container.%s.image_digest", c.Name),
			Data: digest,
		})
	}

	l.platformTree = merkle.New(leaves)

	// Per-container Merkle trees.
	for _, c := range containers {
		digest := l.imageDigests[c.Name]
		l.containerTrees[c.Name] = c.ContainerMerkleTree(digest)
	}

	// Combined images hash (OID 2.5).
	l.combinedImgHash = manifest.CombinedImagesHash(containers, l.imageDigests)
}

// containerList returns a slice of current container specs.
func (l *Launcher) containerList() []manifest.Container {
	result := make([]manifest.Container, 0, len(l.specs))
	for _, s := range l.specs {
		result = append(result, s)
	}
	return result
}

// ContainerExtensions returns the RA-TLS X.509 extensions for a
// per-container leaf certificate.
func (l *Launcher) ContainerExtensions(containerName string) ([]pkix.Extension, error) {
	l.mu.RLock()
	defer l.mu.RUnlock()

	tree, ok := l.containerTrees[containerName]
	if !ok {
		return nil, fmt.Errorf("launcher: container %q not found", containerName)
	}

	spec, ok := l.specs[containerName]
	if !ok {
		return nil, fmt.Errorf("launcher: container spec %q not found", containerName)
	}

	root := tree.Root()
	digest := l.imageDigests[containerName]
	volEnc := l.volumeEncryption[containerName]

	return append(oids.ContainerExtensions(root, digest, spec.Image, volEnc, l.keyExportable[containerName], l.storageFacts[containerName], l.appIDs[containerName]),
		oids.EgressExtensions(l.egressFacts[containerName])...), nil
}

// TPMEvents returns the application event log for RTMR[3] replay verification.
func (l *Launcher) TPMEvents() []tpm.Event {
	return l.tpmExtender.Events()
}

// VolumeList reports every LV on the containers VG with filesystem usage
// where mounted (first-class volumes: the platform's usage/inventory view).
func (l *Launcher) VolumeList() ([]volume.Usage, error) {
	if l.volMgr == nil {
		return nil, fmt.Errorf("launcher: volumes are not available on this host")
	}
	return l.volMgr.List()
}

// VolumeResize grows a container volume (grow-only; online when attached, LV
// now + inner layers on next attach when detached).
func (l *Launcher) VolumeResize(name, size string) error {
	if l.volMgr == nil {
		return fmt.Errorf("launcher: volumes are not available on this host")
	}
	return l.volMgr.Resize(name, size)
}

// VolumeDelete removes a container volume's LV — the owner's explicit
// deletion (or app delete --with-volume). Refused while the container is
// loaded: unload/stop the app first. The encrypted data is gone with the LV;
// the vault key ages out via the constellation's expiry.
func (l *Launcher) VolumeDelete(name string) error {
	if l.volMgr == nil {
		return fmt.Errorf("launcher: volumes are not available on this host")
	}
	l.mu.RLock()
	_, loaded := l.specs[name]
	l.mu.RUnlock()
	if loaded {
		return fmt.Errorf("launcher: container %q is loaded — unload it before deleting its volume", name)
	}
	if l.backupRunning(name) {
		return fmt.Errorf("launcher: a backup of %q is running — retry once it finishes", name)
	}
	l.log.Warn("deleting container volume on owner request (encrypted data is destroyed)",
		zap.String("container", name))
	return l.volMgr.Remove(name)
}

// StatusReport returns a summary of all containers and their health.
//
// Deliberately does NOT take l.mu: Load holds it across a multi-minute
// image import, and the status endpoint blocking for that long made the
// control plane read the enclave as unreachable. The container list and
// the freeze/failure maps each have their own locks.
func (l *Launcher) StatusReport() []ContainerStatus {
	var containers []*container.ManagedContainer
	if mgr := l.mgr; mgr != nil {
		containers = mgr.List()
	}
	// The image digests each loaded container runs, read before failMu (the
	// lock order is l.mu, then failMu).
	l.mu.RLock()
	digests := make(map[string]string, len(l.imageDigests))
	for name, d := range l.imageDigests {
		if len(d) > 0 {
			digests[name] = "sha256:" + hex.EncodeToString(d)
		}
	}
	l.mu.RUnlock()
	boot := BootID()
	l.freezeMu.RLock()
	defer l.freezeMu.RUnlock()
	l.failMu.Lock()
	defer l.failMu.Unlock()
	seen := make(map[string]bool, len(containers))
	result := make([]ContainerStatus, 0, len(containers))
	for _, mc := range containers {
		seen[mc.Name] = true
		cs := ContainerStatus{
			Name:           mc.Name,
			Image:          mc.Spec.Image,
			Status:         string(mc.GetStatus()),
			Error:          mc.GetFailure(),
			AwaitingConfig: l.configAPI[mc.Name] != nil && !l.configured[mc.Name],
			Surfaces:       l.surfaces[mc.Name],
		}
		cs.BootID, cs.ImageDigest = boot, digests[mc.Name]
		l.markEntryLocked(&cs, mc.Name)
		cs.KeyMargin = l.keyMarginOf(mc.Name)
		progress := mc.GetPullProgress()
		if progress.TotalBytes > 0 {
			cs.PullProgress = &container.PullProgress{
				TotalBytes:      progress.TotalBytes,
				DownloadedBytes: progress.DownloadedBytes,
			}
		}
		result = append(result, cs)
	}
	for name, p := range l.loading {
		if !seen[name] {
			seen[name] = true
			result = append(result, ContainerStatus{
				Name:   name,
				Image:  p.image,
				Status: string(container.StatusPulling),
				BootID: boot,
				LoadID: p.loadID,
			})
		}
	}
	// A failed pull removes the containerd stub, so the container would
	// otherwise vanish from this report and the control plane would loop
	// on blind auto-redeploys. Surface a synthetic failed entry with the
	// recorded reason instead.
	for name, reason := range l.failures {
		if !seen[name] {
			result = append(result, ContainerStatus{
				Name:     name,
				Status:   string(container.StatusFailed),
				Error:    reason,
				BootID:   boot,
				LoadID:   l.failMarks[name].id,
				FailedAt: rfc3339(l.failMarks[name].at),
			})
		}
	}
	return result
}

// ContainerStatus is a JSON-serializable container status summary.
type ContainerStatus struct {
	Name   string `json:"name"`
	Image  string `json:"image"`
	Status string `json:"status"`
	// BootID is this manager start; LoadID the load this entry describes
	// ("<boot_id>-<n>"), with when it loaded (LoadedAt) or failed (FailedAt),
	// RFC 3339 UTC. ImageDigest is the digest the loaded container runs
	// ("sha256:<hex>"). The control plane graduates or fails only the load
	// it sent (loadidentity.go).
	BootID      string `json:"boot_id,omitempty"`
	LoadID      string `json:"load_id,omitempty"`
	LoadedAt    string `json:"loaded_at,omitempty"`
	FailedAt    string `json:"failed_at,omitempty"`
	ImageDigest string `json:"image_digest,omitempty"`
	// VolumeFormattedAt is when this manager start gave the container's volume
	// a new, EMPTY filesystem (RFC 3339 UTC). Absent: it did not, the volume
	// was attached with what it held. Expected on a first deploy and before a
	// restore; at any other time the app has lost its data.
	VolumeFormattedAt string                  `json:"volume_formatted_at,omitempty"`
	PullProgress      *container.PullProgress `json:"pull_progress,omitempty"`
	// Error carries the load-failure reason when Status is "failed" —
	// prod enclaves expose no journal, so this is the operator's only
	// error channel.
	Error string `json:"error,omitempty"`
	// AwaitingConfig is true when the container declares a configure gate and
	// has not yet been configured (the freeze gate returns 503 for all
	// non-configure traffic). Lets the control plane surface a "Frozen" state.
	AwaitingConfig bool `json:"awaiting_config,omitempty"`
	// Surfaces is what the container declared it serves in the CLEAR on the
	// gateway-terminated leg (static shell prefixes and public routes), so the
	// control plane can show a user exactly which routes the gateway reads.
	Surfaces *surfaces.Surfaces `json:"surfaces,omitempty"`
	// KeyMargin is the last margin seen for the volume key (Part 0): how many
	// members gave it, and why a replacing load was refused, if it was.
	KeyMargin *KeyMargin `json:"key_margin,omitempty"`
	// VolumeKey is the volume key generation the manager's replay holds for
	// this container (handle, vault build and endpoints): after a key move
	// the control plane reads the outcome here, even when its own call timed
	// out. Handles are not secret. Set by the manager from its registry.
	VolumeKey *VolumeKeyRef `json:"volume_key,omitempty"`
}

// VolumeKeyRef names where a container's volume key lives.
type VolumeKeyRef struct {
	Handle         string   `json:"handle"`
	VaultMrenclave string   `json:"vault_mrenclave"`
	VaultEndpoints []string `json:"vault_endpoints"`
}

// ---------------------------------------------------------------------------
// RA-TLS extension helpers
// ---------------------------------------------------------------------------

// writePlatformExtensions writes the platform-wide OID extensions to the
// extensions directory for the management API hostname.  These are read by
// Caddy's RA-TLS module when issuing the platform RA-TLS certificate.
//
// Must be called with l.mu held (or at startup before concurrency).
func (l *Launcher) writePlatformExtensions() error {
	if l.cfg.ExtensionsDir == "" || l.cfg.PlatformHostname == "" {
		return nil
	}

	root := l.platformTree.Root()
	var cdHash [32]byte
	copy(cdHash[:], l.containerdHash)

	// Build the extensions list (without the quote - the RA-TLS module adds that).
	exts := []pkix.Extension{
		oids.Extension(oids.ConfigMerkleRoot, root[:]),
		oids.Extension(oids.RuntimeVersionHash, cdHash[:]),
		oids.Extension(oids.CombinedWorkloadsHash, l.combinedImgHash[:]),
	}
	if l.dekOrigin != "" {
		exts = append(exts, oids.Extension(oids.DataEncryptionKeyOrigin, []byte(l.dekOrigin)))
	}
	if l.hasAttestationServers {
		h := l.attestationServersHash
		exts = append(exts, oids.Extension(oids.AttestationServersHash, h[:]))
	}
	if p := l.cfg.ImageProfile; p != "" {
		exts = append(exts, oids.Extension(oids.ImageProfile, []byte(p)))
	}
	// Enclave Instance ID (OID 1.3): the management-service enclave_id this
	// VM registered under, when the platform supplied it.
	if id := oids.IDBytes(l.cfg.EnclaveID); id != nil {
		exts = append(exts, oids.Extension(oids.EnclaveInstanceID, id))
	}

	if err := extensions.Write(l.cfg.ExtensionsDir, l.cfg.PlatformHostname, exts, ""); err != nil {
		return err
	}
	// The same set under the manager's own name, as the control plane names
	// it: clients reach the management API there (through the gateway), and
	// a certificate without the platform extensions is rightly refused. No
	// other unknown name gets them: those keep the bare leaf.
	if mgr := l.cfg.ManagerHostname; mgr != "" {
		if err := extensions.Write(l.cfg.ExtensionsDir, mgr, exts, ""); err != nil {
			return err
		}
	}
	return nil
}

// writeContainerExtensions writes the per-container OID extensions to the
// extensions directory. These are read by Caddy's RA-TLS module when
// issuing a per-container RA-TLS certificate. The upstream URL is included
// so it can pull dynamic OIDs from the container at cert time
// (the Virtual equivalent of enclave-os-mini's custom_oids() trait).
//
// Must be called with l.mu held.
func (l *Launcher) writeContainerExtensions(containerName, hostname string, port int) error {
	if l.cfg.ExtensionsDir == "" {
		return nil
	}

	tree, ok := l.containerTrees[containerName]
	if !ok {
		return fmt.Errorf("container %q has no Merkle tree", containerName)
	}

	spec, ok := l.specs[containerName]
	if !ok {
		return fmt.Errorf("container spec %q not found", containerName)
	}

	root := tree.Root()
	digest := l.imageDigests[containerName]
	volEnc := l.volumeEncryption[containerName]

	// Build the extensions list (without the quote - the RA-TLS module adds
	// that). Includes the platform-assigned app id at OID 3.6 — the same
	// mgmt-provided value stamped on vault identity leaves (MintVaultIdentity),
	// never the container's self-declared /.well-known extensions.
	exts := append(oids.ContainerExtensions(root, digest, spec.Image, volEnc, l.keyExportable[containerName], l.storageFacts[containerName], l.appIDs[containerName]),
		oids.EgressExtensions(l.egressFacts[containerName])...)
	// Enclave Instance ID (OID 1.3), as on the manager's leaf: lets a client
	// pin a deployment to the host it runs on.
	if id := oids.IDBytes(l.cfg.EnclaveID); id != nil {
		exts = append(exts, oids.Extension(oids.EnclaveInstanceID, id))
	}

	// Attested dependency set (OID 6.1): the platform-declared DIRECT
	// dependencies, canonical SDK encoding. Manager-owned — the issuance
	// filter drops any 6.* the container self-declares, so the set on the
	// leaf is exactly the set the platform installed.
	if spec.Dependencies != nil && len(spec.Dependencies.Entries) > 0 {
		exts = append(exts, oids.Extension(oids.AttestedDependencySet,
			ratls.EncodeDependencySet(*spec.Dependencies)))
	}

	// Attested app policy (OID 7.3): which owner-signed document this
	// container is enforcing. A verifier compares it with the document the
	// owner signed; an older one on the wire is a rolled-back policy.
	if p, ok := l.appPolicy[containerName]; ok {
		exts = append(exts, oids.Extension(oids.AttestedAppPolicy, p))
	}

	// Direct domain keys (OID 7.4): each adopter name this app serves with a
	// publicly trusted certificate, bound to that certificate's key, so a
	// verifier attesting the app can check the key was born here.
	if l.direct != nil {
		if kb := l.direct.KeyBindings(containerName); kb != nil {
			exts = append(exts, oids.Extension(oids.DirectDomainKeys, kb))
		}
	}

	// Per-app SDK-set X.509 attestation extensions (OIDs under
	// 1.3.6.1.4.1.65230.3.5.*). Sourced from the in-process oidExts
	// map (replayed at Load time and updated via the SDK
	// setAttestationExtension API).
	if oe := l.oidExts[containerName]; len(oe) > 0 {
		keys := make([]string, 0, len(oe))
		for k := range oe {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			oid, err := oids.ParseEnvVarOID(k)
			if err != nil {
				l.log.Warn("skipping oid extension with invalid OID",
					zap.String("container", containerName),
					zap.String("oid", k),
					zap.Error(err))
				continue
			}
			exts = append(exts, oids.Extension(oid, oe[k]))
		}
	}

	// The RA-TLS Caddy module fetches /.well-known/attestation-extensions from
	// this upstream; the container is on its private bridge IP now (#45).
	upstream := fmt.Sprintf("http://%s:%d", network.ContainerIP(port), port)
	return extensions.Write(l.cfg.ExtensionsDir, hostname, exts, upstream)
}

// writeServingExtensions writes the extensions of every name a container's
// leaves are issued for: its platform hostname and each direct adopter name.
// Every post-load change to what the leaf attests (key source, dependency
// set, app policy, SDK OIDs, direct key bindings) goes through here, so an
// adopter name never keeps a leaf the hostname has moved on from.
//
// Must be called with l.mu held.
func (l *Launcher) writeServingExtensions(containerName string) error {
	spec, ok := l.specs[containerName]
	if !ok || l.caddyClient == nil || spec.Hostname == "" || spec.Internal {
		return nil
	}
	hosts := append([]string{spec.Hostname}, l.directDomains[containerName]...)
	var first error
	for _, h := range hosts {
		if err := l.writeContainerExtensions(containerName, h, spec.Port); err != nil {
			l.log.Warn("extensions not written", zap.String("container", containerName), zap.String("host", h), zap.Error(err))
			if first == nil {
				first = fmt.Errorf("%s: %w", h, err)
			}
		}
	}
	return first
}

// remintServingExtensions writes every serving name's extensions. The RA-TLS
// module re-mints a cached leaf at the next handshake once its name's file is
// a new one (caddy/ratls extStamp), so no Caddy reload is needed, and none is
// made: a reload closes connections that have not sent a request yet.
//
// Must be called with l.mu held.
func (l *Launcher) remintServingExtensions(containerName string) error {
	return l.writeServingExtensions(containerName)
}

// SetDependencies replaces a running container's attested dependency set
// and re-mints its serving-certificate extensions in place — the runtime
// equivalent of the WASM `wasm_set_dependencies` verb. The next RA-TLS
// certificate Caddy issues for the app's hostname carries the new OID 6.1
// value; the container is not restarted and its measured identity does not
// change (see manifest.Container.Dependencies). An empty set (zero entries)
// clears the extension. Returns the canonical encoding that is now
// advertised (nil when cleared).
func (l *Launcher) SetDependencies(containerName string, set *ratls.DependencySet) ([]byte, error) {
	l.mu.Lock()
	defer l.mu.Unlock()

	spec, ok := l.specs[containerName]
	if !ok {
		return nil, fmt.Errorf("container %q not loaded", containerName)
	}
	if set != nil && len(set.Entries) == 0 {
		set = nil
	}
	spec.Dependencies = set
	l.specs[containerName] = spec

	var encoded []byte
	if set != nil {
		encoded = ratls.EncodeDependencySet(*set)
	}

	// Internal containers have no serving certificate; the set still lives
	// on the spec so GetDependencies serves it to the app for enforcement.
	if spec.Hostname != "" && !spec.Internal && l.caddyClient != nil {
		// The next handshake carries the new set: the RA-TLS module re-mints
		// a cached leaf once its name's extensions file is a new one, so a
		// dependency change is visible to verifiers (and to the wallet's
		// re-consent prompt) at once, with no Caddy reload.
		if err := l.writeServingExtensions(containerName); err != nil {
			return nil, fmt.Errorf("re-mint extensions: %w", err)
		}
	}

	l.log.Info("container dependency set updated",
		zap.String("name", containerName),
		zap.Int("entries", func() int {
			if set == nil {
				return 0
			}
			return len(set.Entries)
		}()),
		zap.Int("encoded_bytes", len(encoded)))
	return encoded, nil
}

// GetDependencies returns a container's current attested dependency set
// (nil when none is declared). Serves the read side of the local
// dependency-set API: the app enforces exactly what the runtime declares.
func (l *Launcher) GetDependencies(containerName string) (*ratls.DependencySet, error) {
	l.mu.RLock()
	defer l.mu.RUnlock()
	spec, ok := l.specs[containerName]
	if !ok {
		return nil, fmt.Errorf("container %q not loaded", containerName)
	}
	return spec.Dependencies, nil
}

// AppHostnameToContainer returns the container name registered under
// the given external hostname (e.g. "myapp.apps.privasys.org" →
// "myapp"). Returns the empty string when no container matches.
func (l *Launcher) AppHostnameToContainer(hostname string) string {
	l.mu.RLock()
	defer l.mu.RUnlock()
	for name, spec := range l.specs {
		if strings.EqualFold(spec.Hostname, hostname) {
			return name
		}
	}
	return ""
}

// FreezeState describes whether the manager API server should hold a
// request for a given container. When ConfigAPI is non-nil and
// Configured is false, only requests matching ConfigAPI may pass — the
// rest receive HTTP 503.
type FreezeState struct {
	ConfigAPI  *ConfigAPISpec
	Configured bool
	// BillingFrozen is the host-driven billing freeze (credits exhausted),
	// independent of the config gate. When set, the container task is paused
	// and the manager returns 503 (BillingReason) for its traffic.
	BillingFrozen bool
	BillingReason string
	// AppID and Owners feed the configure-authz gate: AppID (the platform
	// apps.id from the load envelope) composes the per-app config role the
	// caller's token must carry; Owners is the transitional sub-list
	// fallback. Both come from the persisted LoadRequest.
	AppID  string
	Owners []string
	// RouteAuth is the container's guarded routes (tools[].x-privasys.auth
	// in the measured manifest): the manager checks each before the app.
	RouteAuth []routeauth.RouteAuth
}

// ContainerPrices returns the API-fee table for a container (path →
// priced tool), parsed at Load time from the measured image manifest
// label. Nil when the container declares no enforceable prices.
func (l *Launcher) ContainerPrices(name string) apifees.Table {
	l.freezeMu.RLock()
	defer l.freezeMu.RUnlock()
	return l.prices[name]
}

// ContainerAttributeProvider returns the marketplace namespace this container
// attests for, from its measured manifest, or "" when it declares none. An app
// that declares none is not an attester: it must never consume a disclosure
// voucher, however the voucher reached it.
func (l *Launcher) ContainerAttributeProvider(name string) string {
	l.freezeMu.RLock()
	defer l.freezeMu.RUnlock()
	return l.attributeProviders[name]
}

// ContainerSurfaces reports what a container declared it serves in the
// clear, or nil.
func (l *Launcher) ContainerSurfaces(name string) *surfaces.Surfaces {
	l.freezeMu.RLock()
	defer l.freezeMu.RUnlock()
	return l.surfaces[name]
}

// ContainerFreezeState reports the current freeze state for the given
// container. An unknown container returns the zero value (no freeze).
func (l *Launcher) ContainerFreezeState(name string) FreezeState {
	l.mu.RLock()
	reason, billingFrozen := l.billingFrozen[name]
	appID := ""
	if raw := l.appIDs[name]; len(raw) > 0 {
		appID = hex.EncodeToString(raw) // undashed lowercase, the OID 3.6 / role encoding
	}
	l.mu.RUnlock()
	l.freezeMu.RLock()
	defer l.freezeMu.RUnlock()
	return FreezeState{
		ConfigAPI:     l.configAPI[name],
		Configured:    l.configured[name],
		BillingFrozen: billingFrozen,
		BillingReason: reason,
		AppID:         appID,
		Owners:        l.configOwners[name],
		RouteAuth:     l.routeAuth[name],
	}
}

// SetBillingFrozen applies or lifts the host-driven billing freeze for a
// container. Freezing pauses the container task (cgroup freezer) so it stops
// consuming CPU while keeping its state, and makes the manager return 503 for
// its traffic; unfreezing resumes it. Idempotent — only pauses/resumes on a
// real transition. Errors roll the in-memory flag back so the next sweep retries.
func (l *Launcher) SetBillingFrozen(ctx context.Context, name string, frozen bool, reason string) error {
	l.mu.Lock()
	if _, ok := l.specs[name]; !ok {
		l.mu.Unlock()
		return fmt.Errorf("container %q not loaded", name)
	}
	prevReason, already := l.billingFrozen[name]
	if frozen == already {
		l.mu.Unlock()
		return nil // no transition
	}
	if frozen {
		l.billingFrozen[name] = reason
	} else {
		delete(l.billingFrozen, name)
	}
	mgr := l.mgr
	l.mu.Unlock()

	if mgr == nil {
		return fmt.Errorf("container runtime not ready")
	}
	var opErr error
	if frozen {
		opErr = mgr.Pause(ctx, name)
	} else {
		opErr = mgr.Resume(ctx, name)
	}
	if opErr != nil {
		l.mu.Lock()
		if frozen {
			delete(l.billingFrozen, name)
		} else if already {
			l.billingFrozen[name] = prevReason
		}
		l.mu.Unlock()
	}
	return opErr
}

// MarkConfigured flips the in-process freeze flag for the given
// container to true. The manager API server calls this after observing
// a 2xx response on a request matching the container's ConfigAPI.
// No-op when the container is not loaded or already configured.
func (l *Launcher) MarkConfigured(name string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if _, ok := l.specs[name]; !ok {
		return
	}
	l.freezeMu.Lock()
	l.configured[name] = true
	l.freezeMu.Unlock()
}

// LookupContainerByToken returns the container name that matches the
// given launcher-minted callback token, or empty string if no match.
// Used by the manager middleware to bind self-targeted manager API
// calls to a specific container identity (loopback only).
func (l *Launcher) LookupContainerByToken(token string) string {
	if token == "" {
		return ""
	}
	l.mu.RLock()
	defer l.mu.RUnlock()
	for name, t := range l.containerTokens {
		if subtle.ConstantTimeCompare([]byte(t), []byte(token)) == 1 {
			return name
		}
	}
	return ""
}

// MintIdentity mints the named container's RA-TLS v2 client identity (leaf
// key, code digest OID 4.2, app id OID 4.1, no evidence) and returns it
// PEM-encoded. The manager calls this after authenticating the caller's
// container token, so the app id stamped is the one the platform assigned to
// that container. The identity's SPKI hash is remembered for its validity so
// the manager only mints client evidence (ContainerOwnsIdentity) for keys it
// issued to that container.
//
// A container holds at most maxMintedIdentities live identities; past that a
// mint is refused until expired ones are swept, which happens at most once
// per mintedSweepInterval.
func (l *Launcher) MintIdentity(name string) (certPEM, keyPEM []byte, err error) {
	l.mu.RLock()
	digest := l.imageDigests[name]
	appID := l.appIDs[name]
	// OID 5.3 as installed and read back, so an app's own vault calls on a key
	// whose profile requires its confinement are met too.
	egress := l.egressFacts[name]
	l.mu.RUnlock()
	if len(digest) == 0 {
		return nil, nil, fmt.Errorf("launcher: unknown container %q", name)
	}
	if !l.mintRoom(name) {
		return nil, nil, fmt.Errorf("launcher: container %q holds %d live identities; retry later", name, maxMintedIdentities)
	}
	id, err := l.mintStored(name, digest, appID, egress)
	if err != nil {
		return nil, nil, err
	}
	return vaultkey.EncodeIdentityPEM(id.Cert)
}

// mintStored mints an identity for the container and records it, key
// included, in the container's table.
func (l *Launcher) mintStored(name string, digest, appID []byte, egress string) (*vaultkey.Identity, error) {
	id, err := vaultkey.MintIdentity(digest, appID, egress)
	if err != nil {
		return nil, err
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	// Unloaded while this one was signing, or unloaded and loaded again
	// under the same name (a new image or app id): the identity carries the
	// old ones and must not become the new container's.
	if cur, ok := l.imageDigests[name]; !ok || !bytes.Equal(cur, digest) || !bytes.Equal(l.appIDs[name], appID) || l.egressFacts[name] != egress {
		return nil, fmt.Errorf("launcher: container %q changed while its identity was minted; retry", name)
	}
	if !l.mintedFor(name).Put(id.SPKIHash, id) {
		// Another mint took the last slot while this one was signing.
		return nil, fmt.Errorf("launcher: container %q holds %d live identities; retry later", name, maxMintedIdentities)
	}
	return id, nil
}

// keptMinLife is how long a kept identity must still be valid to be reused.
const keptMinLife = 10 * time.Minute

// KeptIdentity returns the container's current client identity for the
// routes that never hand the key out, minting one when there is none with at
// least keptMinLife left. The private key never leaves the manager: the
// manager quotes for it (key-free header evidence) and signs with it (the
// egress proxy), so only the manager can make a certificate for that key and
// the SPKI-bound quote vouches for the certificate's app id and code hash.
func (l *Launcher) KeptIdentity(name string) (*vaultkey.Identity, error) {
	now, err := trustedtime.Now()
	if err != nil {
		return nil, fmt.Errorf("launcher: no trusted time for an identity: %w", err)
	}
	l.mu.RLock()
	cur := l.keptIdentity[name]
	digest := l.imageDigests[name]
	appID := l.appIDs[name]
	egress := l.egressFacts[name]
	l.mu.RUnlock()
	if len(digest) == 0 {
		return nil, fmt.Errorf("launcher: unknown container %q", name)
	}
	if cur != nil && now.Add(keptMinLife).Before(cur.NotAfter) {
		return cur, nil
	}
	if !l.mintRoom(name) {
		return nil, fmt.Errorf("launcher: container %q holds %d live identities; retry later", name, maxMintedIdentities)
	}
	id, err := l.mintStored(name, digest, appID, egress)
	if err != nil {
		return nil, err
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if cur, ok := l.imageDigests[name]; !ok || !bytes.Equal(cur, digest) || !bytes.Equal(l.appIDs[name], appID) {
		return nil, fmt.Errorf("launcher: container %q changed while its identity was minted; retry", name)
	}
	// A concurrent caller may have installed a newer one; keep the later.
	if prev := l.keptIdentity[name]; prev == nil || prev.NotAfter.Before(id.NotAfter) {
		l.keptIdentity[name] = id
	}
	return l.keptIdentity[name], nil
}

const (
	// maxMintedIdentities bounds the live client identities one container
	// may hold (each lives an hour; real use is a handful).
	maxMintedIdentities = 1024
	// mintedSweepInterval bounds how often a container's identity table is
	// swept of expired entries.
	mintedSweepInterval = time.Minute
)

// mintedNow is the clock the identity tables sweep by: trusted time, and no
// sweep without it (tests replace it).
var mintedNow = func() (time.Time, bool) {
	t, err := trustedtime.Now()
	return t, err == nil
}

// mintedFor is the container's identity table: at most maxMintedIdentities;
// full, a mint is refused until expired identities are swept, at most once
// per mintedSweepInterval. Callers hold l.mu for writing.
func (l *Launcher) mintedFor(name string) *ttlmap.Map[[32]byte, *vaultkey.Identity] {
	m := l.mintedIdentities[name]
	if m == nil {
		m = ttlmap.New[[32]byte](ttlmap.Options[*vaultkey.Identity]{
			Max:        maxMintedIdentities,
			SweepEvery: mintedSweepInterval,
			Expired:    func(id *vaultkey.Identity, now time.Time) bool { return now.After(id.NotAfter) },
			Now:        func() (time.Time, bool) { return mintedNow() },
		})
		l.mintedIdentities[name] = m
	}
	return m
}

// mintRoom reports whether the container may hold one more identity, after
// a sweep when one is due.
func (l *Launcher) mintRoom(name string) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	m := l.mintedFor(name)
	m.Sweep()
	return !m.Full()
}

// ContainerOwnsIdentity reports whether spkiHash is the key of an unexpired
// identity minted for the named container, by trusted time. Without trusted
// time it reports false.
func (l *Launcher) ContainerOwnsIdentity(name string, spkiHash [32]byte) bool {
	now, err := trustedtime.Now()
	if err != nil {
		return false
	}
	l.mu.RLock()
	defer l.mu.RUnlock()
	m := l.mintedIdentities[name]
	if m == nil {
		return false
	}
	id, ok := m.Get(spkiHash)
	return ok && now.Before(id.NotAfter)
}

// mintContainerToken returns a fresh 32-byte hex-encoded random token.
func mintContainerToken() (string, error) {
	var buf [32]byte
	if _, err := rand.Read(buf[:]); err != nil {
		return "", err
	}
	return hex.EncodeToString(buf[:]), nil
}

// SetAttestationExtension installs (or updates) a per-app X.509
// attestation extension under the 1.3.6.1.4.1.65230.3.5.* arc and
// rewrites the container's extensions file so the next RA-TLS cert
// reflects the new value. The OID is validated; the value is treated
// as opaque bytes (no hashing — the SDK is expected to pass either
// raw public values or pre-hashed digests).
func (l *Launcher) SetAttestationExtension(name, oid string, value []byte) error {
	if name == "" {
		return fmt.Errorf("name is required")
	}
	if _, err := oids.ParseEnvVarOID(oid); err != nil {
		return fmt.Errorf("oid: %w", err)
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	spec, ok := l.specs[name]
	if !ok {
		return fmt.Errorf("container %q not loaded", name)
	}
	if l.oidExts[name] == nil {
		l.oidExts[name] = make(map[string][]byte)
	}
	l.oidExts[name][oid] = value
	if l.caddyClient != nil && spec.Hostname != "" && !spec.Internal {
		// The NEXT leaf carries the new OID (e.g. the identity-verifier
		// publishing its trust-anchor hash at /configure): the RA-TLS module
		// re-mints a cached leaf once its name's extensions file is a new
		// one, with no Caddy reload.
		if err := l.writeServingExtensions(name); err != nil {
			return fmt.Errorf("rewrite extensions: %w", err)
		}
	}
	return nil
}

func (l *Launcher) waitForShutdown(ctx context.Context) error {
	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM)

	select {
	case sig := <-sigCh:
		l.log.Info("received signal, shutting down", zap.String("signal", sig.String()))
		// From here the host is going away: /status and new loads answer 503
		// "shutting down", so the control plane never reads the containers
		// being stopped as missing and redeploys into a dying host (m1,
		// 2026-12-17). Only this signal sets it, never an API call.
		l.markShuttingDown()
	case <-ctx.Done():
		l.log.Info("context cancelled, shutting down")
	}

	// Graceful shutdown - stop all containers, in parallel, within
	// shutdownDeadline so the unit's TimeoutStopSec (manager.service) is never
	// reached and a power-button shutdown completes cleanly.
	l.mu.RLock()
	defer l.mu.RUnlock()

	ctx, cancel := context.WithTimeout(context.Background(), shutdownDeadline)
	defer cancel()
	start := time.Now()
	l.mgr.StopAll(ctx)
	l.log.Info("all containers stopped", zap.Duration("took", time.Since(start)))
	return nil
}

// shutdownDeadline bounds the whole container shutdown: the SIGTERM grace
// (container.ShutdownStopGrace), the SIGKILL wait and the deletes. It sits
// under manager.service's TimeoutStopSec=45.
const shutdownDeadline = 35 * time.Second

// pinnedDigestBytes extracts the 32-byte SHA-256 from a digest-pinned image
// reference ("...@sha256:<64hex>"). It is the requested digest, known before the
// pull, used both to verify the pull and to stamp this TEE's vault identity when
// fetching a private-registry credential.
func pinnedDigestBytes(imageRef string) ([]byte, error) {
	idx := strings.Index(imageRef, "@sha256:")
	if idx < 0 {
		return nil, fmt.Errorf("image %q is not digest-pinned (must contain @sha256:...)", imageRef)
	}
	pinnedBytes, err := hex.DecodeString(imageRef[idx+8:])
	if err != nil {
		return nil, fmt.Errorf("image %q has invalid digest hex: %w", imageRef, err)
	}
	if len(pinnedBytes) != sha256.Size {
		return nil, fmt.Errorf("image %q digest is not SHA-256 (got %d bytes)", imageRef, len(pinnedBytes))
	}
	return pinnedBytes, nil
}

// verifyPinnedDigest checks that the image reference includes a @sha256:
// digest pin and that the resolved digest matches.
func verifyPinnedDigest(imageRef string, resolvedDigest []byte) error {
	pinnedBytes, err := pinnedDigestBytes(imageRef)
	if err != nil {
		return err
	}
	if hex.EncodeToString(resolvedDigest) != hex.EncodeToString(pinnedBytes) {
		return fmt.Errorf("image %q: resolved digest %x does not match pinned %x",
			imageRef, resolvedDigest, pinnedBytes)
	}
	return nil
}

// parseRegistryAuth decodes a pull credential exported from the vault. The
// canonical shape is JSON {"username":"...","password":"..."} (the CLI's
// `registry add` writes this). For convenience a bare, non-JSON token is taken
// as the password with a conventional username, so a raw PAT also works.
func parseRegistryAuth(cred []byte) (*container.RegistryAuth, error) {
	cred = bytes.TrimSpace(cred)
	if len(cred) == 0 {
		return nil, fmt.Errorf("empty credential")
	}
	if cred[0] == '{' {
		var j struct {
			Username string `json:"username"`
			Password string `json:"password"`
		}
		if err := json.Unmarshal(cred, &j); err != nil {
			return nil, fmt.Errorf("credential is not valid JSON: %w", err)
		}
		if j.Password == "" {
			return nil, fmt.Errorf("credential JSON has no password")
		}
		return &container.RegistryAuth{Username: j.Username, Password: j.Password}, nil
	}
	// Bare token: registries that take an identity token accept any username.
	return &container.RegistryAuth{Username: "x-access-token", Password: string(cred)}, nil
}

// detectTEEBackend auto-detects the Trusted Execution Environment from
// available hardware interfaces.  Returns "tdx" when /dev/tdx_guest exists,
// "sev-snp" when /dev/sev-guest exists, or "tdx" as default fallback.
func detectTEEBackend() string {
	if _, err := os.Stat("/dev/tdx_guest"); err == nil {
		return "tdx"
	}
	if _, err := os.Stat("/dev/sev-guest"); err == nil {
		return "sev-snp"
	}
	// Default to tdx — the most common deployment target.
	return "tdx"
}

// ImagesOf returns the image refs the container name stands for on this host
// now: the one it runs (or its containerd stub was created for) and the one a
// load of it on its way brings, each once. Empty when neither exists. Like
// StatusReport it does not take l.mu, so a stop is never held up behind a load
// that holds it.
func (l *Launcher) ImagesOf(name string) []string {
	if l == nil {
		return nil
	}
	var out []string
	add := func(img string) {
		if img != "" && !slices.Contains(out, img) {
			out = append(out, img)
		}
	}
	if l.mgr != nil {
		if mc, ok := l.mgr.Get(name); ok {
			add(mc.Spec.Image)
		}
	}
	l.failMu.Lock()
	if p, ok := l.loading[name]; ok {
		add(p.image)
	}
	l.failMu.Unlock()
	return out
}

// AppIDOf returns the platform app id (32-char hex) of a loaded container, or
// "" when the container is unknown or carries none. Signed app policy is
// addressed by app id, so this is how a container name resolves to one.
func (l *Launcher) AppIDOf(containerName string) string {
	if l == nil {
		return ""
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	raw, ok := l.appIDs[containerName]
	if !ok || len(raw) == 0 {
		return ""
	}
	return hex.EncodeToString(raw)
}

// IngressPolicy is what an app's owner decides about its attested callers:
// whom it admits, from which machines, and who verifies their quotes.
type IngressPolicy struct {
	// Callers are the allowed-caller entries; none disables ingress
	// verification for the host.
	Callers *ratls.DependencySet
	// Platforms is the owner's platform allow-list, enforced on every
	// caller's quote (see LoadRequest.IngressAllowedPlatforms).
	Platforms []string
	// AttestationServer is the owner's own attestation server, asked in
	// addition to the platform's, or "" when the owner named none (see
	// LoadRequest.IngressAttestationServer).
	AttestationServer string
}

// ingressPolicyOf is a spec's ingress policy.
func ingressPolicyOf(spec manifest.Container) IngressPolicy {
	return IngressPolicy{
		Callers:           spec.IngressAllowedCallers,
		Platforms:         spec.IngressAllowedPlatforms,
		AttestationServer: spec.IngressAttestationServer,
	}
}

// SetIngressAllowedCallers replaces a loaded container's ingress policy and
// installs it on its host, so an owner's signed policy takes effect without
// a redeploy. A policy with no callers disables ingress verification for
// the host.
func (l *Launcher) SetIngressAllowedCallers(containerName string, policy IngressPolicy) error {
	if l == nil {
		return fmt.Errorf("launcher is not configured")
	}
	l.mu.Lock()
	spec, ok := l.specs[containerName]
	if !ok {
		l.mu.Unlock()
		return fmt.Errorf("container %q not loaded", containerName)
	}
	if policy.Callers != nil && len(policy.Callers.Entries) == 0 {
		policy.Callers = nil
	}
	spec.IngressAllowedCallers = policy.Callers
	spec.IngressAllowedPlatforms = policy.Platforms
	spec.IngressAttestationServer = policy.AttestationServer
	l.specs[containerName] = spec
	hostname, router := spec.Hostname, l.appHostRouter
	l.mu.Unlock()

	if hostname != "" && router != nil {
		router.RegisterIngressPolicy(hostname, policy)
	}
	return nil
}

// SetConfigOwners replaces the owners team the configure gate admits for a
// container, so an owner's signed policy decides who owns the app rather than
// whoever issued its load request. configOwners is guarded by freezeMu, which
// every request to an app takes (ContainerFreezeState): a write under any
// other lock is a concurrent map access that stops the manager. The slice is
// copied so the caller's later changes cannot reach the map's readers.
func (l *Launcher) SetConfigOwners(containerName string, owners []string) {
	if l == nil {
		return
	}
	owners = append([]string(nil), owners...)
	l.freezeMu.Lock()
	defer l.freezeMu.Unlock()
	l.configOwners[containerName] = owners
}

// restorePolicyStampLocked sets a loading container's policy stamp from its
// app's accepted policy, or clears a stale one when it has none. l.mu is held.
func (l *Launcher) restorePolicyStampLocked(containerName string, appID []byte) {
	delete(l.appPolicy, containerName)
	l.approvedMu.Lock()
	src := l.signedPolicy
	l.approvedMu.Unlock()
	if src == nil || len(appID) == 0 {
		return
	}
	if seq, digest, ok := src.StampFor(hex.EncodeToString(appID)); ok {
		l.appPolicy[containerName] = policyStampValue(seq, digest)
	}
}

// policyStampValue is the OID 7.3 value: seq (8 bytes, big endian), then the
// SHA-256 of the document.
func policyStampValue(seq uint64, digest [32]byte) []byte {
	value := make([]byte, 8, 8+32)
	binary.BigEndian.PutUint64(value, seq)
	return append(value, digest[:]...)
}

// SetAppPolicyStamp records which owner-signed policy a container enforces and
// re-mints its certificate extensions, so OID 7.3 advertises it. seq and the
// document digest travel together: the digest identifies the document, the
// sequence orders it.
func (l *Launcher) SetAppPolicyStamp(containerName string, seq uint64, documentSHA256 [32]byte) error {
	if l == nil {
		return fmt.Errorf("launcher is not configured")
	}
	value := policyStampValue(seq, documentSHA256)

	l.mu.Lock()
	_, ok := l.specs[containerName]
	if !ok {
		l.mu.Unlock()
		return fmt.Errorf("container %q not loaded", containerName)
	}
	l.appPolicy[containerName] = value
	err := l.remintServingExtensions(containerName)
	l.mu.Unlock()
	if err != nil {
		return fmt.Errorf("re-mint extensions for %s: %w", containerName, err)
	}
	return nil
}

// SetApprovedConstellations installs the source of owner-approved
// constellations. The manager owns the policy store and hands it over at
// start-up; until it does, a load uses the values in its request.
func (l *Launcher) SetApprovedConstellations(src ApprovedConstellations) {
	if l == nil {
		return
	}
	l.approvedMu.Lock()
	defer l.approvedMu.Unlock()
	l.approvedConstellations = src
}

// checkApprovedConstellation refuses a load whose vault constellation is not
// the one this app's owner approved. An app with no approved constellation is
// unaffected: there is nothing to contradict. Loads keep this lenient rule
// because a first deploy, and every app whose owner has not signed a
// constellation, has none yet; backups and restores use
// requireApprovedConstellation.
func (l *Launcher) checkApprovedConstellation(appIDRaw, mrenclave string, endpoints []string) error {
	return l.matchApprovedConstellation(appIDRaw, mrenclave, endpoints, false)
}

// requireApprovedConstellation is checkApprovedConstellation for backups and
// restores, which move an app's data out of, or into, its volume: it also
// refuses when the app id is empty or the owner approved no constellation for
// the app, since then nothing the owner signed says where the key lives.
func (l *Launcher) requireApprovedConstellation(appIDRaw, mrenclave string, endpoints []string) error {
	return l.matchApprovedConstellation(appIDRaw, mrenclave, endpoints, true)
}

func (l *Launcher) matchApprovedConstellation(appIDRaw, mrenclave string, endpoints []string, required bool) error {
	l.approvedMu.Lock()
	src := l.approvedConstellations
	l.approvedMu.Unlock()
	if src == nil {
		if required {
			return fmt.Errorf("signed app policy is not available on this host, so no owner-approved constellation is known")
		}
		return nil
	}
	appID := AppIDHex(appIDRaw)
	if appID == "" {
		if required {
			return fmt.Errorf("the container has no app id, so no owner-approved constellation applies")
		}
		return nil
	}
	approved := src.ConstellationFor(appID)
	if !approved.Valid() {
		if required {
			return fmt.Errorf("this app's owner has approved no constellation for its data key; sign one in the app policy first")
		}
		return nil
	}
	if !approved.Matches(mrenclave, endpoints) {
		return fmt.Errorf("this app's owner approved its data key on constellation %s (%s); the load request names %s (%s)",
			strings.Join(append([]string{approved.Mrenclave}, approved.Builds...), " "), strings.Join(approved.Endpoints, ", "),
			mrenclave, strings.Join(endpoints, ", "))
	}
	return nil
}
