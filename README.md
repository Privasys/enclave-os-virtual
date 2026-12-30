# Enclave OS (Virtual)

**Container workloads inside Confidential VMs, attested end-to-end.**

Enclave OS (Virtual) runs OCI containers inside [Intel TDX](https://www.intel.com/content/www/us/en/developer/tools/trust-domain-extensions/overview.html) (or AMD SEV-SNP) Confidential VMs. Every container image digest, declared `config_api`, volume mount, and platform configuration is measured into a deterministic Merkle tree and embedded in X.509 certificate extensions via RA-TLS. Per-deployment configuration is delivered in-process to the container's `config_api` endpoint and frozen by the manager; subsequent requests are blocked until configuration completes. Clients can verify the full workload stack in a single TLS handshake — no out-of-band attestation protocol required.

The manager never takes the host's clock on trust: every expiry and freshness check reads a [trusted time](#trusted-time), confirmed against a signed floor from the platform clock monitor and against NTS servers, and failing closed for verification decisions when it cannot be confirmed.

Part of the [Privasys](https://privasys.org) Confidential Computing platform, alongside [Enclave OS (Mini)](https://github.com/Privasys/enclave-os-mini) (SGX/WASM).

## Architecture

```
┌────────────────────────────────────────────────────────┐
│  Intel TDX / AMD SEV-SNP Confidential VM               │
│                                                        │
│  ┌──────────────────────────────────────────────────┐  │
│  │  Enclave OS (Virtual)                            │  │
│  │                                                  │  │
│  │  ┌────────────┐  ┌────────────┐  ┌────────────┐  │  │
│  │  │ ra-tls-    │  │ Workload   │  │ Management │  │  │
│  │  │ caddy      │  │ Launcher   │  │ Server     │  │  │
│  │  │ (TLS +     │  │ (containerd│  │ (HTTP on   │  │  │
│  │  │  reverse   │  │  lifecycle)│  │  localhost)│  │  │
│  │  │  proxy)    │  │            │  │            │  │  │
│  │  └─────┬──────┘  └─────┬──────┘  └────────────┘  │  │
│  │        │               │                         │  │
│  │        │    ┌──────────┴──────────┐              │  │
│  │        │    │     containerd      │              │  │
│  │        │    └──────────┬──────────┘              │  │
│  │        │    ┌──────────┴──────────┐              │  │
│  │        └────┤  OCI Containers     │              │  │
│  │             │  ┌─────┐  ┌──────┐  │              │  │
│  │             │  │App  │  │ DB   │  │              │  │
│  │             │  │     │  │      │  │              │  │
│  │             │  └─────┘  └──────┘  │              │  │
│  │             └─────────────────────┘              │  │
│  └──────────────────────────────────────────────────┘  │
│                                                        │
│   dm-verity root │ UKI Secure Boot │ measured /etc/    │
└────────────────────────────────────────────────────────┘
```

## How it works

1. **Boot** — The VM starts from a dm-verity protected, UKI Secure Boot image built with [cvm-images](https://github.com/Privasys/cvm-images).

2. **Dynamic Loading** — The manager starts with zero containers. Operators call `POST /api/v1/containers` (authenticated via OIDC bearer token) to load containers at runtime. Each request specifies a digest-pinned OCI image reference, the optional `config_api` declaration, volumes, and ports. Environment variables are not accepted on the public API; per-deployment configuration is delivered in-process to the container's `config_api` endpoint after start.

   Every request to the configure endpoint needs a bearer carrying the app's owner or admin role. The endpoint is matched on the canonical path: letter case is ignored, `;parameters` on any segment are dropped, backslashes count as slashes, dot segments and doubled or trailing slashes are resolved, and one trailing format suffix such as `.json` is ignored. The method may also come from `X-HTTP-Method-Override`, `X-HTTP-Method`, `X-Method-Override` or a `_method` query parameter, `HEAD` counts for a `GET` endpoint, and any `POST` to the configure path is gated whatever method is declared. Priced routes (API fees) are matched on the same canonical path, case-insensitively, and the `/.well-known/` and `/__privasys/` exemptions apply to the canonical path.

   Any other route can carry an access policy: a manifest tool's `x-privasys.auth`, in the grammar of the WIT `@auth` annotation of Enclave OS Mini (`public`, `authenticated`, `owner` or `role(a, b)`). The manager checks the caller before the request reaches the app, so the app verifies no platform token itself. `owner` is the configure endpoint's rule (the app's owner or admin role); `role(...)` needs a verified platform bearer carrying one of the roles as written; `authenticated` needs a verified bearer or a subject the runtime asserted (a sealed session). The tool's endpoint is matched like the configure endpoint, for every method. An annotation that does not parse refuses the load, and so does a guarded route that a static or public surface also covers.

3. **Pull & Verify** — OCI images are pulled via containerd. Each image digest is verified against the pinned `@sha256:...` reference in the load request.

4. **Merkle Tree** — A platform Merkle tree and per-container Merkle trees are recomputed after every load/unload from the CA cert, image digests, and container configs.

5. **RA-TLS Certificates** — The Merkle roots and container metadata are embedded as X.509 extensions in RA-TLS certificates, alongside the TDX/SEV-SNP attestation quote.

6. **TLS Handshake** — Clients connecting via TLS receive a certificate chain that proves: which TEE is running, what OS image booted, which containers are deployed (by digest), and how they're configured.

7. **Health & Metrics** — The management API exposes `/healthz`, `/readyz`, `/api/v1/status`, and Prometheus `/metrics` over RA-TLS at `manager.<machine-name>.<hostname>`.

## Image-Declared Volumes

Container images can declare persistent disk mounts via the `ai.privasys.volume`
OCI label. The manager reads the label at container start and bind-mounts the
host path into the container. This lets each image be self-describing - no
hardcoded volume configuration in the management service.

```dockerfile
LABEL ai.privasys.volume="/mnt/model-gemma4-31b:/models:ro"
```

Format: `<host-path>:<container-path>[:<options>]`

## OS Images

The VM disk images are built by [cvm-images](https://github.com/Privasys/cvm-images)
and published as GitHub Releases. Two variants are available for Intel TDX:

| Variant | GCP Image Family | CI Workflow | Tag Pattern | Description |
|---------|-----------------|-------------|-------------|-------------|
| **Base** | `privasys-tdx` | `build-tdx-base.yml` | `tdx-base-v*` | CPU-only workloads |
| **GPU** | `privasys-tdx-gpu` | `build-tdx-gpu.yml` | `tdx-gpu-v*` | NVIDIA GPU workloads (H100, etc.) |

Both variants share the same partition layout, boot chain, and security
properties:

- **Root filesystem**: erofs (read-only) with dm-verity integrity
- **Boot**: UEFI Secure Boot via shim-signed + grub-efi-amd64-signed
- **Boot disk partitions**: ESP (512 MB), root + verity hash, data placeholder (1 MB stub, since v0.4.0), containers (LVM, remaining disk)
- **Data**: dedicated cloud PD attached as `device-name=data` (since v0.4.0). LUKS2 with `aes-xts-plain64` + `--integrity hmac-sha256` (per-4 K-sector dm-integrity tags). Surfaces in the VM as `/dev/disk/by-id/google-data` (GCE) and is unlocked to `/dev/mapper/data-crypt`. Survives image upgrades and Spot preemption. luks-setup falls back to the `partlabel=data` placeholder for not-yet-migrated VMs.
- **Kernel**: Ubuntu HWE Linux 7.0 series with CVM guard patch (BadAML mitigation)
- **Spot preemption drain**: `preemption-watcher.service` long-polls
  `/computeMetadata/v1/instance/preempted` and, on the GCE preemption
  notice, invokes `systemctl stop manager.service` so containers receive
  SIGTERM (with up to 30 s drain per container) before the VM is
  terminated. The event is recorded at `/data/last-preemption` for the
  next boot to surface.

The GPU variant adds:

- `nvidia-driver-595-server-open`, `cuda-toolkit-13-0`, `nvidia-container-toolkit`
- containerd configured with `nvidia-container-runtime` as default runtime
- Kernel parameters: `iommu=pt intel_iommu=on nvidia.NVreg_ConfidentialComputing=1`

### Building locally

```bash
# Base image (generic)
cd images/tdx-base && sudo mkosi build

# Base image (GCP profile)
cd images/tdx-base && sudo mkosi --profile gcp build

# GPU image (GCP profile)
cd images/tdx-gpu && sudo mkosi --profile gcp build
```

See the [cvm-images README](https://github.com/Privasys/cvm-images) for full
build instructions and cloud deployment guides.

## OID Extensions

All Privasys OIDs live under the arc `1.3.6.1.4.1.65230`, in the Privasys OID scheme version 2. The full reference, with each slot's version 1 number, is the [OID scheme page](https://docs.privasys.org/solutions/enclave-os/attestation/oids). Attestation evidence (the TDX quote, GPU evidence) is not a certificate extension in version 2: it is served after the handshake.

| OID | Name | Description |
|-----|------|-------------|
| `1.3.6.1.4.1.65230.1.1` | Runtime Version Hash | SHA-256 of the runtime (containerd) version string |
| `1.3.6.1.4.1.65230.1.2` | Image Profile | `"production"` or `"dev"`, baked into the measured rootfs by the mkosi build profile; verifiers reject dev images by default |
| `1.3.6.1.4.1.65230.1.3` | Enclave Instance ID | The management-service enclave id of this VM (raw 16-byte UUID) |
| `1.3.6.1.4.1.65230.2.1` | Config Merkle Root | SHA-256 root of the platform config tree |
| `1.3.6.1.4.1.65230.2.3` | Attestation Servers Hash | SHA-256 of the attestation server URL list |
| `1.3.6.1.4.1.65230.2.4` | Combined Workloads Hash | SHA-256 covering all container image digests |
| `1.3.6.1.4.1.65230.3.1` | Data Encryption Key Origin | Where the data partition's key comes from (`"vault:<handle>"`, or `"byok:<fingerprint>"` on older machines) |
| `1.3.6.1.4.1.65230.4.1` | Workload App ID | Platform-assigned app identity (`apps.id`, raw 16-byte UUID); pins the app for MR_APP vault sealing |
| `1.3.6.1.4.1.65230.4.2` | Workload Code Digest | SHA-256 of the OCI image manifest |
| `1.3.6.1.4.1.65230.4.3` | Workload Image Ref | Full OCI image reference string |
| `1.3.6.1.4.1.65230.4.4` | Workload Insights Block | Enclave OS Mini only (reserved here): 32 bytes: SHA-256(`privasys-insights-block/v1\n` || the WASM app's raw insights block), or SHA-256(`privasys-insights-off/v1`) = `1a617790286a4e4fe113ba862b092fa975e01b818bd6584ee53c227b9cd025bf` when it has none; on every WASM app's per-app leaf. Not used on TDX, where the insights block is in the measured image label (4.2) or the frozen configuration (5.4.1) |
| `1.3.6.1.4.1.65230.5.1` | Workload Config Merkle Root | SHA-256 root of a per-container config tree |
| `1.3.6.1.4.1.65230.6.1` | Workload Key Source | Where the container's volume key comes from: `"vault:<handle>"` for a vault-backed volume, otherwise `"generated"`; present only when an encrypted volume is attached |
| `1.3.6.1.4.1.65230.6.2` | Workload Key Exportable | Whether a person (the key's owner, or members the owner chose) may export the container's volume key, as a DER BOOLEAN: exactly `01 01 FF` (exportable) or `01 01 00` (no person can export it). Read from the key's policy as the vaults answer it to this enclave, for the key generation it opened; omitted when that read fails or no encrypted volume is attached. Absent means unknown, never "not exportable" |
| `1.3.6.1.4.1.65230.6.3` | Workload State Root | Reserved |
| `1.3.6.1.4.1.65230.6.4` | Workload Storage | What durable storage the manager attached, never what the app claims: a comma-separated list of `volume`, `holder-folders`, `immutable-root`; omitted for a plain volume. Published at 6.2 by runtimes before tdx-v0.2.167 |
| `1.3.6.1.4.1.65230.7.1` | Attested Dependency Set | Canonical encoding of the workload's direct dependencies, written by the runtime |
| `1.3.6.1.4.1.65230.7.3` | Attested App Policy | Sequence number and SHA-256 of the owner-signed app policy the container enforces |
| `1.3.6.1.4.1.65230.7.4` | Direct Domain Keys | Each direct domain with the SHA-256 of its public certificate's key, see [docs/direct-domains.md](docs/direct-domains.md) |

## Direct Domains

An adopter hostname can end its TLS in the enclave, with a publicly trusted
certificate obtained and renewed inside it, so the gateway only splices it.
See [docs/direct-domains.md](docs/direct-domains.md).

## Workload Manifest

```yaml
version: "1"
platform:
  machine_name: prod1
  hostname: example.com
  ca_cert: /data/ca.crt
  ca_key: /data/ca.key
  attestation_servers:
    - https://as.privasys.org/verify
containers:
  - name: postgres
    image: "docker.io/library/postgres@sha256:..."
    port: 5432
    internal: true
    env:
      POSTGRES_DB: mydb
    health_check:
      tcp: "127.0.0.1:5432"
  - name: myapp
    image: "ghcr.io/example/myapp@sha256:..."
    port: 8000   # 8080 is reserved for the platform; apps listen on $PORT
    health_check:
      http: "http://127.0.0.1:8000/healthz"
```

Hostnames are derived automatically from the machine name and hostname:
- Management API: `manager.prod1.example.com`
- Container `myapp`: `myapp.prod1.example.com`
- Container `postgres`: internal (no external hostname)

See [dist/examples/manifest-example.yaml](dist/examples/manifest-example.yaml) for a complete web-app + PostgreSQL example.

## Data-at-Rest Encryption

Operator state lives on a **dedicated cloud persistent disk** (`device-name=data`), not on the boot disk. This decouples image lifecycle from data lifecycle: a new dm-verity measurement (image upgrade) does not migrate data, and Spot preemption of the boot VM never destroys it. The boot disk carries only ESP + read-only erofs root + verity hash (and a small 2 GB on-disk placeholder kept for first-boot bootstrap on legacy VMs).

The data PD has two encrypted regions:

| Region | Size | Purpose | Encryption |
|--------|------|---------|------------|
| **OS data** (`/data`) | 2 GB | CA cert+key, manager.env | LUKS2+AEAD, single key (BYOK or auto-generated) |
| **Container volumes** | Remaining PD capacity (LVM VG) | Per-container writable storage | LUKS2+AEAD per LVM volume, independent key per container |

The PD is formatted LUKS2+AEAD on first attach (`aes-xts-plain64` + `--integrity hmac-sha256`, per-4 K-sector dm-integrity tags) and surfaces in the VM as `/dev/disk/by-id/google-data` (GCE), unlocked to `/dev/mapper/data-crypt`. Choose PD size at instance creation time \u2014 online resize is not supported because dm-integrity cannot be grown in place.

A disk attached as `device-name=data-check` instead makes a check-only boot: the machine reads the key of that disk (a copy of some enclave's /data, which can be attached read-only) from the vaults, tests it on the header, prints one `DATA KEY CHECK:` line on the serial console and powers off. Nothing is mounted, written or created. The vaults record the read; the control plane records nothing, and one that cannot promise that is sent no quote.

### OS data partition

At boot, `luks-data.service` runs before `data.mount`:
1. Reads the passphrase from instance metadata (BYOK) or generates one
2. Formats the partition with LUKS2+AEAD on first boot, or opens an existing volume
3. Writes the key origin (`"byok:<fingerprint>"` or `"generated"`) to `/run/luks/dek-origin`
4. The manager reads the origin and publishes it as **OID 2.6** in every RA-TLS certificate

### Per-container encrypted volumes

Each container receives an independent **LVM logical volume** with its own LUKS2+AEAD encryption key. Keys are never shared between containers and never stored on the OS data partition \u2014 they are held only in TEE-encrypted memory at runtime.

| Key source | Mechanism |
|------------|----------|
| **BYOK** | Per-container key provided in the `POST /api/v1/containers` request |
| **Enclave Vaults** | Key fetched from the vault constellation via mutual RA-TLS |

Container volumes live on the data PD's LVM volume group (not on the boot disk). Choose the PD size at instance creation time (e.g. `--create-disk=size=50,device-name=data` for ~46 GB of container storage).

### Container network

Containers reach public IPv4 addresses only. They cannot reach private or reserved addresses (RFC 1918, carrier-grade NAT, link-local including the cloud metadata service, loopback, multicast and the other reserved ranges), other containers except through the manager, or anything over IPv6. Container DNS uses the host's upstream resolvers only when they are public, and 1.1.1.1 and 8.8.8.8 otherwise. An app that needs a service on a private network must reach it through a public endpoint.

## Trusted time

A TDX guest takes its wall clock from the host, and every expiry check
(tokens, vouchers, quote freshness, certificate validity, verdict windows)
rests on it. A host that rolls its clock back could get an expired credential
accepted. The manager therefore never reads the host clock for a security
decision: it reads `internal/trustedtime`.

- **Floor.** The highest trusted time seen, kept on `/data` with a flag and
  its reason, and never below a compiled `MinTrustedTime`. A read returns the
  host time while it is not behind the floor, and never less than the
  previous read.
- **NTS (RFC 8915).** Two servers picked at random from ten compiled-in
  servers (one per operator) must agree within 2 s, else a third decides by
  majority, all within 8 s. NTS-KE certificates are checked against the
  floor, not the host clock, and NTP replies slower than 2 s (measured on
  the monotonic clock) are refused. The list is never configuration:
  changing it is a runtime roll.
- **Boot.** One NTS fetch must succeed before the first time-sensitive
  decision. Until then every such decision fails closed.
- **Monitor poll.** The platform clock monitor (`platform-monitoring`, an
  instance of
  [container-app-service-monitoring](https://github.com/Privasys/container-app-service-monitoring/blob/main/docs/platform-clock.md))
  polls `POST /api/v1/clock/poll` every 5 minutes with a signed "the time is
  at least T" (see [docs/api.md](docs/api.md#post-apiv1clockpoll)). T that
  agrees with the host (10 s) confirms the host time and raises the floor,
  by no more than the monotonic time since the last raise plus 10 s (never
  more than an hour) unless NTS confirms the host. On disagreement NTS
  decides who is wrong. The monitor's T never becomes trusted time on its
  own. The runtime does not police the host between polls: a host that
  blocks them is the monitor's to deal with (it quarantines an enclave
  that misses two polls in a row).
- **Quarantine.** When a poll shows a wrong host clock, no trusted time, or
  drift over 10 s, the monitor has the platform quarantine the enclave: the
  gateways refuse its app routes (503 with `Retry-After`) and keep its
  `-mgr` route, so polls still reach this API. A clean poll releases it.
- **Host wrong.** Trusted time freezes at the NTS time (never an offset from
  the host clock, which would still move at the host's pace) and the clock is
  flagged. While flagged, every 100th read refetches NTS in the background;
  the flag clears once the host is back at or above the floor and within
  10 s of NTS.
- **Host behind the floor** (by more than 1 s) is an incident: it is posted to
  the monitor's incident URL with a fresh 32-byte nonce, over the RA-TLS ALPN
  so the gateway splices it to the monitor enclave, and the monitor's Ed25519
  receipt (bytes `privasys-clock-receipt/v1`, `enclave_id`, `nonce`,
  `incident_id`, joined with `\n`) must verify under the pinned key within
  5 s. Then NTS is fetched and the clock is flagged. With no monitor pinned
  yet, incidents are logged only.
- **Incidents and polls.** What a poll finds is reported in its reply only.
  Conditions found elsewhere (host behind the floor, boot, a failed refetch)
  are sent as incidents, once per condition until it changes.
- **Fail closed.** No receipt, no NTS answer, or no majority: a trusted-time
  read returns an error, never a zero time, and every verification decision
  refuses what depended on it. Issuing is different: Caddy's RA-TLS module
  stamps leaves and quote times with the manager's issuing time (trusted time,
  or the floor while there is none), read over a root-only Unix socket
  (`/run/manager/clock.sock`, cached for at most a second). Certificates and
  evidence are always served, so the manager API and the poll stay reachable,
  and a signed poll that arrives while the clock fails closed retries NTS.

The monitor is pinned by the management service through
`PUT /api/v1/clock/config`. A swapped key can only cause NTS fetches and false
alarms, never a wrong trusted time, because the monitor only triggers checks.

## Kernel hardening (BadAML mitigation)

The disk image ships a patched Ubuntu HWE kernel with the **CVM guard** - a
downstream patch that blocks ACPI AML bytecode from accessing memory pages
marked as encrypted/private on TDX and SEV-SNP VMs.

**Background:** On confidential VMs the host VMM controls the ACPI tables
supplied to the guest. A malicious host can inject SSDT tables containing AML
bytecode that reads or writes arbitrary guest physical addresses, including
private (encrypted) pages. This was publicly documented as "BadAML" (Takekoshi
et al., ACM CCS 2025, BlackHat EU 2024). No mainline kernel fix exists as of
6.19.

**Mitigation:** The CVM guard hooks `acpi_ex_system_memory_space_handler()` and
walks the page tables for the target address before every AML memory access. If
the page's encryption bit is set (private), the access is denied with
`AE_AML_ILLEGAL_ADDRESS`. On non-CVM systems the guard is a no-op. The kernel
command line also includes `acpi_no_initrd_table_override` to prevent ACPI table
injection via the initrd.

The patched kernel is built automatically by `build/kernel/build-kernel.sh` and
installed into the image via mkosi's `PackageDirectories`. See
`build/kernel/patches/` for the patch source.

## Building

```bash
# Requires Go 1.25+ (Privasys fork with RA-TLS challenge-response support)
go build -o manager ./cmd/manager/
```

## Running

```bash
# Start the workload launcher and management API
manager serve \
  --attestation-servers https://as.privasys.org/verify \
  --ca-cert /data/ca.crt \
  --ca-key /data/ca.key \
  --machine-name prod1 \
  --hostname example.com \
  --oidc-issuer https://auth.example.com
```

See [docs/setup.md](docs/setup.md) for all flags and configuration options.

## Releases

Each tagged release publishes:

| Artifact | Description |
|----------|-------------|
| **dm-verity root hash** | SHA-256 of every byte on the read-only root filesystem — the primary code identity measurement |
| **Disk image** | Bootable TDX Confidential VM image (cloud-specific formats produced by CI) |
| **Disk tarball** | `enclave-os-virtual-VERSION.tar.gz` (GitHub Release asset) |

The dm-verity root hash is embedded in the kernel command line (`roothash=...`) and measured into **RTMR[2]** at boot (via CC MR 3). RTMR[1] (CC MR 2) measures the EFI boot path (shim and GRUB binaries). Together, a remote verifier can confirm the exact bootloader AND root filesystem by checking RTMR[1] and RTMR[2] in the TDX quote.

See [GitHub Releases](https://github.com/Privasys/enclave-os-virtual/releases) for the full list of measurements.

## Product Family

| Product | TEE | Workload Model | Repo |
|---------|-----|----------------|------|
| **Enclave OS (Mini)** | Intel SGX | WASM modules | [enclave-os-mini](https://github.com/Privasys/enclave-os-mini) |
| **Enclave OS (Virtual)** | Intel TDX / AMD SEV-SNP | OCI containers | This repo |

Both share the same RA-TLS attestation model, OID arc, and Merkle tree design.

## Security

See [SECURITY.md](SECURITY.md) for vulnerability reporting.

## License

[GNU Affero General Public License v3.0](LICENSE)
