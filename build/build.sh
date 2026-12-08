#!/bin/bash
# Build the Enclave OS (Virtual) disk image.
#
# This script:
#   0. Builds a patched kernel with CVM guard (BadAML mitigation) if needed
#   1. Cross-compiles the manager Go binary for linux/amd64
#   2. Builds Caddy with the RA-TLS module via xcaddy
#   3. Optionally bakes a manifest into the image
#   4. Fixes symlinks (Git may check them out as plain text)
#   5. Runs mkosi to build the disk image
#
# Requirements:
#   - Go 1.25+ (Privasys fork with RA-TLS)
#   - xcaddy and Caddy are pinned below (XCADDY_VERSION, CADDY_VERSION), the same
#     versions as the CI workflows, run through go run
#   - mkosi==26 (pip install mkosi==26)
#   - Must be run as root (for mkosi)
#   - Must be run on Linux (Ubuntu 24.04 recommended)
#
# Usage:
#   sudo ./build/build.sh [--manifest /path/to/manifest.yaml]
#   sudo ./build/build.sh --gpu [--manifest /path/to/manifest.yaml]
#   sudo ./build/build.sh --cloud gcp [--gpu] [--manifest /path/to/manifest.yaml]

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"
EXTRA_DIR="$SCRIPT_DIR/image/mkosi.extra"

# Parse arguments.
MANIFEST_PATH=""
GPU_VARIANT=false
CLOUD_PROFILE=""
while [[ $# -gt 0 ]]; do
    case "$1" in
        --manifest)
            MANIFEST_PATH="$2"
            shift 2
            ;;
        --gpu)
            GPU_VARIANT=true
            shift
            ;;
        --cloud)
            CLOUD_PROFILE="$2"
            shift 2
            ;;
        *)
            echo "Unknown argument: $1"
            exit 1
            ;;
    esac
done

if [ "$GPU_VARIANT" = true ]; then
    IMAGE_DIR="$SCRIPT_DIR/image-gpu"
    echo "=== Enclave OS (Virtual) GPU Image Builder ==="
else
    IMAGE_DIR="$SCRIPT_DIR/image"
    echo "=== Enclave OS (Virtual) Image Builder ==="
fi
echo "Repo root: $REPO_ROOT"
echo "Image dir: $IMAGE_DIR"
if [ -n "$CLOUD_PROFILE" ]; then
    echo "Cloud profile: $CLOUD_PROFILE"
fi

# Step 0: Download patched kernel if .debs are not present.
# Both base and GPU variants use the BadAML-patched kernel.
# The patch does NOT change the kernel ABI, so Ubuntu-signed NVIDIA
# modules load correctly with module.sig_enforce=1.
#
# CVM_KERNEL_TAG must match the cvm-images kernel-v* GitHub release
# whose ABI we want to ship. The matching nvidia-cc-v* bundle (Step 0.4)
# is also keyed by this tag, so a kernel bump and the patched-NVIDIA
# module bump are atomic.
CVM_KERNEL_TAG="${CVM_KERNEL_TAG:-kernel-v0.5.3}"
KERNEL_DEBS_DIR="$SCRIPT_DIR/kernel/debs"
if ! ls "$KERNEL_DEBS_DIR"/linux-image-*.deb 1>/dev/null 2>&1; then
    echo ""
    echo "=== Step 0: Downloading patched kernel .debs from cvm-images $CVM_KERNEL_TAG ==="
    mkdir -p "$KERNEL_DEBS_DIR"
    if ! command -v gh >/dev/null 2>&1; then
        echo "ERROR: GitHub CLI (gh) is required to download kernel .debs."
        echo "Install it with: sudo apt install gh"
        echo "Or build the kernel manually in cvm-images and copy the .debs to $KERNEL_DEBS_DIR"
        exit 1
    fi
    gh release download --repo Privasys/cvm-images --tag "$CVM_KERNEL_TAG" \
        --pattern '*.deb' --dir "$KERNEL_DEBS_DIR"
    echo "Downloaded kernel .debs:"
    ls "$KERNEL_DEBS_DIR"/*.deb
else
    echo ""
    echo "=== Step 0: Patched kernel .debs already present, skipping ==="
    ls "$KERNEL_DEBS_DIR"/*.deb
fi

# Step 0.4: Fetch matching nvidia-cc bundle (TDX CC patched NVIDIA modules).
# Built by cvm-images .github/workflows/build-nvidia-modules.yml against
# the SAME kernel-v* tag we just downloaded above (that workflow is
# triggered automatically by every kernel-v* tag for lock-step ABI).
# Bundle is unpacked into the GPU image's mkosi.extra tree at
# /usr/lib/nvidia-cc/<KVER>/{modules,firmware}/, so the patched modules
# are part of the verity-measured rootfs and there is no /data
# dependency at runtime.
if [ "$GPU_VARIANT" = true ]; then
    KVER=$(ls -1 "$KERNEL_DEBS_DIR"/linux-image-unsigned-*.deb 2>/dev/null \
        | sed -E 's|.*/linux-image-unsigned-(.*)_[^_]+_amd64\.deb|\1|' | head -1)
    if [ -z "$KVER" ]; then
        echo "ERROR: could not infer KVER from $KERNEL_DEBS_DIR"
        exit 1
    fi
    NVCC_DEST="$IMAGE_DIR/mkosi.extra/usr/lib/nvidia-cc/$KVER"
    if [ ! -f "$NVCC_DEST/modules/nvidia.ko" ]; then
        echo ""
        echo "=== Step 0.4: Fetching nvidia-cc bundle for kernel $KVER ==="
        # Resolve the matching nvidia-cc-v* tag. Convention:
        # nvidia-cc-v<NV_VER>-<KERNEL_TAG-without-prefix> e.g.
        # nvidia-cc-v595.58.03-0.2.1. Fall back to latest if the strict
        # match is missing.
        NVCC_TAG="${CVM_NVIDIA_CC_TAG:-}"
        if [ -z "$NVCC_TAG" ]; then
            KVER_SUFFIX="${CVM_KERNEL_TAG#kernel-v}"
            CANDIDATE=$(gh release list --repo Privasys/cvm-images \
                --json tagName -q '.[].tagName' \
                | grep "^nvidia-cc-v.*-${KVER_SUFFIX}\$" | head -1 || true)
            if [ -n "$CANDIDATE" ]; then
                NVCC_TAG="$CANDIDATE"
            else
                NVCC_TAG=$(gh release list --repo Privasys/cvm-images \
                    --json tagName -q '.[].tagName' \
                    | grep '^nvidia-cc-v' | head -1)
            fi
        fi
        if [ -z "$NVCC_TAG" ]; then
            echo "ERROR: no nvidia-cc-v* release found in Privasys/cvm-images"
            exit 1
        fi
        echo "Using nvidia-cc release: $NVCC_TAG"
        TMP=$(mktemp -d)
        gh release download --repo Privasys/cvm-images --tag "$NVCC_TAG" \
            --pattern 'nvidia-cc-bundle*.tar.gz' --dir "$TMP"
        BUNDLE=$(ls "$TMP"/nvidia-cc-bundle*.tar.gz | head -1)
        mkdir -p "$NVCC_DEST"
        tar -xzf "$BUNDLE" -C "$TMP"
        # Bundle layout: nvidia-cc-bundle/{modules,firmware,BUILD-INFO}
        SRC=$(dirname "$(find "$TMP" -type f -name 'nvidia.ko' | head -1)")
        SRC=$(dirname "$SRC")
        cp -a "$SRC/modules" "$NVCC_DEST/"
        cp -a "$SRC/firmware" "$NVCC_DEST/"
        [ -f "$SRC/BUILD-INFO" ] && cp "$SRC/BUILD-INFO" "$NVCC_DEST/"
        rm -rf "$TMP"
        echo "nvidia-cc bundle staged at $NVCC_DEST"
        ls -lh "$NVCC_DEST/modules/"
    else
        echo ""
        echo "=== Step 0.4: nvidia-cc bundle already staged for $KVER, skipping ==="
    fi
fi

# Step 0.5: Fetch cvm-images.
# Both base and GPU images import from cvm-images:
#   - Base: boot chain (boot.conf), common overlay (SSH, network, GCE keys,
#     volatile mounts, sysctl), and post-installation scripts (vmlinuz, GRUB).
#   - GPU: all of the above, plus NVIDIA APT pinning, prepare script,
#     cvm-runtime-init overlay, and GPU kernel command line.
#
# Pin to a specific cvm-images release tag so builds are reproducible.
# One tag serves both: a tdx-gpu-v* tag carries the whole repository.
# CI pins the same trees in build-tdx.yml and build-tdx-gpu.yml.
CVM_IMAGES_TAG="${CVM_IMAGES_TAG:-tdx-gpu-v0.6.6}"
CVM_IMAGES_DIR="$SCRIPT_DIR/cvm-images"
if [ ! -d "$CVM_IMAGES_DIR/common" ]; then
    echo ""
    echo "=== Step 0.5: Fetching cvm-images ==="
    # Try workspace layout first (monorepo / local development).
    LOCAL_CVM="$(cd "$REPO_ROOT/../.." 2>/dev/null && pwd)/infra/cvm-images"
    if [ -d "$LOCAL_CVM/common" ]; then
        ln -sfn "$LOCAL_CVM" "$CVM_IMAGES_DIR"
        echo "Linked local cvm-images: $LOCAL_CVM"
    else
        if ! command -v gh >/dev/null 2>&1; then
            echo "ERROR: GitHub CLI (gh) is required to clone cvm-images."
            exit 1
        fi
        gh repo clone Privasys/cvm-images "$CVM_IMAGES_DIR" -- --depth 1 --branch "$CVM_IMAGES_TAG"
        echo "Cloned cvm-images"
    fi
else
    echo ""
    echo "=== Step 0.5: cvm-images already present, skipping ==="
fi

# Step 1: Build the Go binary.
echo ""
echo "=== Step 1: Building manager binary ==="
GOOS=linux GOARCH=amd64 CGO_ENABLED=0 go build \
    -ldflags="-s -w" \
    -o "$EXTRA_DIR/usr/bin/manager" \
    "$REPO_ROOT/cmd/manager/"
echo "Binary built: $EXTRA_DIR/usr/bin/manager"

# Step 1b: Build the manager-bootstrap binary (Type=oneshot helper that
# fetches the CA bundle from the management-service on first boot and
# writes /data/ca.crt + /data/ca.key). Built with stock Go because it
# does not import RA-TLS / tls.ClientHelloInfo.RATLSChallenge.
echo ""
echo "=== Step 1b: Building manager-bootstrap binary ==="
mkdir -p "$EXTRA_DIR/usr/sbin"
GOOS=linux GOARCH=amd64 CGO_ENABLED=0 go build \
    -ldflags="-s -w" \
    -o "$EXTRA_DIR/usr/sbin/manager-bootstrap" \
    "$REPO_ROOT/cmd/manager-bootstrap/"
echo "Binary built: $EXTRA_DIR/usr/sbin/manager-bootstrap"

# Step 1c: Build the gpu-attest binary (NVIDIA GPU CC attestation evidence
# collector). Only RUN on the GPU image via gpu-attest.service (harmless on
# the base image). Stock Go / CGO_ENABLED=0 — it binds NVML at runtime via
# purego, so no cgo and no NVML build dependency.
echo ""
echo "=== Step 1c: Building gpu-attest binary ==="
GOOS=linux GOARCH=amd64 CGO_ENABLED=0 go build \
    -ldflags="-s -w" \
    -o "$EXTRA_DIR/usr/bin/gpu-attest" \
    "$REPO_ROOT/cmd/gpu-attest/"
echo "Binary built: $EXTRA_DIR/usr/bin/gpu-attest"

# Step 1d: Build the container-logger binary (containerd v2 logging binary;
# the shim spawns it per task to drain stdout/stderr into a capped ring on
# /data — see cmd/container-logger). Stock Go, no cgo.
echo ""
echo "=== Step 1d: Building container-logger binary ==="
GOOS=linux GOARCH=amd64 CGO_ENABLED=0 go build \
    -ldflags="-s -w" \
    -o "$EXTRA_DIR/usr/bin/privasys-container-logger" \
    "$REPO_ROOT/cmd/container-logger/"
echo "Binary built: $EXTRA_DIR/usr/bin/privasys-container-logger"

# Step 1e: Fetch kopia (pinned version + checksum; see the script).
echo ""
echo "=== Step 1e: Fetching kopia ==="
"$SCRIPT_DIR/fetch-kopia.sh" "$EXTRA_DIR"

# Step 2: Build the Caddy binary with RA-TLS module.
echo ""
echo "=== Step 2: Building Caddy with RA-TLS module ==="
RA_TLS_DIR="$REPO_ROOT/caddy/ratls"
if [ ! -d "$RA_TLS_DIR" ]; then
    echo "ERROR: RA-TLS module source not found at $RA_TLS_DIR"
    exit 1
fi
# Pinned like the CI workflows (build-tdx.yml): the TLS stack of a measured
# image never depends on whatever is newest on the build machine.
XCADDY_VERSION="${XCADDY_VERSION:-v0.4.7}"
CADDY_VERSION="${CADDY_VERSION:-v2.11.7}"
GOOS=linux GOARCH=amd64 CGO_ENABLED=0 go run "github.com/caddyserver/xcaddy/cmd/xcaddy@$XCADDY_VERSION" build "$CADDY_VERSION" \
    --with "github.com/Privasys/enclave-os-virtual/caddy/ratls=$RA_TLS_DIR" \
    --output "$EXTRA_DIR/usr/bin/caddy"
echo "Caddy built: $EXTRA_DIR/usr/bin/caddy"

# Step 3: Optionally bake in a manifest.
if [ -n "$MANIFEST_PATH" ]; then
    echo ""
    echo "=== Step 3: Baking manifest into image ==="
    mkdir -p "$EXTRA_DIR/data"
    cp "$MANIFEST_PATH" "$EXTRA_DIR/data/manifest.yaml"
    echo "Manifest copied: $MANIFEST_PATH"
else
    echo ""
    echo "=== Step 3: No manifest specified (will need to provide at runtime) ==="
fi

# Step 4: Fix symlinks (Git may check them out as plain text).
echo ""
echo "=== Step 4: Fixing symlinks ==="

# Fix symlinks in cvm-images common overlay.
COMMON_EXTRA="$CVM_IMAGES_DIR/common/mkosi.extra"
cd "$COMMON_EXTRA/etc/systemd/system"
for f in local-fs.target.wants/tmp.mount \
         local-fs.target.wants/var-log.mount \
         local-fs.target.wants/var-tmp.mount \
         multi-user.target.wants/systemd-networkd.service \
         sockets.target.wants/systemd-networkd.socket \
         sysinit.target.wants/systemd-networkd-wait-online.service; do
    if [ -f "$f" ] && [ ! -L "$f" ]; then
        target=$(cat "$f" | tr -d '\r\n')
        rm "$f"
        ln -s "$target" "$f"
        echo "  Fixed symlink (common): $f -> $target"
    fi
done

# Fix resolv.conf symlink in common.
if [ -f "$COMMON_EXTRA/etc/resolv.conf" ] && [ ! -L "$COMMON_EXTRA/etc/resolv.conf" ]; then
    target=$(cat "$COMMON_EXTRA/etc/resolv.conf" | tr -d '\r\n')
    rm "$COMMON_EXTRA/etc/resolv.conf"
    ln -s "$target" "$COMMON_EXTRA/etc/resolv.conf"
    echo "  Fixed symlink (common): resolv.conf -> $target"
fi

# Fix symlinks in Enclave OS overlay.
cd "$EXTRA_DIR/etc/systemd/system"
for f in local-fs.target.wants/home.mount \
         multi-user.target.wants/data.mount \
         multi-user.target.wants/luks-data.service \
         multi-user.target.wants/containerd.service \
         multi-user.target.wants/manager.service \
         multi-user.target.wants/caddy.service \
         multi-user.target.wants/container-volumes.service \
         multi-user.target.wants/preemption-watcher.service; do
    if [ -f "$f" ] && [ ! -L "$f" ]; then
        target=$(cat "$f" | tr -d '\r\n')
        rm "$f"
        ln -s "$target" "$f"
        echo "  Fixed symlink: $f -> $target"
    fi
done

# Fix GPU-specific symlinks (in cvm-images overlay).
if [ "$GPU_VARIANT" = true ] && [ -d "$CVM_IMAGES_DIR/images/tdx-gpu/mkosi.extra" ]; then
    GPU_WANTS="$CVM_IMAGES_DIR/images/tdx-gpu/mkosi.extra/etc/systemd/system/multi-user.target.wants"
    if [ -d "$GPU_WANTS" ]; then
        cd "$GPU_WANTS"
        for f in nvidia-persistenced.service; do
            if [ -f "$f" ] && [ ! -L "$f" ]; then
                target=$(cat "$f" | tr -d '\r\n')
                rm "$f"
                ln -s "$target" "$f"
                echo "  Fixed symlink: $f -> $target"
            fi
        done
    fi
fi
cd "$IMAGE_DIR"

# Step 5: Build the disk image with mkosi.
echo ""
echo "=== Step 5: Building disk image with mkosi ==="
cd "$IMAGE_DIR"
MKOSI_ARGS=""
if [ -n "$CLOUD_PROFILE" ]; then
    MKOSI_ARGS="--profile $CLOUD_PROFILE"
fi
mkosi $MKOSI_ARGS build

echo ""
echo "=== Build complete ==="
ls -lh "$IMAGE_DIR"/enclave-os-virtual*.raw 2>/dev/null || echo "(No .raw file found - check mkosi output above)"
