// Package volume manages per-container encrypted storage using LVM + LUKS2.
//
// Each container that requests persistent encrypted storage gets its own
// LVM Logical Volume (LV) on the "containers" Volume Group (VG), formatted
// with LUKS2 + AEAD integrity.  The decrypted block device is mounted at
// /run/containers/<name> and bind-mounted into the container's rootfs via
// the existing Volumes mechanism.
//
// # Disk layout
//
//	GPT partition "containers"   (by-partlabel)
//	  └── LVM PV  →  VG "containers"
//	        ├── LV "vol-<name>"  →  LUKS2  → ext4  →  /run/containers/<name>
//	        ├── LV "vol-<name>"  →  ...
//	        └── (free space for future containers)
//
// # Key management
//
// Volume keys are either:
//   - Supplied by the operator in the LoadRequest ("byok:<fingerprint>"),
//     where <fingerprint> is the hex SHA-256 of the raw key bytes, or
//   - Randomly generated inside the enclave ("generated").
//
// Keys are never persisted to the OS data partition — they exist only in
// TEE memory while the container is loaded.
//
// # Thread safety
//
// The caller (launcher) holds a mutex during Load/Unload, so volume
// operations are not called concurrently for the same container name.
package volume

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"syscall"
	"time"
	"unsafe"

	"go.uber.org/zap"
)

const (
	// VGName is the LVM Volume Group name for container volumes.
	VGName = "containers"

	// MountBase is the directory under which container volumes are mounted.
	MountBase = "/run/containers"
	// HolderViewBase holds the runtime's private, writable views of app
	// volumes (one per container), never propagated into a container: a
	// holder folder the container sees read-only stays writable for the
	// runtime's own work. Released by Close before the volume is unmounted.
	HolderViewBase = "/run/manager/holders-rw"

	// DefaultSize is the default LV size when none is specified.
	DefaultSize = "1G"
)

// Manager handles per-container encrypted volume lifecycle.
type Manager struct {
	log *zap.Logger
}

// NewManager creates a new volume Manager.
func NewManager(log *zap.Logger) *Manager {
	return &Manager{log: log.Named("volume")}
}

// VolumeInfo describes the state of a provisioned container volume.
type VolumeInfo struct {
	// Name is the container name this volume belongs to.
	Name string

	// KeyOrigin is "byok:<fingerprint>" or "generated".
	// The fingerprint is the hex SHA-256 of the raw key bytes.
	KeyOrigin string

	// MountPath is the host path where the volume is mounted.
	MountPath string

	// LVName is the LVM logical volume name (e.g. "vol-myapp").
	LVName string

	// FormattedAt is when this call gave the volume a new, empty filesystem.
	// Zero: it was attached with what it held.
	FormattedAt time.Time

	// WasOpen and WasMounted say the volume was already open, or mounted,
	// before this call: a caller that gives up leaves it so.
	WasOpen, WasMounted bool
}

// IsVGReady returns true if the "containers" VG exists and is available.
func (m *Manager) IsVGReady() bool {
	cmd := exec.Command("vgs", "--noheadings", "-o", "vg_name", VGName)
	cmd.Env = lvmEnv(os.Environ(), "vgs")
	return cmd.Run() == nil
}

// Create provisions (or re-attaches to) a per-container encrypted volume:
//
//	First time:
//	  1. Create an LVM LV in the "containers" VG
//	  2. Format it with LUKS2 + dm-integrity (hmac-sha256)
//	  3. Open (decrypt) the LUKS volume
//	  4. Create an ext4 filesystem
//	  5. Mount at /run/containers/<name>
//
//	Subsequent (after manager restart / host reboot — registry replay):
//	  • LV already exists → skip step 1
//	  • mapper already open (manager restart only) → reuse, skip step 3
//	  • ext4 already present → skip mkfs (step 4)
//	  • mount already there → reuse, skip step 5
//
// This idempotency is REQUIRED for self-healing: on host reboot the LV
// persists on disk, the registry replays the LoadRequest with the same
// `storage_key`, and we must reattach to the existing encrypted volume
// rather than wipe it.  Wiping would also defeat the whole point of
// persistent /data.
//
// If key is empty, a random 256-bit key is generated (enclave-generated).
// Returns VolumeInfo describing the (re)attached volume.
// lvremoveAudit removes a per-container LV, loudly. Every per-container volume
// deletion is logged at WARN so accidental data loss is always traceable in the
// journal (these calls are rollbacks after a volume-creation step failed).
func (m *Manager) lvremoveAudit(lvPath string) {
	m.log.Warn("removing per-container LV (rollback after volume-creation failure)",
		zap.String("lv", lvPath))
	_ = run("lvremove", "-f", lvPath)
}

// Reserve allocates the LV for a container WITHOUT touching its contents, so a
// caller can secure capacity before it commits to anything harder to undo (the
// vault DEK: creating a key we then cannot back with an LV poisons the handle
// forever — see Config.BeforeProvision). Idempotent: an existing LV is left
// exactly as it is.
//
// A reserved-but-unformatted LV is safe to leave behind: it carries markReserved
// (formatmark.go), so the next attempt formats it in place.
func (m *Manager) Reserve(name, size string) error {
	if err := ValidName(name); err != nil {
		return err
	}
	if size == "" {
		size = DefaultSize
	}
	lvName := "vol-" + name
	lvPath := "/dev/" + VGName + "/" + lvName
	if _, err := os.Stat(lvPath); err == nil {
		return nil
	}
	if err := run("lvcreate", "-L", size, "-n", lvName, "--addtag", markReserved, VGName, "-y"); err != nil {
		// Same just-in-time growth retry as Create: the pool may not yet have
		// grown into a disk the cloud-ops agent already resized.
		m.log.Warn("reserve: lvcreate failed — rescanning the containers pool for a grown disk and retrying",
			zap.String("lv", lvName), zap.String("size", size), zap.Error(err))
		m.growPool()
		if err := run("lvcreate", "-L", size, "-n", lvName, "--addtag", markReserved, VGName, "-y"); err != nil {
			return fmt.Errorf("volume: reserve %q: lvcreate failed (pool exhausted? grow the containers disk via cloud-ops, it is picked up automatically): %w", name, err)
		}
	}
	m.log.Info("reserved LV ahead of key provisioning",
		zap.String("container", name), zap.String("lv", lvName), zap.String("size", size))
	return nil
}

// Exists reports whether the container has a volume (LV) on this host.
func (m *Manager) Exists(name string) bool {
	if ValidName(name) != nil {
		return false
	}
	_, err := os.Stat("/dev/" + VGName + "/vol-" + name)
	return err == nil
}

// HoldsData reports whether the container's LV may hold data. Only an LV that
// does not exist, or one that cryptsetup definitively calls "not LUKS" AND that
// is marked as never formatted (formatmark.go), holds none. An invalid name
// never holds data (no path is built from it). It fails closed: any failure of
// a check (I/O error, busy device, missing binary) is returned with true.
func (m *Manager) HoldsData(name string) (bool, error) {
	return holdsData(m.Exists(name),
		func() (headerState, error) { return probeHeader("/dev/" + VGName + "/vol-" + name) },
		func() (mark, error) { return readMark("vol-" + name) }, name)
}

// luksProbe runs `cryptsetup isLuks`; tests replace it.
var luksProbe = func(lvPath string) error { return run("cryptsetup", "isLuks", lvPath) }

// notLuksExit is cryptsetup's exit code for "the device is not LUKS".
const notLuksExit = 1

func holdsData(exists bool, header func() (headerState, error), readMark func() (mark, error), name string) (bool, error) {
	if !exists {
		return false, nil
	}
	h, err := header()
	if err != nil {
		return true, fmt.Errorf("volume: %q counts as holding data: %w", name, err)
	}
	if h == headerPresent {
		return true, nil
	}
	mk, err := readMark()
	if err != nil {
		return true, fmt.Errorf("volume: %q counts as holding data: %w", name, err)
	}
	if mk != markIsReserved {
		return true, fmt.Errorf("volume: %q counts as holding data: it has no readable LUKS header and is not marked as never formatted", name)
	}
	return false, nil
}

// hasExt4 reports whether the opened volume carries an ext4 superblock.
//
// The read is O_DIRECT and confined to the first 4KiB: buffered I/O would pull
// the page through the cache and readahead could touch never-written sectors,
// which on dm-integrity is a hard EIO. A failed read is returned as an error:
// it is what a filesystem that was never written gives, and also what a
// damaged sector gives, and only the format mark tells them apart (mayMakeFS).
func hasExt4(mapperPath string) (bool, error) {
	f, err := os.OpenFile(mapperPath, os.O_RDONLY|syscall.O_DIRECT, 0)
	if err != nil {
		return false, err
	}
	defer f.Close()
	// O_DIRECT needs a block-aligned buffer; over-allocate and slice to a
	// 4096-aligned offset.
	raw := make([]byte, 8192)
	off := 0
	if a := uintptr(unsafe.Pointer(&raw[0])) % 4096; a != 0 {
		off = int(4096 - a)
	}
	buf := raw[off : off+4096]
	if _, err := io.ReadFull(f, buf); err != nil {
		return false, err
	}
	return hasExt4Magic(buf), nil
}

// hasExt4Magic reports whether head (the leading bytes of a volume) carries the
// ext4 superblock magic: 0xEF53, little-endian, at s_magic — offset 0x38 within
// the superblock, which itself begins 1024 bytes into the device.
func hasExt4Magic(head []byte) bool {
	const sbOffset, magicOffset = 1024, 0x38
	if len(head) < sbOffset+magicOffset+2 {
		return false
	}
	return binary.LittleEndian.Uint16(head[sbOffset+magicOffset:]) == 0xEF53
}

// expectExisting=true means the DEK was reconstructed from the constellation
// (the key already existed), so an on-disk LV MUST be present to reattach. If it
// is absent, Create refuses rather than mkfs'ing a fresh empty volume — that
// would silently mask data loss. Pass false on a first deploy (key freshly
// created), where a fresh volume is correct.
//
// keyProven=false means nothing yet shows that key is the right one (too few
// vaults answered to compare their shares). It may open a volume that has a
// header, which then proves it; it never formats one, since nothing would test
// the key and the volume could be lost with it.
func (m *Manager) Create(name, size, key string, expectExisting, keyProven bool) (*VolumeInfo, error) {
	if err := ValidName(name); err != nil {
		return nil, err
	}
	if size == "" {
		size = DefaultSize
	}

	lvName := "vol-" + name
	mapperName := "container-" + name
	mountPath := MountBase + "/" + name
	lvPath := "/dev/" + VGName + "/" + lvName
	mapperPath := "/dev/mapper/" + mapperName

	m.log.Info("creating encrypted volume",
		zap.String("container", name),
		zap.String("lv", lvName),
		zap.String("size", size),
	)

	// Determine key origin.
	var keyOrigin string
	if key == "" {
		// Generate random 256-bit key.
		raw, err := randomKey()
		if err != nil {
			return nil, fmt.Errorf("volume: failed to generate key: %w", err)
		}
		key = raw
		keyOrigin = "generated"
	} else {
		fingerprint := sha256.Sum256([]byte(key))
		keyOrigin = fmt.Sprintf("byok:%x", fingerprint)
	}

	// 1. Create the LV (skip if already present from a previous incarnation, or
	//    reserved by Reserve ahead of key provisioning).
	lvExisted := false
	if _, err := os.Stat(lvPath); err == nil {
		lvExisted = true
		m.log.Info("LV already exists — reattaching", zap.String("lv", lvName))
	} else {
		// Data-loss guard (fail closed): the key was reconstructed, so data was
		// expected here, but the LV is gone. Do NOT create a fresh empty volume
		// — that would silently mask the loss. Surface it loudly instead.
		if expectExisting {
			m.log.Error("vault-backed volume expected existing data but its LV is absent — refusing to create an empty volume",
				zap.String("container", name), zap.String("lv", lvName))
			return nil, fmt.Errorf("volume: %q expects existing data (key reconstructed) but LV %s is absent — refusing to create an empty volume that would mask data loss", name, lvName)
		}
		if !keyProven && key != "" {
			return nil, m.refuseUnproven(name)
		}
		if err := run("lvcreate", "-L", size, "-n", lvName, "--addtag", markReserved, VGName, "-y"); err != nil {
			// The pool may simply not have grown into a disk the cloud-ops
			// agent already resized: rescan the PV's device and pvresize,
			// then retry once. Capacity is bought just-in-time (GCP-side PD
			// resize is online); this is the in-guest half.
			m.log.Warn("lvcreate failed — rescanning the containers pool for a grown disk and retrying",
				zap.String("lv", lvName), zap.String("size", size), zap.Error(err))
			m.growPool()
			if err := run("lvcreate", "-L", size, "-n", lvName, "--addtag", markReserved, VGName, "-y"); err != nil {
				return nil, fmt.Errorf("volume: lvcreate failed (pool exhausted? grow the containers disk via cloud-ops, it is picked up automatically): %w", err)
			}
		}
	}

	// 2. LUKS format: an LV this call created, or one found with no header AND
	// marked as never formatted (left by Reserve, or by a create that died
	// before luksFormat). Anything else without a readable header is refused:
	// that is also what a damaged or unreadable disk looks like.
	lvFormatted := false
	lvMark := markIsReserved
	if lvExisted {
		var err error
		if lvMark, err = readMark(lvName); err != nil {
			return nil, m.refuse(name, lvName, err)
		}
		header, herr := probeHeader(lvPath)
		format, err := mayFormat(header, herr, lvMark)
		if err != nil {
			return nil, m.refuse(name, lvName, err)
		}
		lvFormatted = !format
	}
	// A key generated just now can never open a header that already exists:
	// that header holds someone's data (an earlier app of the same name, or
	// this app's last generation). Refuse before touching it or any mapping
	// open on it, so a same-name app never mounts another's data.
	if keyOrigin == "generated" && lvFormatted {
		m.log.Error("an encrypted volume already exists under this name and the key was generated just now — refusing to open or reuse it",
			zap.String("container", name), zap.String("lv", lvName))
		return nil, fmt.Errorf("volume: %q already has an encrypted volume, and a freshly generated key cannot be its key; the volume is left as it is (delete it via the volumes API to discard it)", name)
	}
	if !lvFormatted && !keyProven && keyOrigin != "generated" {
		return nil, m.refuseUnproven(name)
	}
	if lvExisted && !lvFormatted {
		m.log.Warn("LV exists and is marked as never formatted (reserved, or a previous create was interrupted before luksFormat) — formatting it now",
			zap.String("container", name), zap.String("lv", lvName))
	}
	//
	// NOTE: aes-xts-plain64 is NOT an AEAD cipher; cryptsetup rejects
	// `--integrity aead` with "Cipher aes-xts-plain64 (key size 512 bits)
	// is not available". Use `--integrity hmac-sha256` instead, which
	// gives per-sector authenticated encryption via dm-integrity tags.
	// (Same fix as the host data partition luks-setup script.)
	if !lvFormatted {
		if err := runStdin(key, "cryptsetup", append(append([]string{"luksFormat"}, luksFormatArgs...), lvPath)...); err != nil {
			// Clean up only what this call created. An LV found on disk
			// stays, still marked, and the next attempt formats it.
			if !lvExisted {
				m.lvremoveAudit(lvPath)
			}
			return nil, fmt.Errorf("volume: luksFormat failed: %w", err)
		}
	}

	// A header is there now. No filesystem is made before the mark says so.
	if lvMark == markIsReserved {
		if err := setNoFS(lvName); err != nil {
			if !lvExisted {
				m.lvremoveAudit(lvPath)
			}
			return nil, fmt.Errorf("volume: record that %q has a header and no filesystem: %w", name, err)
		}
		lvMark = markIsNoFS
	}

	// 3. Open LUKS (skip if mapper already exists from prior open).
	//
	// A LUKS-headered LV that this key cannot open FAILS CLOSED, always, even
	// when the key was freshly created: a header is never presumed to belong
	// to a discarded key generation and reformatted. "Every vault reported
	// the handle absent" is exactly what a transient vault outage, a
	// directory or addressing slip, or a half-migrated constellation also
	// produce, while the data behind the header is intact and recoverable the
	// moment the vaults answer again. The LUKS header
	// itself is the strongest evidence there IS data; destroying it on a
	// key-fetch anomaly is the one outcome the vault architecture exists to
	// prevent.
	//
	// A stranded app has a deliberate way out: the owner deletes the volume
	// (DELETE /api/v1/volumes/{id} on mgmt → DELETE /api/v1/volumes/{name}
	// here) and redeploys — a deliberate, audited act of data destruction,
	// not a side effect of a deploy.
	mapperExisted := false
	if _, err := os.Stat(mapperPath); err == nil {
		mapperExisted = true
		// An open volume is reused only with a key that opens its header,
		// whatever the key's origin: a key from another app, group or
		// generation would otherwise mount data it cannot open. The mapping is
		// left open, never mounted: it may be in use, and closing it loses
		// nothing that refusing does not already protect.
		if err := testKey(lvPath, key); err != nil {
			return nil, fmt.Errorf("volume: %q is open, and this key does not open its header; the volume is left as it is: %w", name, err)
		}
		m.log.Info("LUKS mapper already open — reusing", zap.String("mapper", mapperName))
	} else {
		if err := runStdin(key, "cryptsetup", "luksOpen",
			lvPath, mapperName, "--key-file=-",
		); err != nil {
			if !lvExisted {
				// We created this LV moments ago and formatted it with this
				// very key; an open failure here is a genuine cryptsetup
				// problem, and the empty LV is safe to clean up.
				m.lvremoveAudit(lvPath)
				return nil, fmt.Errorf("volume: luksOpen failed: %w", err)
			}
			if !expectExisting {
				m.log.Error("existing LUKS volume cannot be opened with a key the vaults reported as new, failing closed (the header proves data exists). Either the deploy named a stale key handle (the key moved to a new handle or group), or the vaults did not return the handle (outage or addressing). To deliberately discard the volume, delete it via the volumes API and redeploy",
					zap.String("container", name), zap.String("lv", lvName), zap.Error(err))
				return nil, fmt.Errorf("volume: %q has an existing encrypted volume that the key named by this deploy cannot open: refusing to touch it. The vaults reported that key handle as absent, so either the deploy named a stale handle (the key moved to a new handle or vault group: redeploy with the current one) or the vaults did not return it (outage or addressing: retry once they are healthy). The data is intact; to deliberately DISCARD it instead, delete the volume via the volumes API and redeploy", name)
			}
			return nil, fmt.Errorf("volume: luksOpen failed: %w", err)
		}
	}

	// 4. Create the ext4 filesystem on a volume just formatted, or on one
	// marked as never having had one (a create that died between luksFormat
	// and the end of mkfs opens perfectly and mounts never). Without the mark,
	// a volume whose filesystem is absent or unreadable is refused: one damaged
	// sector at its start gives the same answer, and mkfs would empty it.
	needsFS := !lvFormatted
	if !needsFS {
		hasFS, ferr := hasExt4(mapperPath)
		var err error
		if needsFS, err = mayMakeFS(hasFS, ferr, lvMark); err != nil {
			if !mapperExisted {
				_ = run("cryptsetup", "luksClose", mapperName)
			}
			return nil, m.refuse(name, lvName, err)
		}
		if needsFS {
			m.log.Warn("volume is marked as never having had a filesystem (a previous create was interrupted) — creating it now",
				zap.String("container", name), zap.String("lv", lvName))
		} else if lvMark != markNone {
			// The filesystem was finished and only the mark was left behind.
			if err := clearMarks(lvName); err != nil {
				if !mapperExisted {
					_ = run("cryptsetup", "luksClose", mapperName)
				}
				return nil, fmt.Errorf("volume: remove the format mark of %q: %w", name, err)
			}
		}
	}
	var formattedAt time.Time
	if needsFS {
		// dm-integrity discipline: a READ of any never-written sector is a
		// hard EIO (INTEGRITY AEAD ERROR), and several things read sectors
		// mkfs never wrote — udev/blkid probe the fresh mapper for
		// signatures at the device HEAD and TAIL (GPT backup, RAID
		// superblocks), mke2fs scans for an existing filesystem, and block
		// readahead pulls unwritten neighbours. A failed read poisons the
		// device mapping and mkfs's final flush reports EIO (the full-device
		// format wipe does not cover these regions on large volumes).
		// Neutralise every reader:
		//   - zero the probe-sensitive head+tail (16MiB each) so signature
		//     scans read initialised sectors;
		//   - settle udev so its probe completes before mkfs opens;
		//   - readahead off for the mkfs run;
		//   - mkfs -F skips the existing-filesystem scan, nodiscard skips
		//     the rejected BLKDISCARD, lazy_*_init=0 writes everything ext4
		//     reads back later.
		m.initIntegrityEdges(mapperPath)
		label := name
		if len(label) > 16 {
			label = label[:16]
		}
		// -D (direct I/O) is the load-bearing flag: buffered mkfs does
		// sub-page writes (1KiB backup superblocks), and the page cache
		// READS the containing page first — a read of never-written
		// integrity sectors, EIO. Direct I/O never touches the page cache:
		// no RMW reads, no readahead (buffered, the AEAD errors land at the
		// backup-superblock offsets).
		mkfs := func() error {
			return run("mkfs.ext4", "-F", "-D", "-L", label,
				"-E", "nodiscard,lazy_itable_init=0,lazy_journal_init=0", mapperPath)
		}
		if err := mkfs(); err != nil {
			// One retry after the device settles: the very first volume on a
			// freshly booted host can lose a race with an early-boot reader
			// whose failed read of unwritten integrity sectors (EILSEQ)
			// poisons the device mapping; the identical mkfs succeeds moments
			// later.
			m.log.Warn("mkfs failed — settling and retrying once",
				zap.String("mapper", mapperName), zap.Error(err))
			_ = run("udevadm", "settle", "--timeout=10")
			if err := mkfs(); err != nil {
				if !mapperExisted {
					_ = run("cryptsetup", "luksClose", mapperName)
				}
				if !lvExisted {
					m.lvremoveAudit(lvPath)
				}
				return nil, fmt.Errorf("volume: mkfs.ext4 failed: %w", err)
			}
		}
		if err := commitFS(lvName, mapperPath); err != nil {
			if !mapperExisted {
				_ = run("cryptsetup", "luksClose", mapperName)
			}
			if !lvExisted {
				m.lvremoveAudit(lvPath)
			}
			return nil, fmt.Errorf("volume: %q: %w", name, err)
		}
		formattedAt = now().UTC()
		m.log.Warn("volume given a NEW, EMPTY filesystem",
			zap.String("container", name), zap.String("lv", lvName))
	}

	// 4b. Converge a pending grow while the volume is open and NOT mounted: a
	// volume resized since its last attach only grew its LV (the inner layers
	// need the key, which only exists here). On LUKS2 with integrity the
	// grow is offline by nature: the dm-crypt mapping can only take the
	// larger integrity device by being opened again.
	if lvExisted && !isMountpoint(mountPath) {
		m.growBeforeMount(name, lvPath, mapperName, mapperPath, key)
	}

	// 5. Mount (skip if already mounted).
	if err := os.MkdirAll(mountPath, 0700); err != nil {
		if !mapperExisted {
			_ = run("cryptsetup", "luksClose", mapperName)
		}
		if !lvExisted {
			m.lvremoveAudit(lvPath)
		}
		return nil, fmt.Errorf("volume: failed to create mount point: %w", err)
	}
	wasMounted := isMountpoint(mountPath)
	if !wasMounted {
		if err := run("mount", mapperPath, mountPath); err != nil {
			if !mapperExisted {
				_ = run("cryptsetup", "luksClose", mapperName)
			}
			if !lvExisted {
				m.lvremoveAudit(lvPath)
			}
			return nil, fmt.Errorf("volume: mount failed: %w", err)
		}
	} else {
		m.log.Info("mountpoint already mounted — reusing", zap.String("path", mountPath))
	}

	// 6. A volume without an integrity layer grows online here, now that it
	// is mounted (cryptsetup resize, then resize2fs; cheap no-ops when
	// nothing changed). An integrity-protected one grew in 4b.
	if lvExisted && !hasIntegrityLayer(mapperName) {
		m.growInnerLayers(mapperName, mapperPath, key)
	}

	m.log.Info("encrypted volume ready",
		zap.String("container", name),
		zap.String("mount", mountPath),
		zap.String("key_origin", keyOrigin),
		zap.Bool("reattached", lvExisted),
	)

	return &VolumeInfo{
		Name:      name,
		KeyOrigin: keyOrigin,
		MountPath: mountPath,
		LVName:    lvName,

		FormattedAt: formattedAt,
		WasOpen:     mapperExisted,
		WasMounted:  wasMounted,
	}, nil
}

// initIntegrityEdges makes a fresh dm-crypt+dm-integrity mapper safe to probe
// and mkfs: zero the first and last 16MiB (the regions signature scanners
// read), wait for udev's own probe of the new device to finish, and switch
// readahead off so sequential writes don't drag unwritten neighbours into the
// page cache. Best-effort: mkfs surfaces the real failure if any step fell
// short.
func (m *Manager) initIntegrityEdges(mapperPath string) {
	const edge = 16 // MiB
	if err := run("dd", "if=/dev/zero", "of="+mapperPath, "bs=1M", fmt.Sprintf("count=%d", edge), "conv=fsync"); err != nil {
		m.log.Warn("integrity head zero failed", zap.String("dev", mapperPath), zap.Error(err))
	}
	// Tail: byte-exact. A MiB-truncated seek leaves the final partial MiB
	// unwritten — exactly where the GPT-backup probe reads (fra-4's AEAD
	// error sat in that truncated remainder). Seek in bytes to size-16MiB
	// and let dd write through to the true device end.
	out, err := exec.Command("blockdev", "--getsize64", mapperPath).CombinedOutput()
	if err != nil {
		m.log.Warn("blockdev --getsize64 failed; skipping tail zero", zap.String("dev", mapperPath), zap.Error(err))
	} else if sizeBytes, perr := strconv.ParseInt(strings.TrimSpace(string(out)), 10, 64); perr == nil {
		edgeBytes := int64(edge) * 1024 * 1024
		if sizeBytes > 2*edgeBytes {
			if err := run("dd", "if=/dev/zero", "of="+mapperPath, "bs=1M",
				"oflag=seek_bytes", fmt.Sprintf("seek=%d", sizeBytes-edgeBytes),
				fmt.Sprintf("count=%d", edge), "conv=fsync"); err != nil {
				m.log.Warn("integrity tail zero failed", zap.String("dev", mapperPath), zap.Error(err))
			}
		}
	}
	// Let udev's probe of the new mapper finish BEFORE mkfs opens the device,
	// so a probe-triggered read error is not attributed to mkfs's session.
	_ = run("udevadm", "settle", "--timeout=10")
	if err := run("blockdev", "--setra", "0", mapperPath); err != nil {
		m.log.Warn("readahead off failed", zap.String("dev", mapperPath), zap.Error(err))
	}
}

// isMountpoint returns true if `path` is a mount point.
func isMountpoint(path string) bool {
	out, err := exec.Command("mountpoint", "-q", path).CombinedOutput()
	if err == nil {
		return true
	}
	// `mountpoint` returns 1 when not a mountpoint; any other error is
	// treated as "not a mountpoint" (e.g. tool missing). The captured
	// output is intentionally discarded.
	_ = out
	return false
}

// Close unmounts and locks a container's encrypted volume without
// removing the LV.  This is used during container unload.
func (m *Manager) Close(name string) error {
	if err := ValidName(name); err != nil {
		return err
	}
	mountPath := MountBase + "/" + name
	mapperName := "container-" + name

	m.log.Info("closing encrypted volume",
		zap.String("container", name),
	)

	// The runtime's private view of the volume and any read-only holder
	// binds keep the filesystem busy: release them first, or luksClose
	// fails and the volume can never be closed.
	viewPath := HolderViewBase + "/" + name
	if err := run("umount", "-l", viewPath); err == nil {
		_ = os.Remove(viewPath)
	}
	// Unmount, submounts (read-only holder binds) included.
	if err := run("umount", "-R", mountPath); err != nil {
		m.log.Warn("umount failed (may already be unmounted)", zap.Error(err))
	}
	_ = os.Remove(mountPath)

	// Close LUKS.
	if err := run("cryptsetup", "luksClose", mapperName); err != nil {
		return fmt.Errorf("volume: luksClose failed: %w", err)
	}

	return nil
}

// Remove closes and destroys a container's encrypted volume completely.
// The LV is removed — all data is permanently lost.
func (m *Manager) Remove(name string) error {
	if err := ValidName(name); err != nil {
		return err
	}
	// Idempotent: an already-absent LV is the desired end state, not an error
	// (the platform retries volume deletion after partial failures, and a
	// retry must converge instead of failing on "Failed to find logical
	// volume").
	if _, err := os.Stat("/dev/" + VGName + "/vol-" + name); err != nil {
		m.log.Info("volume already absent — remove is a no-op", zap.String("container", name))
		return nil
	}
	if err := m.Close(name); err != nil {
		// Log but continue with LV removal.
		m.log.Warn("close failed during remove, continuing with LV removal",
			zap.String("container", name), zap.Error(err))
	}

	lvPath := "/dev/" + VGName + "/vol-" + name

	m.log.Info("removing logical volume",
		zap.String("container", name),
		zap.String("lv", lvPath),
	)

	if err := run("lvremove", "-f", lvPath); err != nil {
		return fmt.Errorf("volume: lvremove failed: %w", err)
	}

	return nil
}

// growInnerLayers extends the dm-crypt mapping and the ext4 filesystem to the
// (possibly grown) LV. LUKS2 `cryptsetup resize` needs the volume KEY (it
// re-authorises the mapping; without it the tool prompts and fails with
// "Nothing to read on input"), so the reliable convergence point is the
// attach path in Create, where the key is in hand. Passing key="" attempts a
// keyless resize (works when the volume key sits in the kernel keyring) and
// otherwise leaves the grow for the next attach. resize2fs grows ext4 ONLINE
// while mounted. All steps are no-ops when nothing changed; best-effort — a
// failed grow leaves the volume at its old usable size for a later retry.
func (m *Manager) growInnerLayers(mapperName, mapperPath, key string) {
	var err error
	if key != "" {
		err = runStdin(key, "cryptsetup", "resize", mapperName, "--key-file=-")
	} else {
		err = run("cryptsetup", "resize", mapperName)
	}
	if err != nil {
		m.log.Warn("cryptsetup resize failed (a pending grow converges on the next attach)",
			zap.String("mapper", mapperName), zap.Error(err))
		return
	}
	if err := run("resize2fs", mapperPath); err != nil {
		m.log.Warn("resize2fs failed", zap.String("mapper", mapperName), zap.Error(err))
	}
}

// integrityName is the dm-integrity device cryptsetup puts under a LUKS2
// mapping formatted with --integrity.
func integrityName(mapperName string) string { return mapperName + "_dif" }

// hasIntegrityLayer reports whether mapperName sits on a dm-integrity device.
func hasIntegrityLayer(mapperName string) bool {
	_, err := os.Stat("/dev/mapper/" + integrityName(mapperName))
	return err == nil
}

// growBeforeMount grows an open, unmounted volume to its LV, when the LV grew.
//
// cryptsetup cannot resize an active LUKS2 mapping with integrity ("Unsupported
// parameters"), and the integrity device keeps the size its superblock
// records, so a grown LV never reached the filesystem. Proven on the
// production kernel and cryptsetup 2.7:
//
//  1. reload the integrity device with its own table at its current length:
//     the kernel recomputes the sectors the larger LV provides and records them
//     in the superblock (dm status, field 5);
//  2. reload it at that length;
//  3. close and reopen the LUKS mapping with the key, so dm-crypt maps it all;
//  4. zero the new area with direct writes: dm-integrity refuses a read of a
//     never-written sector (EIO), and a probe, readahead or resize2fs would
//     read there, exactly as initIntegrityEdges guards a fresh volume;
//  5. e2fsck -f -p, then resize2fs offline. Offline because an online resize
//     needs free space to start, and a volume is often grown because it is
//     full.
//
// Best-effort: any failure leaves the volume at its old usable size, mounted as
// before, and the grow is tried again on the next attach. The integrity table
// carries its keys; it is read and written through stdin and never logged.
func (m *Manager) growBeforeMount(name, lvPath, mapperName, mapperPath, key string) {
	if !hasIntegrityLayer(mapperName) {
		return
	}
	dif := integrityName(mapperName)
	table, err := output("dmsetup", "table", "--showkeys", dif)
	if err != nil {
		m.log.Warn("grow: cannot read the integrity table", zap.String("container", name), zap.Error(errors.New(firstLine(err.Error()))))
		return
	}
	table = strings.TrimSpace(table)
	cur, err := tableLength(table)
	if err != nil {
		m.log.Warn("grow: unexpected integrity table", zap.String("container", name), zap.Error(err))
		return
	}
	if err := reloadTable(dif, table); err != nil {
		m.log.Warn("grow: integrity reload failed", zap.String("container", name), zap.Error(err))
		return
	}
	status, err := output("dmsetup", "status", dif)
	if err != nil {
		m.log.Warn("grow: cannot read the integrity status", zap.String("container", name), zap.Error(err))
		return
	}
	provided, err := providedSectors(status)
	if err != nil {
		m.log.Warn("grow: unexpected integrity status", zap.String("container", name), zap.Error(err))
		return
	}
	if provided <= cur {
		return // the LV did not grow
	}
	grown, err := withTableLength(table, provided)
	if err != nil {
		m.log.Warn("grow: cannot size the integrity table", zap.String("container", name), zap.Error(err))
		return
	}
	if err := reloadTable(dif, grown); err != nil {
		m.log.Warn("grow: integrity grow failed", zap.String("container", name), zap.Error(err))
		return
	}
	if err := run("cryptsetup", "luksClose", mapperName); err != nil {
		m.log.Warn("grow: close before reopen failed", zap.String("container", name), zap.Error(err))
		return
	}
	if err := runStdin(key, "cryptsetup", "luksOpen", lvPath, mapperName, "--key-file=-"); err != nil {
		// The key opened this header a moment ago; a failure here is a
		// device problem, and the attach fails at mount as it would have.
		m.log.Error("grow: reopen failed", zap.String("container", name), zap.Error(err))
		return
	}
	if err := zeroRange(mapperPath, cur*512, provided*512); err != nil {
		m.log.Warn("grow: zeroing the new area failed; the filesystem keeps its size", zap.String("container", name), zap.Error(err))
		return
	}
	if err := run("e2fsck", "-f", "-p", mapperPath); err != nil {
		// Exit 1 means errors were corrected; anything above leaves the
		// filesystem as it is, unresized.
		var ee *exec.ExitError
		if !errors.As(err, &ee) || ee.ExitCode() != 1 {
			m.log.Warn("grow: e2fsck did not pass; the filesystem keeps its size", zap.String("container", name), zap.Error(err))
			return
		}
	}
	if err := run("resize2fs", mapperPath); err != nil {
		m.log.Warn("grow: resize2fs failed", zap.String("container", name), zap.Error(err))
		return
	}
	m.log.Info("volume grown to its LV",
		zap.String("container", name),
		zap.Int64("from_sectors", cur),
		zap.Int64("to_sectors", provided))
}

// tableLength is the length (field 2, in sectors) of a one-line dm table.
func tableLength(table string) (int64, error) {
	f := strings.Fields(table)
	if len(f) < 4 || f[2] != "integrity" || strings.Contains(table, "\n") {
		return 0, errors.New("not a one-line integrity table")
	}
	return strconv.ParseInt(f[1], 10, 64)
}

// withTableLength is table with its length set to n sectors.
func withTableLength(table string, n int64) (string, error) {
	f := strings.Fields(table)
	if _, err := tableLength(table); err != nil {
		return "", err
	}
	f[1] = strconv.FormatInt(n, 10)
	return strings.Join(f, " "), nil
}

// providedSectors reads provided_data_sectors from a dm-integrity status line
// ("<start> <length> integrity <mismatches> <provided> <recalculating>").
func providedSectors(status string) (int64, error) {
	f := strings.Fields(status)
	if len(f) < 5 || f[2] != "integrity" {
		return 0, fmt.Errorf("not an integrity status: %d fields", len(f))
	}
	return strconv.ParseInt(f[4], 10, 64)
}

// reloadTable loads table into dev and makes it live. The table goes through
// stdin, never argv, as it carries the integrity keys.
func reloadTable(dev, table string) error {
	if err := run("dmsetup", "suspend", dev); err != nil {
		return err
	}
	if err := runStdin(table+"\n", "dmsetup", "reload", dev); err != nil {
		_ = run("dmsetup", "resume", dev)
		return fmt.Errorf("dmsetup reload %s failed", dev)
	}
	return run("dmsetup", "resume", dev)
}

// zeroRange writes zeros over [from, to) bytes of dev with direct I/O, so no
// read of a never-written sector happens. Both ends are 4096-aligned (the
// volumes' sector size).
func zeroRange(dev string, from, to int64) error {
	if from%4096 != 0 || to%4096 != 0 || to < from {
		return fmt.Errorf("unaligned range %d-%d", from, to)
	}
	f, err := os.OpenFile(dev, os.O_WRONLY|syscall.O_DIRECT, 0)
	if err != nil {
		return err
	}
	defer f.Close()
	const chunk = 1 << 20
	raw := make([]byte, chunk+4096)
	off := 0
	if a := uintptr(unsafe.Pointer(&raw[0])) % 4096; a != 0 {
		off = int(4096 - a)
	}
	buf := raw[off : off+chunk]
	for pos := from; pos < to; {
		n := int64(chunk)
		if to-pos < n {
			n = to - pos
		}
		if _, err := f.WriteAt(buf[:n], pos); err != nil {
			return err
		}
		pos += n
	}
	return f.Sync()
}

// output runs a command and returns its stdout.
func output(name string, args ...string) (string, error) {
	cmd := exec.Command(name, args...)
	cmd.Env = lvmEnv(os.Environ(), name)
	var out, errb bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &errb
	if err := cmd.Run(); err != nil {
		return "", fmt.Errorf("%s %s: %w: %s", name, strings.Join(args, " "), err, strings.TrimSpace(errb.String()))
	}
	return out.String(), nil
}

func firstLine(s string) string {
	if i := strings.IndexByte(s, '\n'); i >= 0 {
		return s[:i]
	}
	return s
}

// Resize grows a container volume's LV to `size` (an absolute lvextend size,
// e.g. "50G"; grow-only — lvextend refuses to shrink). When the volume is
// attached (mapper open), the encrypted mapping and filesystem grow online in
// the same call; a detached volume grows its LV now and the inner layers
// converge on the next attach (they need the key, which only exists while the
// container is loaded).
func (m *Manager) Resize(name, size string) error {
	if err := ValidName(name); err != nil {
		return err
	}
	lvName := "vol-" + name
	lvPath := "/dev/" + VGName + "/" + lvName
	mapperName := "container-" + name
	mapperPath := "/dev/mapper/" + mapperName
	if _, err := os.Stat(lvPath); err != nil {
		return fmt.Errorf("volume: %q has no LV on this host", name)
	}
	// A same-size extend is a no-op request, not an error (retries after a
	// partially-applied resize land here).
	lvextendOK := func(err error) bool {
		return err == nil || strings.Contains(err.Error(), "matches existing size")
	}
	if err := run("lvextend", "-L", size, lvPath); !lvextendOK(err) {
		// The pool may need to grow into an agent-resized disk first.
		m.log.Warn("lvextend failed — rescanning the containers pool and retrying",
			zap.String("lv", lvName), zap.String("size", size), zap.Error(err))
		m.growPool()
		if err := run("lvextend", "-L", size, lvPath); !lvextendOK(err) {
			return fmt.Errorf("volume: lvextend failed (pool exhausted? grow the containers disk via cloud-ops): %w", err)
		}
	}
	if hasIntegrityLayer(mapperName) {
		// An integrity-protected volume grows only while it is open and
		// unmounted, with its key (growBeforeMount): the app's next attach,
		// a restart or redeploy, brings the filesystem to the new size.
		m.log.Info("volume LV resized; the filesystem grows at the app's next attach",
			zap.String("container", name), zap.String("size", size))
		return nil
	}
	if _, err := os.Stat(mapperPath); err == nil {
		// Keyless attempt: succeeds when the LUKS2 volume key is in the
		// kernel keyring; otherwise the grow converges on the next attach
		// (Create's step 6, which holds the key).
		m.growInnerLayers(mapperName, mapperPath, "")
	}
	m.log.Info("volume resized", zap.String("container", name), zap.String("size", size))
	return nil
}

// Usage describes one LV on the containers VG, with filesystem usage when the
// volume is currently mounted (a detached volume's usage is unknowable without
// its key — the platform reports its provisioned size only).
type Usage struct {
	LVName  string `json:"lv_name"`
	SizeMB  int64  `json:"size_mb"`
	Mounted bool   `json:"mounted"`
	UsedMB  *int64 `json:"used_mb,omitempty"`
	AvailMB *int64 `json:"avail_mb,omitempty"`
}

// List returns every LV on the containers VG with usage where mounted.
func (m *Manager) List() ([]Usage, error) {
	cmd := exec.Command("lvs", "--noheadings", "--units", "m", "--nosuffix",
		"-o", "lv_name,lv_size", "--select", "vg_name="+VGName)
	cmd.Env = lvmEnv(os.Environ(), "lvs")
	out, err := cmd.CombinedOutput()
	if err != nil {
		return nil, fmt.Errorf("volume: lvs: %w\n%s", err, string(out))
	}
	var vols []Usage
	for _, line := range strings.Split(string(out), "\n") {
		fields := strings.Fields(line)
		if len(fields) < 2 || isSnapshotLV(fields[0]) {
			// Backup snapshots are transient and not volumes of their own.
			continue
		}
		sizeMB, _ := strconv.ParseFloat(fields[1], 64)
		u := Usage{LVName: fields[0], SizeMB: int64(sizeMB)}
		mountPath := MountBase + "/" + strings.TrimPrefix(fields[0], "vol-")
		var st syscall.Statfs_t
		if isMountpoint(mountPath) && syscall.Statfs(mountPath, &st) == nil {
			u.Mounted = true
			bs := int64(st.Bsize)
			total := int64(st.Blocks) * bs / (1024 * 1024)
			avail := int64(st.Bavail) * bs / (1024 * 1024)
			used := total - int64(st.Bfree)*bs/(1024*1024)
			u.UsedMB, u.AvailMB = &used, &avail
		}
		vols = append(vols, u)
	}
	return vols, nil
}

// ---------------------------------------------------------------------------
// Key rotation (KEK re-wrap)
// ---------------------------------------------------------------------------
//
// The volume key handed in by the caller is a LUKS2 keyslot passphrase, NOT
// the cipher key on disk: the data is encrypted under the LUKS2 master key
// (generated at luksFormat, wrapped in the header). So rotating the key is a
// re-wrap, not a re-encrypt — add the new passphrase to a free keyslot, then
// kill the slot holding the old one. The master key, and therefore the data,
// never moves; the operation is online (it touches the LUKS header on the LV,
// not the active dm-crypt mapping), so the volume may stay mounted throughout.
// See the key-rotation design.

// AddKey adds newKey to a free LUKS keyslot on the container's volume,
// authorising the change with existingKey. After this call BOTH keys unlock
// the volume — the caller advances any key pointer here, then RemoveKey's the
// old one, so no single failure can leave the volume unopenable.
//
// Both keys are passed to cryptsetup over pipes exposed to the child as
// /proc/self/fd/3 (existing) and /proc/self/fd/4 (new); key material is never
// written to a file (even tmpfs). cryptsetup reads each fd as a key file
// verbatim (no newline stripping — matching how the volume was formatted from
// stdin in Create).
func (m *Manager) AddKey(name, existingKey, newKey string) error {
	if err := ValidName(name); err != nil {
		return err
	}
	lvPath := "/dev/" + VGName + "/vol-" + name
	if _, err := os.Stat(lvPath); err != nil {
		return fmt.Errorf("volume: AddKey: LV %s not present: %w", lvPath, err)
	}
	m.log.Info("adding LUKS keyslot (key rotation)", zap.String("container", name))
	return runCryptsetupTwoKeys(existingKey, newKey,
		"luksAddKey",
		lvPath,
		"/proc/self/fd/4",            // new key to add (positional)
		"--key-file=/proc/self/fd/3", // existing key (authorises the change)
		"--batch-mode",
	)
}

// RemoveKey kills the LUKS keyslot that `key` unlocks on the container's
// volume. Used to retire the old key after AddKey + the pointer advance.
// ErrKeyOpensNothing: no slot holds it, so nothing was removed. An add that
// was sent twice may have left the key in several slots: all of them go. The
// last slot of a header is never removed (ErrLastKeySlot): without it nothing
// opens the volume again.
func (m *Manager) RemoveKey(name, key string) error {
	if err := ValidName(name); err != nil {
		return err
	}
	lvPath := "/dev/" + VGName + "/vol-" + name
	if _, err := os.Stat(lvPath); err != nil {
		return fmt.Errorf("volume: RemoveKey: LV %s not present: %w", lvPath, err)
	}
	m.log.Info("removing LUKS keyslot (key rotation)", zap.String("container", name))
	for removed := false; ; removed = true {
		if err := RefuseLastKeySlot(lvPath); err != nil {
			// A key that opens nothing is not what the last slot holds.
			if terr := testKey(lvPath, key); errors.Is(terr, ErrKeyOpensNothing) {
				if removed {
					return nil
				}
				return terr
			}
			return fmt.Errorf("volume: RemoveKey %q: %w", name, err)
		}
		err := KeyAnswer(runStdin(key, "cryptsetup", "luksRemoveKey", lvPath, "--key-file=-", "--batch-mode"))
		if removed && errors.Is(err, ErrKeyOpensNothing) {
			return nil
		}
		if err != nil {
			return err
		}
	}
}

// ErrLastKeySlot: the header has one usable slot left, and it stays.
var ErrLastKeySlot = errors.New("volume: only one key slot is left on the header")

// RefuseLastKeySlot refuses the removal of a key slot of device's LUKS2 header
// unless at least two slots open the volume. cryptsetup itself asks a person
// before it removes the last one, and asks nobody in batch mode.
func RefuseLastKeySlot(device string) error {
	out, err := output("cryptsetup", "luksDump", "--dump-json-metadata", device)
	if err != nil {
		return fmt.Errorf("count the key slots: %w", err)
	}
	n, err := volumeKeySlots([]byte(out))
	if err != nil {
		return fmt.Errorf("count the key slots: %w", err)
	}
	if n < 2 {
		return ErrLastKeySlot
	}
	return nil
}

// volumeKeySlots counts the slots that open the volume in a LUKS2 header's
// JSON: those a digest of a segment names. An unbound slot opens nothing.
func volumeKeySlots(header []byte) (int, error) {
	var h struct {
		Keyslots map[string]json.RawMessage `json:"keyslots"`
		Digests  map[string]struct {
			Keyslots []string `json:"keyslots"`
			Segments []string `json:"segments"`
		} `json:"digests"`
	}
	if err := json.Unmarshal(header, &h); err != nil {
		return 0, err
	}
	slots := map[string]bool{}
	for _, d := range h.Digests {
		if len(d.Segments) == 0 {
			continue
		}
		for _, s := range d.Keyslots {
			if _, ok := h.Keyslots[s]; ok {
				slots[s] = true
			}
		}
	}
	return len(slots), nil
}

// Rekey re-wraps the volume's master key from oldKey to newKey in one call
// (AddKey then RemoveKey). The live rotation flow does NOT use this — it splits
// the two halves around the key-pointer advance so a crash mid-rotation always
// leaves the volume openable (see the key-rotation design). Rekey is the
// single-call convenience for tests and for callers that own both ends.
func (m *Manager) Rekey(name, oldKey, newKey string) error {
	if err := ValidName(name); err != nil {
		return err
	}
	if err := m.AddKey(name, oldKey, newKey); err != nil {
		return fmt.Errorf("volume: rekey add: %w", err)
	}
	if err := m.RemoveKey(name, oldKey); err != nil {
		// The new slot is in place; the volume still opens with newKey. The
		// stale old slot is harmless but should be retried.
		return fmt.Errorf("volume: rekey remove old (new key is live; retry retire): %w", err)
	}
	return nil
}

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

// randomKey generates a 256-bit random key encoded as base64.
func randomKey() (string, error) {
	f, err := os.Open("/dev/urandom")
	if err != nil {
		return "", err
	}
	defer f.Close()

	buf := make([]byte, 32)
	if _, err := f.Read(buf); err != nil {
		return "", err
	}

	// Use hex encoding for simplicity (cryptsetup reads raw bytes from stdin).
	return fmt.Sprintf("%x", buf), nil
}

// run executes a command and returns an error with combined output on failure.
//
// For LVM commands (lvcreate, lvremove, vgs, pvs), if LVM_SYSTEM_DIR is not
// already set in the environment, point it at /run/lvm-conf so that the LVM
// archive/backup directories live on a writable tmpfs (the root filesystem
// is read-only erofs in production, which makes the default
// /etc/lvm/{archive,backup} unwritable and causes lvcreate to fail with
// "Internal error: Failed command did not use log_error" / status 5).
// The /run/lvm-conf directory is provisioned by container-volumes.service.
// growPool picks up an out-of-band resize of the containers pool disk (the
// cloud-ops agent grows the PD online on the cloud side): rescan each of the
// VG's physical devices so the kernel sees the new size, then pvresize so LVM
// can allocate from it. Best-effort — the caller retries lvcreate and reports
// the real failure if capacity is still short.
func (m *Manager) growPool() {
	cmd := exec.Command("pvs", "--noheadings", "-o", "pv_name", "--select", "vg_name="+VGName)
	cmd.Env = lvmEnv(os.Environ(), "pvs")
	out, err := cmd.CombinedOutput()
	if err != nil {
		m.log.Warn("growPool: pvs failed", zap.Error(err), zap.String("out", string(out)))
		return
	}
	for _, pv := range strings.Fields(string(out)) {
		// Strip a PARTITION suffix only — bare-disk PVs keep their full name.
		// NVMe partitions end in pN (nvme0n1p1 -> nvme0n1); a bare NVMe
		// namespace (nvme0n2) must NOT be touched (the old TrimRight of all
		// trailing digits mangled it to "nvme0n", so the rescan path never
		// existed on c3 machines, which attach PDs as NVMe). SCSI-style
		// partitions end in digits (sdb1 -> sdb); bare sdX has none.
		base := strings.TrimPrefix(pv, "/dev/")
		if strings.HasPrefix(base, "nvme") {
			if i := strings.LastIndexByte(base, 'p'); i > 0 && !strings.ContainsAny(base[i+1:], "abcdefghijklmnopqrstuvwxyz") && base[i+1:] != "" {
				base = base[:i]
			}
		} else {
			base = strings.TrimRight(base, "0123456789")
		}
		// Ask the kernel to re-read the device size. SCSI exposes a per-device
		// rescan; NVMe only has a controller-level namespace rescan (the
		// device/ symlink points at the controller, which carries it).
		for _, f := range []string{"rescan", "rescan_controller"} {
			p := "/sys/class/block/" + base + "/device/" + f
			if err := os.WriteFile(p, []byte("1"), 0o200); err == nil {
				m.log.Info("growPool: device rescan", zap.String("path", p))
				break
			}
		}
		if err := run("pvresize", pv); err != nil {
			m.log.Warn("growPool: pvresize failed", zap.String("pv", pv), zap.Error(err))
		} else {
			m.log.Info("growPool: pvresize ok", zap.String("pv", pv))
		}
	}
}

func run(name string, args ...string) error {
	cmd := exec.Command(name, args...)
	cmd.Env = lvmEnv(os.Environ(), name)
	out, err := cmd.CombinedOutput()
	if err != nil {
		return fmt.Errorf("%s %s: %w\n%s", name, strings.Join(args, " "), err, string(out))
	}
	return nil
}

// runStdin executes a command with data written to stdin.
func runStdin(stdin string, name string, args ...string) error {
	cmd := exec.Command(name, args...)
	cmd.Env = lvmEnv(os.Environ(), name)
	cmd.Stdin = strings.NewReader(stdin)
	out, err := cmd.CombinedOutput()
	if err != nil {
		return fmt.Errorf("%s %s: %w\n%s", name, strings.Join(args, " "), err, string(out))
	}
	return nil
}

// runCryptsetupTwoKeys runs `cryptsetup` with two distinct keys delivered over
// pipes, never the filesystem. The child receives the read ends as fd 3 (the
// existing/authorising key) and fd 4 (the new key); the command refers to them
// as /proc/self/fd/3 and /proc/self/fd/4. cryptsetup treats a non-seekable fd
// keyfile exactly like stdin (`--key-file=-`): it reads to EOF without newline
// stripping, so the bytes must match how the slot was originally written.
func runCryptsetupTwoKeys(existingKey, newKey string, args ...string) error {
	oldR, oldW, err := os.Pipe()
	if err != nil {
		return fmt.Errorf("pipe (existing key): %w", err)
	}
	newR, newW, err := os.Pipe()
	if err != nil {
		oldR.Close()
		oldW.Close()
		return fmt.Errorf("pipe (new key): %w", err)
	}

	cmd := exec.Command("cryptsetup", args...)
	cmd.Env = os.Environ()
	// ExtraFiles[0] -> child fd 3 (existing), ExtraFiles[1] -> child fd 4 (new).
	cmd.ExtraFiles = []*os.File{oldR, newR}
	var out bytes.Buffer
	cmd.Stdout = &out
	cmd.Stderr = &out

	if err := cmd.Start(); err != nil {
		oldR.Close()
		oldW.Close()
		newR.Close()
		newW.Close()
		return fmt.Errorf("cryptsetup start: %w", err)
	}
	// The child holds its own dup'd read ends now; close ours so the writes
	// below are the only holders and EOF propagates when we finish.
	oldR.Close()
	newR.Close()

	// Write each key (no trailing newline) and close the write end to signal
	// EOF to cryptsetup.
	_, e1 := io.WriteString(oldW, existingKey)
	c1 := oldW.Close()
	_, e2 := io.WriteString(newW, newKey)
	c2 := newW.Close()

	werr := cmd.Wait()
	if werr != nil {
		return fmt.Errorf("cryptsetup %s: %w\n%s", strings.Join(args, " "), werr, out.String())
	}
	for _, e := range []error{e1, c1, e2, c2} {
		if e != nil {
			return fmt.Errorf("feed key material: %w", e)
		}
	}
	return nil
}

// lvmEnv augments env with LVM_SYSTEM_DIR=/run/lvm-conf for LVM tools when
// not already set. Non-LVM tools get env unchanged.
func lvmEnv(env []string, name string) []string {
	switch name {
	case "lvcreate", "lvremove", "lvextend", "lvchange", "lvs", "vgcreate", "vgs", "pvcreate", "pvs", "pvresize", "vgextend":
	default:
		return env
	}
	for _, kv := range env {
		if strings.HasPrefix(kv, "LVM_SYSTEM_DIR=") {
			return env
		}
	}
	return append(env, "LVM_SYSTEM_DIR=/run/lvm-conf")
}

// ErrKeyOpensNothing: the header was read and no slot of it holds the key. Any
// other failure (a busy or unreadable device, no memory) says nothing about
// the key.
var ErrKeyOpensNothing = errors.New("volume: no slot of the header holds this key")

// noKeyExit is cryptsetup's exit status for a wrong passphrase.
const noKeyExit = 2

// KeyAnswer names cryptsetup's definite "no slot holds this key".
func KeyAnswer(err error) error {
	var ee *exec.ExitError
	if errors.As(err, &ee) && ee.ExitCode() == noKeyExit {
		return fmt.Errorf("%w: %w", ErrKeyOpensNothing, err)
	}
	return err
}

// testKey reports whether key opens lvPath's LUKS header, without opening
// the volume.
func testKey(lvPath, key string) error {
	return KeyAnswer(runStdin(key, "cryptsetup", "open", "--test-passphrase", "--key-file=-", lvPath))
}

// IsOpen reports whether a container's volume is open (its mapping exists).
func (m *Manager) IsOpen(name string) bool {
	if ValidName(name) != nil {
		return false
	}
	_, err := os.Stat("/dev/mapper/container-" + name)
	return err == nil
}

// TestKey reports whether key opens the header of a container's volume,
// without opening or changing anything.
func (m *Manager) TestKey(name, key string) error {
	if err := ValidName(name); err != nil {
		return err
	}
	lvPath := "/dev/" + VGName + "/vol-" + name
	h, err := probeHeader(lvPath)
	if err != nil {
		return fmt.Errorf("volume: %q: %w", name, err)
	}
	if h == headerAbsent {
		return fmt.Errorf("volume: %q has no LUKS header to test", name)
	}
	return testKey(lvPath, key)
}

// Release unmounts a container's volume but leaves it open: its key stays
// in the kernel, so the data stays readable even when the key can no longer
// be rebuilt from its group. A later load reuses the open volume after
// testing its key against the header (Create); Remove still deletes it.
func (m *Manager) Release(name string) error {
	if err := ValidName(name); err != nil {
		return err
	}
	mountPath := MountBase + "/" + name
	viewPath := HolderViewBase + "/" + name
	if err := run("umount", "-l", viewPath); err == nil {
		_ = os.Remove(viewPath)
	}
	if err := run("umount", "-R", mountPath); err != nil {
		m.log.Warn("umount failed (may already be unmounted)", zap.Error(err))
	}
	_ = os.Remove(mountPath)
	m.log.Warn("volume left open on purpose: its key could not be rebuilt, or the stop asked to keep it",
		zap.String("container", name))
	return nil
}
