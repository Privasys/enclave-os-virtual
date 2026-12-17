package container

import (
	"context"
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/containerd/containerd/v2/contrib/seccomp"
	"github.com/containerd/containerd/v2/core/containers"
	"github.com/containerd/containerd/v2/pkg/oci"
	"github.com/opencontainers/runtime-spec/specs-go"
)

// droppedCapabilities are removed from every app container. CAP_NET_RAW would
// let an app craft frames to the bridge gateway addressed to another app; the
// FORWARD drop (network.forwardDrops) closes that path, and without raw
// sockets an app cannot even try. Costs ping inside apps.
//
// CAP_SYS_ADMIN and CAP_DAC_READ_SEARCH are not in containerd's defaults, and
// are dropped here all the same, so a change of defaults cannot hand them
// out: either would let an app's root get past the mask over the runtime's
// directory on its volume (unmount it, or open_by_handle_at beneath it).
var droppedCapabilities = []string{"CAP_NET_RAW", "CAP_SYS_ADMIN", "CAP_DAC_READ_SEARCH"}

// appHardening are the spec options every app container gets on top of the
// image's own configuration: no raw sockets, and containerd's RuntimeDefault
// seccomp profile. Without a filter every syscall is reachable by an app's
// root, which without user-namespace remapping is the TD's root: io_uring,
// namespace creation and the rest of the kernel surface a co-tenant escape
// would start from. The profile allows namespace creation only with
// CAP_SYS_ADMIN, which no app container holds, and has no io_uring. It
// applies to every app, GPU apps included; no manifest can turn it off.
func appHardening() []oci.SpecOpts {
	return []oci.SpecOpts{
		oci.WithDroppedCapabilities(droppedCapabilities),
		withDroppedAmbient(droppedCapabilities),
		seccomp.WithDefaultProfile(),
	}
}

// requireSeccompSpec refuses a container spec that carries no seccomp filter,
// checked on the spec containerd stored, before any process exists.
func requireSeccompSpec(s *specs.Spec) error {
	if s == nil || s.Linux == nil || s.Linux.Seccomp == nil || len(s.Linux.Seccomp.Syscalls) == 0 {
		return fmt.Errorf("the container spec carries no seccomp filter")
	}
	return nil
}

// seccompStatusPath is where a process's seccomp mode is read; tests replace it.
var seccompStatusPath = func(pid int) string { return fmt.Sprintf("/proc/%d/status", pid) }

// seccompWait bounds how long a started process may take to reach its
// filter: runc installs it just before exec, after the task is started.
var seccompWait = 2 * time.Second

// requireSeccompRunning refuses a started process that is not under a
// seccomp filter (mode 2): the self-check that the spec was honoured.
func requireSeccompRunning(pid int) error {
	deadline := time.Now().Add(seccompWait)
	mode := ""
	for {
		raw, err := os.ReadFile(seccompStatusPath(pid))
		if err != nil {
			return fmt.Errorf("reading the process's seccomp mode: %w", err)
		}
		for _, line := range strings.Split(string(raw), "\n") {
			if v, ok := strings.CutPrefix(line, "Seccomp:"); ok {
				mode = strings.TrimSpace(v)
			}
		}
		if mode == "2" {
			return nil
		}
		if time.Now().After(deadline) {
			return fmt.Errorf("the process runs without a seccomp filter (mode %q)", mode)
		}
		time.Sleep(50 * time.Millisecond)
	}
}

// MaskedDataStore is the runtime's own directory on an app's volume (the
// usage-insights store, internal/insights), masked inside the container: an
// empty read-only filesystem is laid over it after the volume is mounted, so
// the app, root included and without CAP_SYS_ADMIN, can neither read, list,
// replace nor unmount it. The runtime makes sure the directory exists before
// the container starts (insights.PrepareDir), or the mask would be skipped.
const MaskedDataStore = "/data/.privasys"

// withMaskedDataStore adds MaskedDataStore to the spec's masked paths, after
// containerd's own, when the container mounts a volume at /data.
func withMaskedDataStore(volumes []string) oci.SpecOpts {
	return func(_ context.Context, _ oci.Client, _ *containers.Container, s *specs.Spec) error {
		if !mountsData(volumes) {
			return nil
		}
		if s.Linux == nil {
			s.Linux = &specs.Linux{}
		}
		for _, p := range s.Linux.MaskedPaths {
			if p == MaskedDataStore {
				return nil
			}
		}
		s.Linux.MaskedPaths = append(s.Linux.MaskedPaths, MaskedDataStore)
		return nil
	}
}

// mountsData reports whether a volume list mounts something at /data.
func mountsData(volumes []string) bool {
	for _, v := range volumes {
		parts := strings.SplitN(v, ":", 3)
		if len(parts) >= 2 && parts[1] == "/data" {
			return true
		}
	}
	return false
}

// requireMaskedDataStore refuses a stored spec that mounts /data but does not
// mask the runtime's directory on it.
func requireMaskedDataStore(volumes []string, s *specs.Spec) error {
	if !mountsData(volumes) {
		return nil
	}
	if s != nil && s.Linux != nil {
		for _, p := range s.Linux.MaskedPaths {
			if p == MaskedDataStore {
				return nil
			}
		}
	}
	return fmt.Errorf("the container spec does not mask %s", MaskedDataStore)
}

// withDroppedAmbient removes caps from the ambient set too, which
// oci.WithDroppedCapabilities leaves alone. The kernel would drop an ambient
// capability that is no longer permitted and inheritable anyway; this keeps
// the spec itself free of them.
func withDroppedAmbient(caps []string) oci.SpecOpts {
	return func(_ context.Context, _ oci.Client, _ *containers.Container, s *specs.Spec) error {
		if s.Process == nil || s.Process.Capabilities == nil {
			return nil
		}
		var keep []string
		for _, c := range s.Process.Capabilities.Ambient {
			drop := false
			for _, d := range caps {
				if c == d {
					drop = true
				}
			}
			if !drop {
				keep = append(keep, c)
			}
		}
		s.Process.Capabilities.Ambient = keep
		return nil
	}
}
