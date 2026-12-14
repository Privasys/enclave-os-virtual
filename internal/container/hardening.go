package container

import (
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/containerd/containerd/v2/contrib/seccomp"
	"github.com/containerd/containerd/v2/pkg/oci"
	"github.com/opencontainers/runtime-spec/specs-go"
)

// droppedCapabilities are removed from every app container. CAP_NET_RAW would
// let an app craft frames to the bridge gateway addressed to another app; the
// FORWARD drop (network.forwardDrops) closes that path, and without raw
// sockets an app cannot even try. Costs ping inside apps.
var droppedCapabilities = []string{"CAP_NET_RAW"}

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
