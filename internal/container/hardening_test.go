package container

import (
	"context"
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/containerd/containerd/v2/core/containers"
	"github.com/containerd/containerd/v2/pkg/namespaces"
	"github.com/containerd/containerd/v2/pkg/oci"
	"github.com/opencontainers/runtime-spec/specs-go"
)

// An app container never holds CAP_NET_RAW, in any capability set, while the
// other defaults stay.
func TestAppHardeningDropsNetRaw(t *testing.T) {
	defaults := []string{"CAP_CHOWN", "CAP_NET_BIND_SERVICE", "CAP_NET_RAW", "CAP_KILL"}
	s := &specs.Spec{Linux: &specs.Linux{}, Process: &specs.Process{Capabilities: &specs.LinuxCapabilities{
		Bounding:  slices.Clone(defaults),
		Effective: slices.Clone(defaults),
		Permitted: slices.Clone(defaults),
	}}}
	for _, opt := range appHardening() {
		if err := opt(context.Background(), nil, nil, s); err != nil {
			t.Fatal(err)
		}
	}
	c := s.Process.Capabilities
	for name, set := range map[string][]string{"bounding": c.Bounding, "effective": c.Effective, "permitted": c.Permitted} {
		if slices.Contains(set, "CAP_NET_RAW") {
			t.Errorf("%s set keeps CAP_NET_RAW: %v", name, set)
		}
		if !slices.Contains(set, "CAP_NET_BIND_SERVICE") {
			t.Errorf("%s set lost an unrelated capability: %v", name, set)
		}
	}
}

// Manager.Create must apply appHardening: a container spec built without it
// keeps CAP_NET_RAW (0f85595 shipped the options unapplied). Building the real
// spec needs a containerd image, so this checks the call in Create's body.
func TestCreateAppliesAppHardening(t *testing.T) {
	fset := token.NewFileSet()
	f, err := parser.ParseFile(fset, "container.go", nil, 0)
	if err != nil {
		t.Fatal(err)
	}
	for _, d := range f.Decls {
		fn, ok := d.(*ast.FuncDecl)
		if !ok || fn.Name.Name != "Create" || fn.Recv == nil {
			continue
		}
		found := false
		ast.Inspect(fn.Body, func(n ast.Node) bool {
			if call, ok := n.(*ast.CallExpr); ok {
				if id, ok := call.Fun.(*ast.Ident); ok && id.Name == "appHardening" {
					found = true
				}
			}
			return !found
		})
		if !found {
			t.Fatal("Manager.Create does not apply appHardening()")
		}
		return
	}
	t.Fatal("Manager.Create not found in container.go")
}

// Every app container gets a seccomp filter, and the stored-spec check
// refuses a spec without one.
func TestAppHardeningAddsSeccomp(t *testing.T) {
	s := &specs.Spec{Process: &specs.Process{Capabilities: &specs.LinuxCapabilities{}}, Linux: &specs.Linux{}}
	if requireSeccompSpec(s) == nil {
		t.Fatal("a spec without a filter passed")
	}
	for _, opt := range appHardening() {
		if err := opt(context.Background(), nil, nil, s); err != nil {
			t.Fatal(err)
		}
	}
	if err := requireSeccompSpec(s); err != nil {
		t.Fatalf("hardened spec: %v", err)
	}
	if s.Linux.Seccomp.DefaultAction != specs.ActErrno {
		t.Errorf("default action %q, want errno", s.Linux.Seccomp.DefaultAction)
	}
	for _, sc := range s.Linux.Seccomp.Syscalls {
		for _, n := range sc.Names {
			if strings.HasPrefix(n, "io_uring") {
				t.Errorf("io_uring allowed: %v", sc)
			}
		}
	}
	if requireSeccompSpec(nil) == nil || requireSeccompSpec(&specs.Spec{}) == nil {
		t.Fatal("an empty spec passed")
	}
}

// The running self-check accepts only seccomp mode 2.
func TestRequireSeccompRunning(t *testing.T) {
	dir := t.TempDir()
	prev, prevWait := seccompStatusPath, seccompWait
	t.Cleanup(func() { seccompStatusPath, seccompWait = prev, prevWait })
	seccompWait = 100 * time.Millisecond
	for mode, ok := range map[string]bool{"2": true, "0": false, "1": false} {
		p := filepath.Join(dir, "status-"+mode)
		if err := os.WriteFile(p, []byte("Name:\tapp\nNoNewPrivs:\t1\nSeccomp:\t"+mode+"\nSeccomp_filters:\t1\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		seccompStatusPath = func(int) string { return p }
		if err := requireSeccompRunning(1); (err == nil) != ok {
			t.Errorf("mode %s: %v", mode, err)
		}
	}
	seccompStatusPath = func(int) string { return filepath.Join(dir, "absent") }
	if requireSeccompRunning(1) == nil {
		t.Error("an unreadable status passed")
	}
}

// An app with a volume at /data has the runtime's directory on it masked, in
// the spec built and in the one checked before start; one without has none.
func TestMaskedDataStore(t *testing.T) {
	vols := []string{"/run/containers/app:/data"}
	s := &specs.Spec{Linux: &specs.Linux{MaskedPaths: []string{"/proc/kcore"}}}
	if err := withMaskedDataStore(vols)(context.Background(), nil, nil, s); err != nil {
		t.Fatal(err)
	}
	if len(s.Linux.MaskedPaths) != 2 || s.Linux.MaskedPaths[0] != "/proc/kcore" || s.Linux.MaskedPaths[1] != MaskedDataStore {
		t.Fatalf("masked paths %v", s.Linux.MaskedPaths)
	}
	// Idempotent.
	_ = withMaskedDataStore(vols)(context.Background(), nil, nil, s)
	if len(s.Linux.MaskedPaths) != 2 {
		t.Fatalf("added twice: %v", s.Linux.MaskedPaths)
	}
	if err := requireMaskedDataStore(vols, s); err != nil {
		t.Fatal(err)
	}
	if err := requireMaskedDataStore(vols, &specs.Spec{Linux: &specs.Linux{MaskedPaths: []string{"/proc/kcore"}}}); err == nil {
		t.Fatal("a spec without the mask passed")
	}
	if err := requireMaskedDataStore(vols, nil); err == nil {
		t.Fatal("no spec passed")
	}
	// No /data volume: nothing to mask, nothing required.
	bare := &specs.Spec{Linux: &specs.Linux{}}
	_ = withMaskedDataStore(nil)(context.Background(), nil, nil, bare)
	if len(bare.Linux.MaskedPaths) != 0 || requireMaskedDataStore(nil, bare) != nil {
		t.Fatalf("an app without a volume: %v", bare.Linux.MaskedPaths)
	}
	if mountsData([]string{"/x:/datas"}) || !mountsData([]string{"/x:/data:ro"}) {
		t.Fatal("mountsData")
	}
	if MaskedDataStore != "/data/.privasys" {
		t.Fatal("the mask and the store's directory differ")
	}
}

// From containerd's real default spec, an app container holds neither
// CAP_SYS_ADMIN nor CAP_DAC_READ_SEARCH in any capability set: either would
// get an app's root past the mask over the runtime's directory on its volume
// (unmount, or open_by_handle_at). Pinned so a change of defaults is caught.
func TestAppContainerHoldsNoMaskBypassCapability(t *testing.T) {
	ctx := namespaces.WithNamespace(context.Background(), "test")
	s, err := oci.GenerateSpec(ctx, nil, &containers.Container{ID: "app"})
	if err != nil {
		t.Fatal(err)
	}
	// As if a default had changed: both handed out everywhere.
	c := s.Process.Capabilities
	for _, set := range []*[]string{&c.Bounding, &c.Effective, &c.Permitted, &c.Inheritable, &c.Ambient} {
		*set = append(*set, "CAP_SYS_ADMIN", "CAP_DAC_READ_SEARCH")
	}
	for _, opt := range appHardening() {
		if err := opt(ctx, nil, nil, s); err != nil {
			t.Fatal(err)
		}
	}
	c = s.Process.Capabilities
	for name, set := range map[string][]string{"bounding": c.Bounding, "effective": c.Effective, "permitted": c.Permitted, "inheritable": c.Inheritable, "ambient": c.Ambient} {
		for _, bad := range []string{"CAP_SYS_ADMIN", "CAP_DAC_READ_SEARCH", "CAP_NET_RAW"} {
			if slices.Contains(set, bad) {
				t.Errorf("%s set holds %s", name, bad)
			}
		}
	}
	if !slices.Contains(c.Bounding, "CAP_CHOWN") {
		t.Error("an unrelated default was lost")
	}
}
