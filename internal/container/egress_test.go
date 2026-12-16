package container

import (
	"go/ast"
	"go/parser"
	"go/printer"
	"go/token"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"

	"github.com/Privasys/enclave-os-virtual/internal/manifest"
)

func TestEgressForRefusedUnderUsernsRemap(t *testing.T) {
	confined := manifest.Container{Name: "a", Port: 10026,
		Network: &manifest.Network{Egress: manifest.EgressProxyOnly, ProxyUID: 9400}}
	if e, err := egressFor(confined, false); err != nil || e == nil || e.ProxyUID != 9400 {
		t.Fatalf("without remap: %+v %v", e, err)
	}
	if e, err := egressFor(confined, true); err == nil || e != nil {
		t.Fatal("proxy-only accepted under the userns remap")
	} else if !strings.Contains(err.Error(), "userns remap") {
		t.Fatalf("reason: %v", err)
	}
	// An open container is unaffected by the remap.
	open := manifest.Container{Name: "b", Port: 10027}
	if e, err := egressFor(open, true); err != nil || e != nil {
		t.Fatalf("open container under remap: %+v %v", e, err)
	}
}

func exprText(t *testing.T, fset *token.FileSet, e ast.Expr) string {
	t.Helper()
	var b strings.Builder
	if err := printer.Fprint(&b, fset, e); err != nil {
		t.Fatal(err)
	}
	return b.String()
}

// What the runtime binds into an app container is pinned, so a new bind (a
// host socket among them: unix sockets are not subject to the netns rules)
// fails this test and has to be reviewed. Today: resolv.conf, the hosts file,
// the read-only model roothash directory (GPU hosts), and the volume list,
// which a load request cannot fill (LoadRequest.Validate) and the launcher
// fills only with the app's own /data (TestRuntimeAddsOnlyData in launcher).
func TestBindMountSourcesArePinned(t *testing.T) {
	files, err := filepath.Glob("*.go")
	if err != nil {
		t.Fatal(err)
	}
	fset := token.NewFileSet()
	var sources []string
	withMounts := 0
	for _, f := range files {
		if strings.HasSuffix(f, "_test.go") {
			continue
		}
		src, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		file, err := parser.ParseFile(fset, f, src, 0)
		if err != nil {
			t.Fatal(err)
		}
		isMount := func(e ast.Expr) bool {
			sel, ok := e.(*ast.SelectorExpr)
			return ok && sel.Sel.Name == "Mount"
		}
		addSources := func(lit *ast.CompositeLit) {
			for _, el := range lit.Elts {
				if kv, ok := el.(*ast.KeyValueExpr); ok {
					if id, ok := kv.Key.(*ast.Ident); ok && id.Name == "Source" {
						sources = append(sources, f+": "+exprText(t, fset, kv.Value))
					}
				}
			}
		}
		ast.Inspect(file, func(n ast.Node) bool {
			switch x := n.(type) {
			case *ast.CompositeLit:
				if isMount(x.Type) {
					addSources(x)
				}
				// []specs.Mount{{...}}: the elements' own type is elided.
				if arr, ok := x.Type.(*ast.ArrayType); ok && isMount(arr.Elt) {
					for _, el := range x.Elts {
						if inner, ok := el.(*ast.CompositeLit); ok && inner.Type == nil {
							addSources(inner)
						}
					}
				}
			case *ast.CallExpr:
				if sel, ok := x.Fun.(*ast.SelectorExpr); ok && sel.Sel.Name == "WithMounts" {
					withMounts++
				}
			}
			return true
		})
	}
	sort.Strings(sources)
	want := []string{
		"container.go: RoothashRegistryHostDir",
		"container.go: hostsPath",
		"container.go: network.ResolvConfPath",
		"container.go: parts[0]",
	}
	if strings.Join(sources, "\n") != strings.Join(want, "\n") {
		t.Fatalf("bind sources changed: review what a container can reach, then update this list\ngot:\n%s", strings.Join(sources, "\n"))
	}
	if withMounts != 3 {
		t.Fatalf("%d WithMounts calls, want 3: review the new bind", withMounts)
	}
}
