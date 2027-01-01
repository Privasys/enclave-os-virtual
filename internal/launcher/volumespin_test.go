package launcher

import (
	"go/ast"
	"go/parser"
	"go/printer"
	"go/token"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// The launcher adds exactly one bind to a container's volumes: the app's own
// encrypted volume at /data. Pinned with the container package's bind list
// (TestBindMountSourcesArePinned there), so a new one gets reviewed.
func TestRuntimeAddsOnlyData(t *testing.T) {
	files, err := filepath.Glob("*.go")
	if err != nil {
		t.Fatal(err)
	}
	fset := token.NewFileSet()
	var got []string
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
		ast.Inspect(file, func(n ast.Node) bool {
			as, ok := n.(*ast.AssignStmt)
			if !ok {
				return true
			}
			for i, lhs := range as.Lhs {
				sel, ok := lhs.(*ast.SelectorExpr)
				if !ok || sel.Sel.Name != "Volumes" || i >= len(as.Rhs) {
					continue
				}
				var b strings.Builder
				_ = printer.Fprint(&b, fset, as.Rhs[i])
				got = append(got, b.String())
			}
			return true
		})
	}
	want := `append(spec.Volumes, vol.info.MountPath+":/data")`
	if len(got) != 1 || got[0] != want {
		t.Fatalf("writes to a container's Volumes changed: review the new bind, then update this test\n%q", got)
	}
}
