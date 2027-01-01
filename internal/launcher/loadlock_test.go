package launcher

import (
	"go/ast"
	"go/parser"
	"go/token"
	"testing"
)

// The vault round-trips of a load run before Load takes l.mu for the rest of
// it: every app's call to the manager reads launcher state under l.mu, and a
// replay that held it across them stalled every app on the host (2026-12-16).
// The volume opens there too, and the defer that closes it after a failure is
// set there, so it runs once l.mu is given back (loadvolume.go). This pins the
// order in Load's body, and that Load makes no vault call of its own beside
// them.
func TestLoadCallsTheVaultsBeforeTakingTheLock(t *testing.T) {
	fset := token.NewFileSet()
	file, err := parser.ParseFile(fset, "launcher.go", nil, 0)
	if err != nil {
		t.Fatal(err)
	}
	var load *ast.FuncDecl
	for _, d := range file.Decls {
		if fd, ok := d.(*ast.FuncDecl); ok && fd.Name.Name == "Load" && fd.Recv != nil {
			load = fd
		}
	}
	if load == nil {
		t.Fatal("no Launcher.Load")
	}
	var lastLock, volumeKey, relayKey, open, undo token.Pos
	vaultCalls := 0
	ast.Inspect(load.Body, func(n ast.Node) bool {
		call, ok := n.(*ast.CallExpr)
		if !ok {
			return true
		}
		sel, ok := call.Fun.(*ast.SelectorExpr)
		if !ok {
			return true
		}
		switch sel.Sel.Name {
		case "Lock":
			if inner, ok := sel.X.(*ast.SelectorExpr); ok && inner.Sel.Name == "mu" {
				if id, ok := inner.X.(*ast.Ident); ok && id.Name == "l" {
					lastLock = call.Pos()
				}
			}
		case "resolveVolumeKey":
			volumeKey = call.Pos()
		case "resolveSessionRelayKey":
			relayKey = call.Pos()
		case "openLoadVolume":
			open = call.Pos()
		case "closeLoadVolume":
			undo = call.Pos()
		case "ResolveOrProvision":
			vaultCalls++
		}
		return true
	})
	if volumeKey == token.NoPos || relayKey == token.NoPos || lastLock == token.NoPos {
		t.Fatalf("Load: volume key %v, relay key %v, last l.mu.Lock %v", volumeKey, relayKey, lastLock)
	}
	if volumeKey > lastLock || relayKey > lastLock {
		t.Fatalf("a vault call runs under l.mu: volume key at %s, relay key at %s, last l.mu.Lock at %s",
			fset.Position(volumeKey), fset.Position(relayKey), fset.Position(lastLock))
	}
	if open == token.NoPos || undo == token.NoPos || open < volumeKey || undo < open || undo > lastLock {
		t.Fatalf("the volume opens at %s and its undo is set at %s; want both between the volume key and the last l.mu.Lock at %s",
			fset.Position(open), fset.Position(undo), fset.Position(lastLock))
	}
	if vaultCalls != 0 {
		t.Fatalf("Load calls the vaults directly %d times: do it in a helper called before l.mu", vaultCalls)
	}
}
