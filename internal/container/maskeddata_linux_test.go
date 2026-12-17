//go:build linux

package container

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// The mask over the runtime's directory on an app's volume holds against the
// app's root: as runc masks a directory (a read-only tmpfs laid over it, in
// the container's mount namespace), and as uid 0 WITHOUT CAP_SYS_ADMIN (which
// no app container holds), nothing under it can be read, listed, written,
// unmounted, renamed or removed. Runs as root; in the CI root step it must run
// (PRIVASYS_ROOT_TESTS=1), never skip.
func TestMaskedDataStoreHoldsAgainstAppRoot(t *testing.T) {
	if os.Geteuid() != 0 {
		if os.Getenv("PRIVASYS_ROOT_TESTS") == "1" {
			t.Fatal("must run as root here (PRIVASYS_ROOT_TESTS=1)")
		}
		t.Skip("needs root: mount namespaces and a tmpfs")
	}
	for _, tool := range []string{"unshare", "setpriv", "sh"} {
		if _, err := exec.LookPath(tool); err != nil {
			t.Fatalf("%s not found: %v", tool, err)
		}
	}
	data := t.TempDir()
	store := filepath.Join(data, ".privasys")
	if err := os.Mkdir(store, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(store, "insights"), []byte("rows before the threshold"), 0o600); err != nil {
		t.Fatal(err)
	}
	// Each attempt prints OK only if it succeeded.
	attempts := `
cat "$S/insights" >/dev/null 2>&1 && echo "OK read"
[ -n "$(ls -A "$S" 2>/dev/null)" ] && echo "OK list"
touch "$S/planted" 2>/dev/null && echo "OK write"
umount "$S" 2>/dev/null && echo "OK unmount"
umount -l "$S" 2>/dev/null && echo "OK lazy-unmount"
mv "$S" "$D/moved" 2>/dev/null && echo "OK rename"
rmdir "$S" 2>/dev/null && echo "OK remove"
rm -rf "$S" 2>/dev/null; [ -e "$S/insights" ] && echo "OK still-hidden-file-visible"
echo done`
	script := `set -u
mount -t tmpfs -o ro,nosuid,nodev,noexec,size=0 tmpfs "$S" || { echo "MASKFAIL"; exit 1; }
exec setpriv --bounding-set=-sys_admin --inh-caps=-sys_admin sh -c '` + attempts + `'`
	cmd := exec.Command("unshare", "--mount", "--propagation", "private", "sh", "-c", script)
	cmd.Env = append(os.Environ(), "S="+store, "D="+data)
	out, err := cmd.CombinedOutput()
	if err != nil || !strings.Contains(string(out), "done") || strings.Contains(string(out), "MASKFAIL") {
		t.Fatalf("the masked run did not complete: %v\n%s", err, out)
	}
	if strings.Contains(string(out), "OK ") {
		t.Fatalf("the app's root got through the mask:\n%s", out)
	}
	// Outside that namespace, the runtime's file is untouched.
	if b, err := os.ReadFile(filepath.Join(store, "insights")); err != nil || string(b) != "rows before the threshold" {
		t.Fatalf("the store changed: %q %v", b, err)
	}
}
