//go:build integration

package volume

import (
	"crypto/rand"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"

	"go.uber.org/zap"
)

// A full LUKS2+integrity volume, shaped as Create formats one, grows to a
// larger LV through growBeforeMount: the filesystem takes the new size, the
// old data is intact, and every sector of the device reads back. Root only, on
// a kernel with dm-integrity: go test -tags integration ./internal/volume.
func TestGrowBeforeMountOnRealDevice(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("needs root")
	}
	sh := func(stdin, name string, args ...string) string {
		t.Helper()
		cmd := exec.Command(name, args...)
		if stdin != "" {
			cmd.Stdin = strings.NewReader(stdin)
		}
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("%s %v: %v\n%s", name, args, err, out)
		}
		return strings.TrimSpace(string(out))
	}
	dir := t.TempDir()
	img := filepath.Join(dir, "lv.img")
	if err := os.WriteFile(img, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Truncate(img, 256<<20); err != nil {
		t.Fatal(err)
	}
	loop := sh("", "losetup", "-f", "--show", img)
	t.Cleanup(func() { _ = exec.Command("losetup", "-d", loop).Run() })
	const key = "integration-test-key"
	mapper := "growtest"
	sh(key, "cryptsetup", "luksFormat", "--type", "luks2", "--cipher", "aes-xts-plain64", "--key-size", "512",
		"--hash", "sha256", "--integrity", "hmac-sha256", "--sector-size", "4096",
		"--pbkdf", "pbkdf2", "--pbkdf-force-iterations", "1000", "--key-file=-", "--batch-mode", loop)
	sh(key, "cryptsetup", "luksOpen", loop, mapper, "--key-file=-")
	t.Cleanup(func() { _ = exec.Command("cryptsetup", "close", mapper).Run() })
	dev := "/dev/mapper/" + mapper
	sh("", "mkfs.ext4", "-q", "-F", "-D", "-E", "nodiscard,lazy_itable_init=0,lazy_journal_init=0", dev)
	mnt := filepath.Join(dir, "mnt")
	_ = os.Mkdir(mnt, 0o700)
	sh("", "mount", dev, mnt)
	data := make([]byte, 1<<20)
	_, _ = rand.Read(data)
	if err := os.WriteFile(filepath.Join(mnt, "kept"), data, 0o600); err != nil {
		t.Fatal(err)
	}
	// Fill it: a volume is often grown because it is full.
	_ = exec.Command("dd", "if=/dev/zero", "of="+filepath.Join(mnt, "fill"), "bs=1M").Run()
	before := fsBlocks(t, mnt)
	sh("", "umount", mnt)

	if err := os.Truncate(img, 1<<30); err != nil {
		t.Fatal(err)
	}
	sh("", "losetup", "-c", loop)
	NewManager(zap.NewNop()).growBeforeMount("growtest", loop, mapper, dev, key)

	sh("", "mount", dev, mnt)
	t.Cleanup(func() { _ = exec.Command("umount", mnt).Run() })
	after := fsBlocks(t, mnt)
	if after < before*3 {
		t.Fatalf("filesystem %d blocks before, %d after: not grown", before, after)
	}
	got, err := os.ReadFile(filepath.Join(mnt, "kept"))
	if err != nil || string(got) != string(data) {
		t.Fatalf("data not intact: %v", err)
	}
	sh("", "umount", mnt)
	sh("", "dd", "if="+dev, "of=/dev/null", "bs=1M", "iflag=direct")
	sh("", "e2fsck", "-fn", dev)

	// A second attach with nothing grown changes nothing.
	NewManager(zap.NewNop()).growBeforeMount("growtest", loop, mapper, dev, key)
	sh("", "mount", dev, mnt)
	if again := fsBlocks(t, mnt); again != after {
		t.Fatalf("a no-op grow changed the size: %d then %d", after, again)
	}
}

func fsBlocks(t *testing.T, path string) uint64 {
	t.Helper()
	var st syscall.Statfs_t
	if err := syscall.Statfs(path, &st); err != nil {
		t.Fatal(err)
	}
	return st.Blocks
}
