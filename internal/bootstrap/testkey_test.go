package bootstrap

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Privasys/enclave-os-virtual/internal/volume"
)

// luksTestKey accepts the key in the header and refuses another, on a real
// LUKS2 header, without opening the volume.
func TestLuksTestKeyOnARealHeader(t *testing.T) {
	if _, err := exec.LookPath("cryptsetup"); err != nil {
		t.Skip("cryptsetup is not installed")
	}
	img := filepath.Join(t.TempDir(), "disk")
	if err := os.WriteFile(img, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Truncate(img, 32<<20); err != nil {
		t.Fatal(err)
	}
	key, other := strings.Repeat("ab", 32), strings.Repeat("cd", 32)
	cmd := exec.Command("cryptsetup", "luksFormat", "--type", "luks2", "--batch-mode",
		"--pbkdf", "pbkdf2", "--pbkdf-force-iterations", "1000", "--key-file", "-", img)
	cmd.Stdin = strings.NewReader(key)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("luksFormat: %v: %s", err, out)
	}
	if err := luksTestKey(context.Background(), img, key); err != nil {
		t.Fatalf("the right key: %v", err)
	}
	if err := luksTestKey(context.Background(), img, other); !errors.Is(err, volume.ErrKeyOpensNothing) {
		t.Fatalf("another key: %v", err)
	}
	if err := luksTestKey(context.Background(), img+"-gone", key); err == nil || errors.Is(err, volume.ErrKeyOpensNothing) {
		t.Fatalf("a missing disk says something about the key: %v", err)
	}
}
