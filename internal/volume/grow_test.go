package volume

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"
)

// The integrity table is edited on its length only; everything else, keys
// included, goes back as it came.
func TestIntegrityTableLength(t *testing.T) {
	const table = "0 483712 integrity 252:31 32768 32 J 7 journal_sectors:3184 interleave_sectors:32768 buffer_sectors:128 journal_watermark:50 commit_time:10000 internal_hash:hmac(sha256):00ff fix_padding"
	n, err := tableLength(table)
	if err != nil || n != 483712 {
		t.Fatalf("length %d, %v", n, err)
	}
	got, err := withTableLength(table, 2044288)
	if err != nil {
		t.Fatal(err)
	}
	if want := "0 2044288" + table[len("0 483712"):]; got != want {
		t.Fatalf("got %q\nwant %q", got, want)
	}
	for _, bad := range []string{"", "0 100 crypt aes-xts-plain64 x 0 252:1 0", "0 100 integrity a\n0 100 integrity b", "0 x integrity 252:31"} {
		if _, err := withTableLength(bad, 1); err == nil {
			t.Errorf("accepted %q", bad)
		}
	}
}

func TestProvidedSectors(t *testing.T) {
	if n, err := providedSectors("0 483712 integrity 0 2044288 -\n"); err != nil || n != 2044288 {
		t.Fatalf("%d, %v", n, err)
	}
	for _, bad := range []string{"", "0 483712 crypt", "0 483712 integrity 0"} {
		if _, err := providedSectors(bad); err == nil {
			t.Errorf("accepted %q", bad)
		}
	}
}

// zeroRange writes exactly the range asked, and refuses an unaligned one.
func TestZeroRange(t *testing.T) {
	p := filepath.Join(t.TempDir(), "dev")
	if err := os.WriteFile(p, bytes.Repeat([]byte{0xAA}, 4<<20), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := zeroRange(p, 4096, 4096*300); err != nil {
		t.Skipf("no direct I/O on this filesystem: %v", err)
	}
	b, _ := os.ReadFile(p)
	if b[4095] != 0xAA || b[4096] != 0 || b[4096*300-1] != 0 || b[4096*300] != 0xAA {
		t.Fatal("zeroed outside the range, or not all of it")
	}
	if err := zeroRange(p, 100, 4096); err == nil {
		t.Fatal("an unaligned range was accepted")
	}
}
