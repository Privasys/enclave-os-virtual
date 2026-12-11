package launcher

import (
	"context"
	"path/filepath"
	"testing"
	"time"

	"github.com/Privasys/enclave-os-virtual/internal/vaultkey"
	"go.uber.org/zap"
)

// A predecessor recorded without its expiry gets it at the next read, and the
// record keeps it.
func TestPredecessorExpiryIsFilledLater(t *testing.T) {
	prevPath, prevRead := keyPredecessorPath, keyExpiryRead
	keyPredecessorPath = filepath.Join(t.TempDir(), "pred.json")
	t.Cleanup(func() { keyPredecessorPath, keyExpiryRead = prevPath, prevRead })

	const app = "0123456789abcdef0123456789abcdef"
	p := vaultkey.Predecessor{Handle: "h/v2", Endpoints: []string{"x:1"}, Mrenclave: "00"}
	if err := recordKeyPredecessor(app, p, time.Now()); err != nil {
		t.Fatal(err)
	}
	keyExpiryRead = func(context.Context, *zap.Logger, vaultkey.Config, string, []byte, []byte) (uint64, error) {
		return 4242, nil
	}
	l := &Launcher{log: zap.NewNop()}
	got := l.fillPredecessorExpiries(context.Background(), "c", vaultkey.Config{}, nil, []byte{0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef, 0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef}, []vaultkey.Predecessor{p})
	if got[0].ExpiresAt != 4242 {
		t.Fatalf("returned %+v", got)
	}
	rec, err := keyPredecessors(app)
	if err != nil || len(rec) != 1 || rec[0].ExpiresAt != 4242 {
		t.Fatalf("recorded %+v, %v", rec, err)
	}
}
