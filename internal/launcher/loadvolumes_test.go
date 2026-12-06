package launcher

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"go.uber.org/zap"
)

// Load itself refuses a request that names a host volume, before any pull or
// volume work: the same check covers the route and the boot replay of the
// registry. A request with no volumes passes the check.
func TestLoadRefusesHostVolumes(t *testing.T) {
	victim := t.TempDir()
	link := filepath.Join(t.TempDir(), "link")
	if err := os.Symlink(victim, link); err != nil {
		t.Fatal(err)
	}
	base := LoadRequest{Name: "tenant-a", Image: "example.invalid/x@sha256:" + strings.Repeat("0", 64), Port: 10001}
	l := New(Config{}, zap.NewNop())
	for _, v := range []string{
		"/run/containers/victim:/x", "/data:/x", "/:/host",
		"../../run/containers/victim:/x", "/mnt/model-a/../../data:/x:ro",
		"/mnt/model-a:/models:rw", "/mnt/model-a:/models:ro,suid", "/mnt/model-a:/models:ro",
		link + ":/x:ro",
	} {
		req := base
		req.Volumes = []string{v}
		if err := req.Validate(); err == nil || !strings.Contains(err.Error(), "mounts no host path") {
			t.Errorf("Validate %q: %v", v, err)
		}
		if _, err := l.Load(context.Background(), req); err == nil || !strings.Contains(err.Error(), "mounts no host path") {
			t.Errorf("Load %q: %v; want the refusal before anything else", v, err)
		}
	}
	if err := base.Validate(); err != nil {
		t.Fatalf("no volumes: %v", err)
	}
}
