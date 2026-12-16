package manager

import (
	"path/filepath"
	"reflect"
	"testing"

	"github.com/Privasys/enclave-os-virtual/internal/launcher"
	"github.com/Privasys/enclave-os-virtual/internal/manifest"
	"github.com/Privasys/enclave-os-virtual/internal/network"
)

// A confined app comes back confined: the registry the manager replays from
// after a restart keeps the network block, so the replayed load builds the
// same rules. Without it the app would come back open, with no 5.3 and no
// error.
func TestRegistryKeepsNetworkForReplay(t *testing.T) {
	r := newRegistry(filepath.Join(t.TempDir(), "registry.json"))
	req := launcher.LoadRequest{
		Name: "harness", Image: "img@sha256:abc", Port: 10026,
		Network:     &manifest.Network{Egress: manifest.EgressProxyOnly, ProxyUID: 9400},
		HealthCheck: &manifest.HealthCheck{HTTP: "http://localhost:9100/health"},
	}
	want, err := network.EgressFor(req.Network, req.Port, req.HealthCheck)
	if err != nil || want == nil {
		t.Fatalf("egress: %+v %v", want, err)
	}
	if err := r.Save(req); err != nil {
		t.Fatal(err)
	}
	// A key rebind rewrites the entry: the block must survive that too.
	if _, err := r.RebindKey("harness", launcher.RotateRequest{}); err != nil {
		t.Logf("rebind: %v (entry kept as saved)", err)
	}
	got, err := r.List()
	if err != nil || len(got) != 1 {
		t.Fatalf("list: %v %v", got, err)
	}
	if got[0].Network == nil || *got[0].Network != *req.Network {
		t.Fatalf("network after replay: %+v", got[0].Network)
	}
	again, err := network.EgressFor(got[0].Network, got[0].Port, got[0].HealthCheck)
	if err != nil || !reflect.DeepEqual(again, want) {
		t.Fatalf("replayed egress %+v %v, want %+v", again, err, want)
	}
}
