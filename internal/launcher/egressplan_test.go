package launcher

import (
	"bytes"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"os"
	"testing"

	"go.uber.org/zap"

	"github.com/Privasys/enclave-os-virtual/internal/container"
	"github.com/Privasys/enclave-os-virtual/internal/manifest"
	"github.com/Privasys/enclave-os-virtual/internal/oids"
	"github.com/Privasys/enclave-os-virtual/internal/ttlmap"
	"github.com/Privasys/enclave-os-virtual/internal/vaultkey"
	"github.com/Privasys/enclave-os-virtual/internal/volume"
)

func confinedRequest() LoadRequest {
	return LoadRequest{Name: "rt", Port: 10291, Network: &manifest.Network{Egress: manifest.EgressProxyOnly, ProxyUID: 9400}}
}

// The plan is computed from the request alone, so a replay after a restart,
// which loads the request the registry stored, plans the very fact the first
// load did: the confined app gets its key again.
func TestEgressPlanSurvivesTheRegistry(t *testing.T) {
	req := confinedRequest()
	plan, err := plannedEgressFact(req)
	if err != nil || plan == "" {
		t.Fatalf("plan %q, %v", plan, err)
	}
	b, err := json.Marshal(req)
	if err != nil {
		t.Fatal(err)
	}
	var replayed LoadRequest
	if err := json.Unmarshal(b, &replayed); err != nil {
		t.Fatal(err)
	}
	if again, err := plannedEgressFact(replayed); err != nil || again != plan {
		t.Fatalf("replayed plan %q, first %q, %v", again, plan, err)
	}
	// The vault calls made for a loaded app's stored request carry it too.
	l := New(Config{}, zap.NewNop())
	if cfg := l.volumeVaultConfig(replayed); cfg.EgressFact != plan {
		t.Fatalf("volume key config carries %q", cfg.EgressFact)
	}
	if plan, err := plannedEgressFact(LoadRequest{Name: "open", Port: 10291}); err != nil || plan != "" {
		t.Fatalf("an open app plans %q, %v", plan, err)
	}
	if _, err := plannedEgressFact(LoadRequest{Name: "bad", Port: 10291, Network: &manifest.Network{Egress: manifest.EgressProxyOnly}}); err == nil {
		t.Fatal("a confinement with no proxy uid was planned")
	}
}

// A create refused over its confinement after the key was released leaves
// the app not started and its volume closed, with the insights store closed
// first and the branches derived from the key zeroed. Any other create
// failure leaves the volume as before.
func TestRefusedConfinementClosesTheVolume(t *testing.T) {
	l := New(Config{}, zap.NewNop())
	l.volMgr = &volume.Manager{}
	var closed []string
	prev := closeVolume
	closeVolume = func(_ *Launcher, name string) error { closed = append(closed, name); return nil }
	t.Cleanup(func() { closeVolume = prev })

	req := confinedRequest()
	req.Storage, req.KeyHandle = "1G", "apps.privasys.org/x/storage-kek/v1"
	refused := fmt.Errorf("container: refused rt: %w: the installed confinement does not match the plan", container.ErrEgressRefused)
	if !l.refusedOverConfinement(req, refused) {
		t.Fatal("a confinement refusal on a vault volume was not recognised")
	}
	if l.refusedOverConfinement(req, errors.New("container: failed to create task")) {
		t.Fatal("another failure would close the volume")
	}
	open := req
	open.KeyHandle = ""
	if l.refusedOverConfinement(open, refused) {
		t.Fatal("a volume with no vault key is not the case")
	}

	f, err := os.CreateTemp(t.TempDir(), "store")
	if err != nil {
		t.Fatal(err)
	}
	ins := &appInsights{file: f}
	sovereign, holder := bytes.Repeat([]byte{7}, 32), bytes.Repeat([]byte{8}, 32)
	l.closeRefusedVolume("rt", ins, sovereign, holder, nil)
	if len(closed) != 1 || closed[0] != "rt" {
		t.Fatalf("closed %v", closed)
	}
	if !bytes.Equal(sovereign, make([]byte, 32)) || !bytes.Equal(holder, make([]byte, 32)) {
		t.Fatal("a branch derived from the key was left in memory")
	}
	if _, err := f.Write([]byte{0}); err == nil {
		t.Fatal("the insights store was left open on the volume")
	}
}

// An identity minted for an app's own vault calls carries OID 5.3 as
// installed and read back for a confined app, and none for an open one.
func TestAppIdentityCarriesTheInstalledEgress(t *testing.T) {
	const fact = "proxy-only sha256:c1b65e70"
	l := &Launcher{
		log:              zap.NewNop(),
		imageDigests:     map[string][]byte{"conf": bytes.Repeat([]byte{1}, 32), "open": bytes.Repeat([]byte{1}, 32)},
		appIDs:           map[string][]byte{"conf": bytes.Repeat([]byte{2}, 16), "open": bytes.Repeat([]byte{3}, 16)},
		egressFacts:      map[string]string{"conf": fact},
		mintedIdentities: map[string]*ttlmap.Map[[32]byte, *vaultkey.Identity]{},
	}
	for name, want := range map[string]string{"conf": fact, "open": ""} {
		certPEM, _, err := l.MintIdentity(name)
		if err != nil {
			t.Fatal(err)
		}
		blk, _ := pem.Decode(certPEM)
		c, err := x509.ParseCertificate(blk.Bytes)
		if err != nil {
			t.Fatal(err)
		}
		got := ""
		for _, e := range c.Extensions {
			if e.Id.Equal(oids.WorkloadNetworkEgress) {
				got = string(e.Value)
			}
		}
		if got != want {
			t.Errorf("%s: 5.3 %q, want %q", name, got, want)
		}
	}
}
