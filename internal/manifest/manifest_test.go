package manifest

import (
	"encoding/hex"
	"testing"
)

func sampleContainers() []Container {
	return []Container{
		{
			Name:     "myapp",
			Image:    "ghcr.io/example/myapp@sha256:abcdef1234567890",
			Hostname: "myapp.prod1.example.com",
			Port:     8000,
			Env: map[string]string{
				"DATABASE_HOST": "localhost",
				"DATABASE_PORT": "5432",
			},
		},
		{
			Name:     "postgres",
			Image:    "docker.io/library/postgres@sha256:deadbeef12345678",
			Port:     5432,
			Internal: true,
			Volumes:  []string{"/data/postgres:/var/lib/postgresql/data"},
		},
	}
}

func TestContainerMerkleTree(t *testing.T) {
	c := sampleContainers()[0]
	digest := []byte{0xAA, 0xBB, 0xCC}

	tree := c.ContainerMerkleTree(digest)
	root := tree.Root()

	var zero [32]byte
	if root == zero {
		t.Fatal("container merkle root is zero")
	}

	// Different env → different root.
	c2 := c
	c2.Env = map[string]string{"DIFFERENT": "value"}
	tree2 := c2.ContainerMerkleTree(digest)
	if tree.Root() == tree2.Root() {
		t.Fatal("different env should produce different merkle root")
	}
}

// Whether a container has a public route is part of its measured
// configuration, and a container with a public route keeps the root it had
// before the internal leaf existed.
func TestContainerMerkleTreeMeasuresInternal(t *testing.T) {
	digest := []byte{0xAA, 0xBB, 0xCC}
	public := sampleContainers()[0]
	internal := public
	internal.Internal = true
	if public.ContainerMerkleTree(digest).Root() == internal.ContainerMerkleTree(digest).Root() {
		t.Fatal("an internal container has the same root as the same container with a public route")
	}
	// The root of a container with a public route, as computed before the
	// internal leaf was added: deployed apps keep their measured root.
	const want = "62f2daccfba3a50342ad84b522ab5bd4856b8cb4ac33060c2f018207e8fb84c3"
	root := public.ContainerMerkleTree(digest).Root()
	if got := hex.EncodeToString(root[:]); got != want {
		t.Fatalf("public container root = %s, want %s", got, want)
	}
}

func TestCombinedImagesHash(t *testing.T) {
	containers := sampleContainers()
	digests := map[string][]byte{
		"myapp":    {0x01, 0x02},
		"postgres": {0x03, 0x04},
	}
	h := CombinedImagesHash(containers, digests)

	var zero [32]byte
	if h == zero {
		t.Fatal("combined images hash is zero")
	}

	// Deterministic.
	h2 := CombinedImagesHash(containers, digests)
	if h != h2 {
		t.Fatal("combined images hash is not deterministic")
	}
}

// Network confinement is measured, and a container without it keeps the root
// it had before the network leaf existed.
func TestContainerMerkleTreeMeasuresNetwork(t *testing.T) {
	digest := []byte{0xAA, 0xBB, 0xCC}
	open := sampleContainers()[0]
	confined := open
	confined.Network = &Network{Egress: EgressProxyOnly, ProxyUID: 9400}
	other := open
	other.Network = &Network{Egress: EgressProxyOnly, ProxyUID: 9401}
	r0, r1, r2 := open.ContainerMerkleTree(digest).Root(), confined.ContainerMerkleTree(digest).Root(), other.ContainerMerkleTree(digest).Root()
	if r0 == r1 || r1 == r2 {
		t.Fatal("the network block does not change the root")
	}
	empty := open
	empty.Network = &Network{}
	if empty.ContainerMerkleTree(digest).Root() != r0 {
		t.Fatal("an empty network block changed the root")
	}
	const want = "62f2daccfba3a50342ad84b522ab5bd4856b8cb4ac33060c2f018207e8fb84c3"
	if got := hex.EncodeToString(r0[:]); got != want {
		t.Fatalf("open container root = %s, want %s", got, want)
	}
}

func TestNetworkValidate(t *testing.T) {
	for _, ok := range []*Network{nil, {}, {Egress: EgressProxyOnly, ProxyUID: 9400}} {
		if err := ok.Validate(); err != nil {
			t.Errorf("%+v: %v", ok, err)
		}
	}
	for _, bad := range []*Network{
		{Egress: EgressProxyOnly},
		{Egress: EgressProxyOnly, ProxyUID: -5},
		{Egress: "Proxy-Only", ProxyUID: 9400},
		{Egress: "open", ProxyUID: 9400},
		{ProxyUID: 9400},
	} {
		if err := bad.Validate(); err == nil {
			t.Errorf("%+v accepted", bad)
		}
	}
}
