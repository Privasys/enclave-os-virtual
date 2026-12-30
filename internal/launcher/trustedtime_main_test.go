package launcher

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/Privasys/enclave-os-virtual/internal/trustedtime"
)

// Security checks read trusted time, which the manager installs at startup.
// These tests exercise the checks, not the clock, so they trust the host.
// Sealed ACME accounts go to a temporary directory, never /run/containers.
func TestMain(m *testing.M) {
	trustedtime.Install(trustedtime.HostClock{})
	dir, err := os.MkdirTemp("", "acme-accounts-")
	if err != nil {
		panic(err)
	}
	acmeAccountPath = func(name string) string { return filepath.Join(dir, "manager-acme", name+".sealed") }
	legacyACMEAccountPath = func(name string) string {
		return filepath.Join(dir, "volumes", name, ".privasys", "acme-account.sealed")
	}
	acmeRecordPath = filepath.Join(dir, "manager-acme-accounts.json")
	// Whatever this machine has free; TestLowMemory sets its own.
	enoughMemoryFn = func() error { return nil }
	code := m.Run()
	os.RemoveAll(dir)
	os.Exit(code)
}
