// Package bootstrap implements the first-boot manager-bootstrap binary.
//
// Every new enclave enrolls through self-registration (registration.go):
// it binds an ephemeral key into a TDX quote, registers with the
// management service, and blocks until a platform admin approves the
// machine. Approval delivers the CA bundle (ca.crt + ca.key) and a
// per-enclave credential, written onto the LUKS-encrypted /data
// partition. There is no other way to obtain a CA: admin approval is
// mandatory for every new VM.
//
// The flow is idempotent: on subsequent boots the systemd unit's
// ConditionPathExists=!/data/ca.crt skips re-execution. If the unit
// runs anyway, Run() short-circuits when ca.crt is already present.
package bootstrap

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"github.com/Privasys/enclave-os-virtual/internal/managerenv"
	"github.com/Privasys/enclave-os-virtual/internal/vaultkey"
)

// Config controls a single bootstrap run. Zero values fall back to
// the production defaults.
type Config struct {
	// DataDir is the LUKS-mounted /data partition.
	DataDir string
	// ManagerEnvPath is the systemd EnvironmentFile the registration
	// flow writes (ENCLAVE_ID, ENCLAVE_TOKEN, MGMT_URL, ...). The
	// startup script may add operator overrides later; existing keys
	// are never overwritten.
	ManagerEnvPath string
	// ManagementURL is the management-service base URL
	// (e.g. https://api.developer.privasys.org). When empty, the
	// registration flow falls back to the `management-url` GCE
	// instance metadata attribute.
	ManagementURL string
	// HTTPTimeout caps each outbound HTTP call. Default 30s.
	HTTPTimeout time.Duration
	// VerifyLastingApproval checks the step-up tokens of destroyed marks
	// (signature, issuer and audience, not expiry). The manager sets it for a
	// renewal; without it a renewal that carries marks is refused.
	VerifyLastingApproval vaultkey.LastingApprovalVerifier
	// GivenUp lists the /data key generations earlier renewals gave up. nil
	// when the list could not be read: a renewal then skips and gives up none.
	GivenUp *GivenUpStore
}

// Run executes a single bootstrap attempt. Safe to invoke as a
// systemd Type=oneshot ExecStart.
func Run(ctx context.Context, cfg Config) error {
	cfg = applyDefaults(cfg)

	caCertPath := filepath.Join(cfg.DataDir, "ca.crt")
	if _, err := os.Stat(caCertPath); err == nil {
		fmt.Fprintf(os.Stderr, "manager-bootstrap: %s already present, nothing to do\n", caCertPath)
		return nil
	}

	// Pre-approved first boot: the LUKS boot path already redeemed the
	// bootstrap token (manager-bootstrap dek) and parked the payload on
	// tmpfs; persist it now that /data is mounted. No admin wait.
	if payload, err := loadStashedRedeem(); err != nil {
		return err
	} else if payload != nil {
		return persistRedeemed(cfg, payload)
	}

	return RunRegistration(ctx, cfg)
}

func applyDefaults(c Config) Config {
	if c.DataDir == "" {
		c.DataDir = "/data"
	}
	if c.ManagerEnvPath == "" {
		c.ManagerEnvPath = "/data/manager.env"
	}
	if c.HTTPTimeout == 0 {
		c.HTTPTimeout = 30 * time.Second
	}
	return c
}

func writeFileAtomic(path string, data []byte, mode os.FileMode) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, ".bootstrap-*")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	if _, err := tmp.Write(data); err != nil {
		tmp.Close()
		os.Remove(tmpName)
		return err
	}
	if err := tmp.Chmod(mode); err != nil {
		tmp.Close()
		os.Remove(tmpName)
		return err
	}
	if err := tmp.Close(); err != nil {
		os.Remove(tmpName)
		return err
	}
	return os.Rename(tmpName, path)
}

// mergeManagerEnv adds the control plane's settings to manager.env through
// managerenv.Merge: accepted keys only, each with its own grammar, keys
// already written win. A refused setting is logged by key, never by value.
func mergeManagerEnv(path string, kv map[string]string) error {
	warnings, err := managerenv.Merge(path, kv, func(p string, data []byte) error {
		return writeFileAtomic(p, data, 0o600)
	})
	for _, w := range warnings {
		fmt.Fprintf(os.Stderr, "manager-bootstrap: %s\n", w)
	}
	return err
}
