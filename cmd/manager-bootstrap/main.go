// manager-bootstrap is a Type=oneshot helper that runs before manager.service
// on first boot. It enrolls the enclave with the management service: a
// pre-approved enclave redeems its bootstrap token during the LUKS phase
// (`dek` subcommand, below) and this run persists the stashed payload; a
// legacy enclave self-registers (TDX quote bound to an ephemeral key) and
// blocks until a platform admin approves the machine. Either way the CA
// bundle and per-enclave credential land on /data — enrolment (pre-approval
// or admin approval) is the only way a new VM obtains a CA.
//
// With `dek --device <dev>` (run by luks-setup BEFORE data.mount) it resolves
// the vault-backed /data DEK and prints it (hex) on stdout: reconstruction
// via the LUKS2 header locator on reboots, pre-approval redemption + key
// creation on first boot. Exit 3 means the volume is not vault-managed and
// luks-setup falls back to the BYOK metadata passphrase.
//
// With -measurements it instead posts a fresh TDX quote for the
// measurement audit log and always exits 0.
package main

import (
	"context"
	"errors"
	"fmt"
	"os"
	"strconv"
	"time"

	"go.uber.org/zap"

	"github.com/Privasys/enclave-os-virtual/internal/bootstrap"
	"github.com/Privasys/enclave-os-virtual/internal/managerenv"
	"github.com/Privasys/enclave-os-virtual/internal/roots"
	"github.com/Privasys/enclave-os-virtual/internal/stalekeys"
	"github.com/Privasys/enclave-os-virtual/internal/vaultkey"
)

func main() {
	// Before any TLS client: the image's roots only (internal/roots).
	if err := roots.Harden(); err != nil {
		fmt.Fprintf(os.Stderr, "manager-bootstrap: %v\n", err)
		os.Exit(1)
	}
	cfg := bootstrap.Config{
		DataDir:        os.Getenv("BOOTSTRAP_DATA_DIR"),
		ManagerEnvPath: os.Getenv("BOOTSTRAP_MANAGER_ENV"),
	}
	// The control plane is read from manager.env as data (internal/managerenv),
	// never from the environment: no unit loads that file into one.
	cfg.ManagementURL = mgmtURLFromEnvFile(cfg.ManagerEnvPath)
	if v := os.Getenv("BOOTSTRAP_HTTP_TIMEOUT_SECONDS"); v != "" {
		if n, err := strconv.Atoi(v); err == nil && n > 0 {
			cfg.HTTPTimeout = time.Duration(n) * time.Second
		}
	}
	// dek --device <dev>: resolve the vault-backed /data DEK for
	// luks-setup (runs BEFORE data.mount — see internal/bootstrap/dek.go).
	// stdout carries ONLY the hex DEK; all logging goes to stderr (the
	// journal, via luks-data.service).
	if len(os.Args) > 1 && os.Args[1] == "dek" {
		device := ""
		for i := 2; i < len(os.Args)-1; i++ {
			if os.Args[i] == "--device" {
				device = os.Args[i+1]
			}
		}
		if device == "" {
			fmt.Fprintln(os.Stderr, "manager-bootstrap: usage: manager-bootstrap dek --device <block-device>")
			os.Exit(1)
		}
		log, err := zap.NewDevelopment()
		if err != nil {
			fmt.Fprintf(os.Stderr, "manager-bootstrap: logger: %v\n", err)
			os.Exit(1)
		}
		// Generous overall deadline: first boot chains redeem + key
		// creation on k vaults; reboots retry mgmt/vault transients.
		ctx, cancel := context.WithTimeout(context.Background(), 15*time.Minute)
		defer cancel()
		if err := startTrustedClock(ctx, log, 10*time.Minute); err != nil {
			fmt.Fprintf(os.Stderr, "manager-bootstrap: %v\n", err)
			os.Exit(1)
		}
		dek, err := bootstrap.ResolveDataDEK(ctx, log, cfg, device)
		if errors.Is(err, bootstrap.ErrNotVaultManaged) {
			fmt.Fprintln(os.Stderr, "manager-bootstrap: volume is not vault-managed (BYOK fallback)")
			os.Exit(3)
		}
		if err != nil {
			fmt.Fprintf(os.Stderr, "manager-bootstrap: %v\n", err)
			os.Exit(1)
		}
		fmt.Println(dek)
		return
	}

	// check-dek --device <dev>: the check-only boot (data-key-check.sh). Reads
	// the key of a copy of /data from the vaults, tests it on the header and
	// prints one line. It changes nothing, here or at the vaults.
	if len(os.Args) == 4 && os.Args[1] == "check-dek" && os.Args[2] == "--device" {
		log, err := zap.NewDevelopment()
		if err != nil {
			fmt.Fprintf(os.Stderr, "manager-bootstrap: logger: %v\n", err)
			os.Exit(1)
		}
		ctx, cancel := context.WithTimeout(context.Background(), 18*time.Minute)
		defer cancel()
		if err := startTrustedClock(ctx, log, 10*time.Minute); err != nil {
			fmt.Println(bootstrap.KeyCheckLine(vaultkey.UnknownKeyCheck("", err)))
			return
		}
		fmt.Println(bootstrap.KeyCheckLine(bootstrap.CheckDataKeyAtBoot(ctx, log, cfg, os.Args[3])))
		return
	}

	// rotate-dek --device <dev> --bundle <file|->: move the /data DEK onto
	// another vault constellation with fresh material, so the one it was
	// created on can be decommissioned. Operator-run while the machine is up;
	// the volume stays openable throughout (see bootstrap.RotateDataDEK).
	if len(os.Args) > 1 && os.Args[1] == "rotate-dek" {
		device, bundlePath := "", ""
		for i := 2; i < len(os.Args)-1; i++ {
			switch os.Args[i] {
			case "--device":
				device = os.Args[i+1]
			case "--bundle":
				bundlePath = os.Args[i+1]
			}
		}
		if device == "" || bundlePath == "" {
			fmt.Fprintln(os.Stderr, "manager-bootstrap: usage: manager-bootstrap rotate-dek --device <block-device> --bundle <file|->")
			os.Exit(1)
		}
		log, err := zap.NewDevelopment()
		if err != nil {
			fmt.Fprintf(os.Stderr, "manager-bootstrap: logger: %v\n", err)
			os.Exit(1)
		}
		b, err := bootstrap.LoadRotateBundle(bundlePath)
		if err != nil {
			fmt.Fprintf(os.Stderr, "manager-bootstrap: %v\n", err)
			os.Exit(1)
		}
		// Same budget as the boot path: reconstruct plus a create on k vaults.
		ctx, cancel := context.WithTimeout(context.Background(), 15*time.Minute)
		defer cancel()
		if err := startTrustedClock(ctx, log, 10*time.Minute); err != nil {
			fmt.Fprintf(os.Stderr, "manager-bootstrap: %v\n", err)
			os.Exit(1)
		}
		if err := bootstrap.RotateDataDEK(ctx, log, cfg, device, b); err != nil {
			// A generation the failed rotation could not discard stays listed
			// for the manager's re-check and the monitor.
			if store, serr := stalekeys.Open(stalekeys.Path); serr == nil {
				if _, rerr := store.Record(err); rerr != nil {
					fmt.Fprintf(os.Stderr, "manager-bootstrap: recording a stale key generation: %v\n", rerr)
				}
			}
			fmt.Fprintf(os.Stderr, "manager-bootstrap: %v\n", err)
			os.Exit(1)
		}
		return
	}

	// -measurements: post a fresh TDX quote to the management service
	// for the measurement audit log (enclave-measurements.service, runs
	// on boots where the enclave is already registered). Always exits 0:
	// the audit trail must never break a boot, and legacy enclaves
	// without a per-enclave credential simply skip it.
	if len(os.Args) > 1 && os.Args[1] == "-measurements" {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
		defer cancel()
		if err := startTrustedClock(ctx, zap.NewNop(), time.Minute); err != nil {
			fmt.Fprintf(os.Stderr, "manager-bootstrap: measurements not reported: %v\n", err)
			return
		}
		if err := bootstrap.ReportMeasurements(ctx, cfg); err != nil {
			fmt.Fprintf(os.Stderr, "manager-bootstrap: measurements not reported: %v\n", err)
		}
		// With /data open, confirm the key locator this boot used with the
		// enclave's credential: the control plane records it (a first one,
		// or a renewal's pending one). Best-effort, like the report: the boot
		// was already checked before /data opened.
		if err := bootstrap.ConfirmBootLocator(ctx, cfg); err != nil {
			fmt.Fprintf(os.Stderr, "manager-bootstrap: data key locator not confirmed: %v\n", err)
		}
		return
	}

	// MGMT_URL may be absent on first boot before manager.env exists;
	// the self-registration path resolves it from instance metadata.
	// No overall deadline: the registration flow legitimately blocks
	// until an admin approves (per-request timeouts still apply).
	// Registration must not stall on a missing clock: anything in it that
	// needs trusted time fails and retries on its own.
	if err := startTrustedClock(context.Background(), zap.NewNop(), 2*time.Minute); err != nil {
		fmt.Fprintf(os.Stderr, "manager-bootstrap: %v (continuing)\n", err)
	}
	if err := bootstrap.Run(context.Background(), cfg); err != nil {
		fmt.Fprintf(os.Stderr, "manager-bootstrap: %v\n", err)
		os.Exit(1)
	}
}

// mgmtURLFromEnvFile is MGMT_URL from manager.env, or "" when the enclave is
// not registered yet (the bootstrap then uses the image's pinned control
// plane). A refused line is logged by key only.
func mgmtURLFromEnvFile(path string) string {
	if path == "" {
		path = managerenv.Path
	}
	s, warnings, err := managerenv.Read(path)
	if err != nil {
		fmt.Fprintf(os.Stderr, "manager-bootstrap: read manager.env: %v\n", err)
		return ""
	}
	for _, w := range warnings {
		fmt.Fprintf(os.Stderr, "manager-bootstrap: %s\n", w)
	}
	return s.Get("MGMT_URL")
}
