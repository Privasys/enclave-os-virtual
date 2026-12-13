package main

import (
	"flag"
	"fmt"
	"os"
	"strings"

	"github.com/Privasys/enclave-os-virtual/internal/managerenv"
)

// applyEnvFile sets each flag in byKey that the command line left unset from
// manager.env's accepted settings (internal/managerenv), and isolation from
// PRIVASYS_ISOLATION_USERNS. A line the file holds but managerenv refuses is
// ignored with a warning naming its key, never its value.
func applyEnvFile(fs *flag.FlagSet, path string, byKey map[string]*string, isolation *bool) error {
	s, report, err := managerenv.ReadReport(path)
	if err != nil {
		return fmt.Errorf("read %s: %w", path, err)
	}
	for _, w := range report.Warnings {
		fmt.Fprintf(os.Stderr, "manager: %s\n", w)
	}
	// Names only: proof in the start log that the keys the image pins were
	// read and skipped.
	if len(report.Ignored) > 0 {
		fmt.Fprintf(os.Stderr, "manager: manager.env: pinned by the image, skipped: %s\n", strings.Join(report.Ignored, ", "))
	}
	given := map[string]bool{}
	fs.Visit(func(f *flag.Flag) { given[f.Name] = true })
	flagOf := map[string]string{
		"MGMT_URL":            "mgmt-url",
		"ENCLAVE_ID":          "enclave-id",
		"ENCLAVE_TOKEN":       "enclave-token",
		"MACHINE_NAME":        "machine-name",
		"HOSTNAME_SUFFIX":     "hostname",
		"PLATFORM_HOSTNAME":   "platform-hostname",
		"TUNNEL_GATEWAYS":     "tunnel-gateways",
		"TUNNEL_SERVER_NAME":  "tunnel-server-name",
		"PROXY_PROTOCOL_FROM": "proxy-protocol-from",
	}
	for key, dst := range byKey {
		name, ok := flagOf[key]
		if !ok {
			return fmt.Errorf("manager.env key %s has no flag", key)
		}
		if given[name] {
			continue
		}
		if v := s.Get(key); v != "" {
			*dst = v
		}
	}
	if !given["isolation-userns"] && s.Get("PRIVASYS_ISOLATION_USERNS") == "true" {
		*isolation = true
	}
	return nil
}
