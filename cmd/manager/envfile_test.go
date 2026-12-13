package main

import (
	"flag"
	"os"
	"path/filepath"
	"testing"
)

// manager.env fills the flags the command line left unset, a flag given on
// the command line wins, and a refused line sets nothing.
func TestApplyEnvFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "manager.env")
	body := "MGMT_URL=https://api.developer.test.privasys.org\n" +
		"HOSTNAME_SUFFIX=apps.test.privasys.org\n" +
		"MACHINE_NAME=$(id)\n" +
		"PRIVASYS_ISOLATION_USERNS=true\n" +
		"LD_PRELOAD=/data/x.so\n"
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	fs := flag.NewFlagSet("serve", flag.ContinueOnError)
	mgmt := fs.String("mgmt-url", "", "")
	host := fs.String("hostname", "", "")
	machine := fs.String("machine-name", "", "")
	iso := fs.Bool("isolation-userns", false, "")
	if err := fs.Parse([]string{"--hostname", "given.example.com"}); err != nil {
		t.Fatal(err)
	}
	if err := applyEnvFile(fs, path, map[string]*string{
		"MGMT_URL":        mgmt,
		"HOSTNAME_SUFFIX": host,
		"MACHINE_NAME":    machine,
	}, iso); err != nil {
		t.Fatal(err)
	}
	if *mgmt != "https://api.developer.test.privasys.org" {
		t.Errorf("mgmt-url = %q", *mgmt)
	}
	if *host != "given.example.com" {
		t.Errorf("a given flag was overridden: hostname = %q", *host)
	}
	if *machine != "" {
		t.Errorf("a refused line set machine-name = %q", *machine)
	}
	if !*iso {
		t.Error("isolation-userns not set from the file")
	}
	if _, set := os.LookupEnv("LD_PRELOAD"); set {
		t.Error("LD_PRELOAD reached the environment")
	}
}
