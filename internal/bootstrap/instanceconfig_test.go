package bootstrap

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// TestInstanceConfigHostname runs the image's instance-config script with stub
// curl, hostname and sleep commands: the name the manager starts under must
// not depend on the metadata service answering at that moment.
func TestInstanceConfigHostname(t *testing.T) {
	if _, err := exec.LookPath("bash"); err != nil || os.PathSeparator != '/' {
		t.Skip("needs bash on a Unix host")
	}
	src, err := os.ReadFile("../../build/image/mkosi.extra/usr/lib/enclave-os/instance-config")
	if err != nil {
		t.Fatal(err)
	}
	const registered = "HOSTNAME_SUFFIX=example.org\nPLATFORM_HOSTNAME=imperial-1.example.org\n"
	for _, c := range []struct {
		name, curl, env string
		want, calls     string
	}{
		{"metadata answers", `echo meta-1`, registered, "meta-1", "1"},
		{"answers on the third attempt", `[ "$n" -ge 3 ] || exit 7; echo meta-1`, registered, "meta-1", "3"},
		{"never answers", `exit 28`, registered, "imperial-1", "5"},
		{"breaks off in the middle", `echo met; exit 18`, registered, "imperial-1", "5"},
		{"does not resolve", `exit 6`, registered, "imperial-1", "5"},
		{"has no such key", `exit 22`, registered, "imperial-1", "1"},
		{"answers with something else", `echo 'x; reboot'`, registered, "imperial-1", "1"},
		{"never answers, not registered", `exit 28`, "", "", "5"},
		{"registration without a suffix", `exit 28`, "PLATFORM_HOSTNAME=imperial-1.example.org\n", "", "5"},
		{"registration under another suffix", `exit 28`, "HOSTNAME_SUFFIX=example.com\nPLATFORM_HOSTNAME=imperial-1.example.org\n", "", "5"},
		{"registered name is not a label", `exit 28`, "HOSTNAME_SUFFIX=example.org\nPLATFORM_HOSTNAME=a.b.example.org\n", "", "5"},
	} {
		t.Run(c.name, func(t *testing.T) {
			dir := t.TempDir()
			write := func(name, body string, mode os.FileMode) string {
				p := filepath.Join(dir, name)
				if err := os.WriteFile(p, []byte(body), mode); err != nil {
					t.Fatal(err)
				}
				return p
			}
			env := filepath.Join(dir, "manager.env")
			if c.env != "" {
				write("manager.env", c.env, 0o600)
			}
			script := strings.ReplaceAll(strings.ReplaceAll(string(src), "\r\n", "\n"), "ENV_FILE=/data/manager.env\n", "ENV_FILE="+env+"\n")
			if !strings.Contains(script, "ENV_FILE="+env) {
				t.Fatal("the script no longer names its environment file as expected")
			}
			p := write("instance-config", script, 0o700)
			write("curl", "#!/bin/bash\necho x >>"+dir+"/calls\nn=$(wc -l <"+dir+"/calls)\n"+c.curl+"\n", 0o700)
			write("hostname", "#!/bin/bash\nif [ $# -gt 0 ]; then printf %s \"$1\" >"+dir+"/set; else echo localhost; fi\n", 0o700)
			write("sleep", "#!/bin/bash\n", 0o700)

			cmd := exec.Command("bash", p, "hostname")
			cmd.Env = []string{"PATH=" + dir + ":" + os.Getenv("PATH")}
			out, err := cmd.CombinedOutput()
			if err != nil {
				t.Fatalf("%v: %s", err, out)
			}
			got, _ := os.ReadFile(filepath.Join(dir, "set"))
			if string(got) != c.want {
				t.Errorf("hostname set to %q, want %q (%s)", got, c.want, out)
			}
			calls, _ := os.ReadFile(filepath.Join(dir, "calls"))
			if n := strings.Count(string(calls), "\n"); n != int(c.calls[0]-'0') {
				t.Errorf("metadata asked %d times, want %s", n, c.calls)
			}
		})
	}
}
