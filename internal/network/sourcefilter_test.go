package network

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestSourceFilterProblem(t *testing.T) {
	for _, c := range []struct {
		name                       string
		accAll, accBr, rpAll, rpBr int
		bad                        bool
	}{
		{"defaults after setup", 0, 0, 0, 1, false},
		{"strict everywhere", 0, 0, 1, 1, false},
		{"loose all is enough", 0, 0, 2, 0, false},
		{"accept_local on all", 1, 0, 1, 1, true},
		{"accept_local on the bridge", 0, 1, 1, 1, true},
		{"rp_filter off", 0, 0, 0, 0, true},
		{"unreadable accept_local", -1, 0, 1, 1, true},
		{"unreadable rp_filter", 0, 0, -1, -1, true},
	} {
		if got := sourceFilterProblem(c.accAll, c.accBr, c.rpAll, c.rpBr) != ""; got != c.bad {
			t.Errorf("%s: problem = %v, want %v", c.name, got, c.bad)
		}
	}
}

// fakeProcSys points procSysNet at a temporary tree holding the given
// sysctls (path relative to net/ -> value) and returns its root.
func fakeProcSys(t *testing.T, files map[string]string) string {
	t.Helper()
	root := t.TempDir() + "/"
	for p, v := range files {
		full := filepath.Join(root, p)
		if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(full, []byte(v+"\n"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	old := procSysNet
	procSysNet = root
	t.Cleanup(func() { procSysNet = old })
	return root
}

func ipv4Sysctls(accAll, accBr, rpAll, rpBr string) map[string]string {
	return map[string]string{
		"ipv4/conf/all/accept_local":                accAll,
		"ipv4/conf/" + BridgeName + "/accept_local": accBr,
		"ipv4/conf/all/rp_filter":                   rpAll,
		"ipv4/conf/" + BridgeName + "/rp_filter":    rpBr,
	}
}

// checkSourceFilters sets the safe values and reads them back; a value it
// cannot set or read is an error, which Setup returns (the manager does not
// start).
func TestCheckSourceFiltersFailsClosed(t *testing.T) {
	// Unsafe values it can write are corrected.
	root := fakeProcSys(t, ipv4Sysctls("1", "1", "0", "0"))
	if err := checkSourceFilters(); err != nil {
		t.Fatalf("writable unsafe values: %v", err)
	}
	for p, want := range map[string]int{
		"ipv4/conf/all/accept_local":                0,
		"ipv4/conf/" + BridgeName + "/accept_local": 0,
		"ipv4/conf/" + BridgeName + "/rp_filter":    1,
	} {
		if got := readSysctl(root + p); got != want {
			t.Errorf("%s = %d, want %d", p, got, want)
		}
	}

	// A value it cannot set or read refuses.
	root = fakeProcSys(t, ipv4Sysctls("0", "0", "0", "1"))
	_ = os.Remove(root + "ipv4/conf/all/accept_local")
	if err := os.Mkdir(root+"ipv4/conf/all/accept_local", 0o755); err != nil {
		t.Fatal(err)
	}
	if err := checkSourceFilters(); err == nil {
		t.Error("unreadable accept_local: no error")
	}

	// No bridge entries at all (bridge missing): refused.
	fakeProcSys(t, map[string]string{"ipv4/conf/all/accept_local": "0", "ipv4/conf/all/rp_filter": "0"})
	if err := checkSourceFilters(); err == nil {
		t.Error("missing bridge sysctls: no error")
	}
}

type fakeIP6tables struct {
	have  map[string]bool
	calls []string
	fail  bool
}

func (f *fakeIP6tables) install(t *testing.T) {
	oldRun, oldHas := ip6tables, ip6tablesHas
	ip6tables = func(args ...string) error {
		f.calls = append(f.calls, strings.Join(args, " "))
		if f.fail {
			return errors.New("ip6tables: no such table")
		}
		return nil
	}
	ip6tablesHas = func(rule []string) bool { return f.have[strings.Join(rule, " ")] }
	t.Cleanup(func() { ip6tables, ip6tablesHas = oldRun, oldHas })
}

func TestGuardIPv6(t *testing.T) {
	disable := "ipv6/conf/" + BridgeName + "/disable_ipv6"
	port := "9443"

	t.Run("kernel without IPv6", func(t *testing.T) {
		fakeProcSys(t, ipv4Sysctls("0", "0", "0", "1"))
		f := &fakeIP6tables{}
		f.install(t)
		if err := guardIPv6(); err != nil || len(f.calls) != 0 {
			t.Fatalf("err %v, calls %v; want nothing done", err, f.calls)
		}
	})

	t.Run("IPv6 on: bridge disabled and every rule added in order", func(t *testing.T) {
		root := fakeProcSys(t, map[string]string{disable: "0"})
		f := &fakeIP6tables{}
		f.install(t)
		if err := guardIPv6(); err != nil {
			t.Fatal(err)
		}
		if got := readSysctl(root + disable); got != 1 {
			t.Errorf("disable_ipv6 = %d, want 1", got)
		}
		want := []string{
			"-A INPUT -p tcp --dport " + port + " -i lo -j ACCEPT",
			"-A INPUT -p tcp --dport " + port + " -j DROP",
			"-I FORWARD 1 -i " + BridgeName + " -j DROP",
			"-I FORWARD 1 -o " + BridgeName + " -j DROP",
		}
		if strings.Join(f.calls, "\n") != strings.Join(want, "\n") {
			t.Errorf("ip6tables calls:\n%s\nwant:\n%s", strings.Join(f.calls, "\n"), strings.Join(want, "\n"))
		}
	})

	t.Run("rules already present are not added again", func(t *testing.T) {
		fakeProcSys(t, map[string]string{disable: "1"})
		f := &fakeIP6tables{have: map[string]bool{}}
		input, forward := ipv6Guards()
		for _, g := range input {
			f.have[strings.Join(g, " ")] = true
		}
		for _, r := range forward {
			f.have["FORWARD "+strings.Join(r, " ")] = true
		}
		f.install(t)
		if err := guardIPv6(); err != nil || len(f.calls) != 0 {
			t.Fatalf("err %v, calls %v; want nothing added", err, f.calls)
		}
	})

	t.Run("ip6tables failing refuses", func(t *testing.T) {
		fakeProcSys(t, map[string]string{disable: "0"})
		f := &fakeIP6tables{fail: true}
		f.install(t)
		if err := guardIPv6(); err == nil {
			t.Fatal("no error when ip6tables fails")
		}
	})

	t.Run("bridge IPv6 that cannot be turned off refuses", func(t *testing.T) {
		root := fakeProcSys(t, map[string]string{"ipv6/conf/all/disable_ipv6": "0"})
		if err := os.MkdirAll(root+disable, 0o755); err != nil {
			t.Fatal(err)
		}
		f := &fakeIP6tables{}
		f.install(t)
		if err := guardIPv6(); err == nil {
			t.Fatal("no error when disable_ipv6 cannot be set")
		}
	})
}
