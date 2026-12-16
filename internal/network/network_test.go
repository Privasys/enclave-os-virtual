// Copyright (c) Privasys. All rights reserved.
// SPDX-License-Identifier: AGPL-3.0-only

package network

import (
	"errors"
	"net"
	"strings"
	"testing"
)

func nameserversOf(body []byte) []string {
	var ns []string
	for _, line := range strings.Split(string(body), "\n") {
		f := strings.Fields(line)
		if len(f) >= 2 && f[0] == "nameserver" {
			ns = append(ns, f[1])
		}
	}
	return ns
}

func TestResolvConfFrom(t *testing.T) {
	cases := []struct {
		name     string
		upstream string
		want     []string
	}{
		{
			// The GCE case: the only DHCP-issued upstream is the metadata IP.
			// It MUST be stripped and replaced with public DNS, or every
			// container's DNS black-holes against Setup's FORWARD drop.
			name:     "gce metadata-only upstream falls back to public",
			upstream: "nameserver 169.254.169.254\n",
			want:     []string{fallbackNameserverPrimary, fallbackNameserverSecondary},
		},
		{
			name:     "public upstreams pass through untouched",
			upstream: "nameserver 9.9.9.9\nnameserver 149.112.112.112\n",
			want:     []string{"9.9.9.9", "149.112.112.112"},
		},
		{
			name:     "metadata stripped, public upstream kept",
			upstream: "nameserver 169.254.169.254\nnameserver 9.9.9.9\n",
			want:     []string{"9.9.9.9"},
		},
		{
			// A host resolver on a private address is unreachable from a
			// container (forwardDrops) and would see every name it looks up.
			name:     "private upstreams fall back to public",
			upstream: "nameserver 10.0.0.53\nnameserver 192.168.122.1\nnameserver 172.17.0.1\nnameserver 100.100.100.100\n",
			want:     []string{fallbackNameserverPrimary, fallbackNameserverSecondary},
		},
		{
			name:     "private stripped, public kept",
			upstream: "nameserver 10.0.0.53\nnameserver 9.9.9.9\n",
			want:     []string{"9.9.9.9"},
		},
		{
			// Containers have no IPv6 (guardIPv6).
			name:     "IPv6 upstreams dropped",
			upstream: "nameserver 2001:4860:4860::8888\nnameserver fe80::1%eth0\n",
			want:     []string{fallbackNameserverPrimary, fallbackNameserverSecondary},
		},
		{
			name:     "loopback stub dropped",
			upstream: "nameserver 127.0.0.53\n",
			want:     []string{fallbackNameserverPrimary, fallbackNameserverSecondary},
		},
		{
			name:     "empty upstream falls back to public",
			upstream: "",
			want:     []string{fallbackNameserverPrimary, fallbackNameserverSecondary},
		},
		{
			// search/options lines are dropped; only nameservers propagate.
			name:     "search and options ignored",
			upstream: "search c.example.internal\noptions ndots:5\nnameserver 9.9.9.9\n",
			want:     []string{"9.9.9.9"},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := nameserversOf(resolvConfFrom([]byte(tc.upstream)))
			if strings.Join(got, ",") != strings.Join(tc.want, ",") {
				t.Fatalf("resolvConfFrom(%q) nameservers = %v, want %v", tc.upstream, got, tc.want)
			}
		})
	}
}

// Containers reach neither the metadata plane nor each other through the host.
func TestForwardDropsIsolateContainers(t *testing.T) {
	want := map[string]bool{
		strings.Join([]string{"-s", Subnet, "-d", linkLocalCIDR, "-j", "DROP"}, " "):  false,
		strings.Join([]string{"-i", BridgeName, "-o", BridgeName, "-j", "DROP"}, " "): false,
		// Nothing from outside the guest opens a connection into the bridge.
		strings.Join([]string{"-o", BridgeName, "!", "-i", BridgeName, "-m", "conntrack", "--ctstate", "NEW", "-j", "DROP"}, " "): false,
	}
	// No private or reserved address outside the bridge.
	for _, cidr := range []string{
		"0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8", "172.16.0.0/12",
		"192.0.0.0/24", "192.0.2.0/24", "192.88.99.0/24", "192.168.0.0/16", "198.18.0.0/15",
		"198.51.100.0/24", "203.0.113.0/24", "224.0.0.0/4", "240.0.0.0/4",
	} {
		want[strings.Join([]string{"-s", Subnet, "!", "-o", BridgeName, "-d", cidr, "-j", "DROP"}, " ")] = false
	}
	for _, r := range forwardDrops() {
		k := strings.Join(r, " ")
		if _, ok := want[k]; ok {
			want[k] = true
		}
	}
	for k, seen := range want {
		if !seen {
			t.Errorf("missing FORWARD rule: %s", k)
		}
	}
	if len(forwardDrops()) != len(want) {
		t.Errorf("forwardDrops has %d rules, want %d", len(forwardDrops()), len(want))
	}
}

func TestIsGlobalIPv4(t *testing.T) {
	for s, want := range map[string]bool{
		"1.1.1.1": true, "8.8.8.8": true, "34.13.14.138": true, "198.244.201.58": true,
		"10.128.0.5": false, "10.88.0.1": false, "172.16.0.1": false, "172.31.255.255": false,
		"192.168.122.1": false, "100.64.0.1": false, "100.127.255.255": false,
		"169.254.169.254": false, "127.0.0.53": false, "0.0.0.0": false,
		"192.0.2.1": false, "198.18.0.1": false, "224.0.0.251": false, "255.255.255.255": false,
		"172.32.0.1": true, "100.128.0.1": true, "192.169.0.1": true,
		"2001:4860:4860::8888": false, "::ffff:10.0.0.1": false, "not-an-ip": false, "": false,
	} {
		if got := isGlobalIPv4(s); got != want {
			t.Errorf("isGlobalIPv4(%q) = %v, want %v", s, got, want)
		}
	}
}

// fakeIPtables stands in for the iptables binary: have holds the rules in
// force (chain first), calls the commands run.
type fakeIPtables struct {
	have  map[string]bool
	calls []string
	fail  bool
	stick bool // false: an inserted rule never shows up as in force
}

func (f *fakeIPtables) install(t *testing.T) {
	t.Helper()
	if f.have == nil {
		f.have = map[string]bool{}
	}
	oldRun, oldHas := iptables, iptablesHas
	iptables = func(args ...string) error {
		f.calls = append(f.calls, strings.Join(args, " "))
		if f.fail {
			return errors.New("iptables failed")
		}
		if f.stick && len(args) > 3 && args[0] == "-I" {
			f.have[strings.Join(append([]string{args[1]}, args[3:]...), " ")] = true
		}
		return nil
	}
	iptablesHas = func(rule []string) bool { return f.have[strings.Join(rule, " ")] }
	t.Cleanup(func() { iptables, iptablesHas = oldRun, oldHas })
}

func TestGuardForward(t *testing.T) {
	t.Run("every rule inserted at the head of FORWARD", func(t *testing.T) {
		f := &fakeIPtables{stick: true}
		f.install(t)
		if err := guardForward(); err != nil {
			t.Fatal(err)
		}
		if len(f.calls) != len(forwardDrops()) {
			t.Fatalf("%d inserts, want %d", len(f.calls), len(forwardDrops()))
		}
		for i, r := range forwardDrops() {
			if want := "-I FORWARD 1 " + strings.Join(r, " "); f.calls[i] != want {
				t.Errorf("call %d = %q, want %q", i, f.calls[i], want)
			}
		}
	})

	t.Run("rules already in force are not added again", func(t *testing.T) {
		f := &fakeIPtables{have: map[string]bool{}}
		for _, r := range forwardDrops() {
			f.have["FORWARD "+strings.Join(r, " ")] = true
		}
		f.install(t)
		if err := guardForward(); err != nil || len(f.calls) != 0 {
			t.Fatalf("err %v, calls %v; want nothing added", err, f.calls)
		}
	})

	t.Run("a rule that does not take refuses to start", func(t *testing.T) {
		f := &fakeIPtables{stick: false}
		f.install(t)
		if err := guardForward(); err == nil {
			t.Fatal("no error when the rules are not in force after setup")
		}
	})

	t.Run("one rule missing after setup refuses to start", func(t *testing.T) {
		f := &fakeIPtables{have: map[string]bool{}}
		for _, r := range forwardDrops() {
			f.have["FORWARD "+strings.Join(r, " ")] = true
		}
		last := forwardDrops()[len(forwardDrops())-1]
		delete(f.have, "FORWARD "+strings.Join(last, " "))
		f.install(t)
		if err := guardForward(); err == nil {
			t.Fatal("no error when a rule is missing after setup")
		}
	})

	t.Run("iptables failing refuses", func(t *testing.T) {
		f := &fakeIPtables{fail: true}
		f.install(t)
		if err := guardForward(); err == nil {
			t.Fatal("no error when iptables fails")
		}
	})
}

// Containers have no IPv6 at all: the IPv6 FORWARD guards drop every packet
// to or from the bridge, with no address or port condition that could leave a
// range open. A change that narrows them fails here.
func TestIPv6ForwardGuardsCoverTheWholeBridge(t *testing.T) {
	_, forward := ipv6Guards()
	want := map[string]bool{
		"-i " + BridgeName + " -j DROP": false,
		"-o " + BridgeName + " -j DROP": false,
	}
	for _, r := range forward {
		k := strings.Join(r, " ")
		if _, ok := want[k]; !ok {
			t.Errorf("unexpected IPv6 FORWARD rule %q", k)
			continue
		}
		want[k] = true
	}
	for k, seen := range want {
		if !seen {
			t.Errorf("missing IPv6 FORWARD rule: %s", k)
		}
	}
}

func TestIsContainerAddr(t *testing.T) {
	for _, c := range []struct {
		ip   string
		want bool
	}{
		{"10.88.0.2", true},
		{"10.88.255.254", true},
		{ContainerIP(8081), true},
		{"::ffff:10.88.1.2", true},
		{GatewayIP, false},
		{"::ffff:10.88.0.1", false},
		{"127.0.0.1", false},
		{"::1", false},
		{"10.89.0.2", false},
		{"10.200.0.5", false},
	} {
		if got := IsContainerAddr(net.ParseIP(c.ip)); got != c.want {
			t.Errorf("IsContainerAddr(%s) = %v, want %v", c.ip, got, c.want)
		}
	}
	if IsContainerAddr(nil) {
		t.Error("IsContainerAddr(nil) = true")
	}
}
