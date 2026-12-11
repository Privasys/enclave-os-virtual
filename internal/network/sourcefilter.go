package network

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"strconv"
	"strings"
)

// procSysNet is where the network sysctls live; a test points it elsewhere.
var procSysNet = "/proc/sys/net/"

// The manager tells the host (Caddy, which dials it from loopback or a host
// address) from a container (which dials it over the bridge) by the source
// address alone: only a host caller reaches an app host or an operator route.
// That holds while the kernel drops a packet arriving on the bridge with a host
// address as its source: accept_local must stay 0, and reverse-path filtering
// stays on for the bridge. Both are set here and read back, and anything else
// is an error Setup returns, so the manager does not start (an image change
// cannot quietly undo it).
func checkSourceFilters() error {
	conf := procSysNet + "ipv4/conf/"
	for _, p := range []string{conf + "all/accept_local", conf + BridgeName + "/accept_local"} {
		_ = os.WriteFile(p, []byte("0\n"), 0o644)
	}
	_ = os.WriteFile(conf+BridgeName+"/rp_filter", []byte("1\n"), 0o644)

	if problem := sourceFilterProblem(
		readSysctl(conf+"all/accept_local"), readSysctl(conf+BridgeName+"/accept_local"),
		readSysctl(conf+"all/rp_filter"), readSysctl(conf+BridgeName+"/rp_filter"),
	); problem != "" {
		return fmt.Errorf("container source filtering is not in force on %s (%s); a container could pass for the host", BridgeName, problem)
	}
	return nil
}

// readSysctl reads an integer sysctl, -1 when it is missing or unreadable.
func readSysctl(p string) int {
	b, err := os.ReadFile(p)
	if err != nil {
		return -1
	}
	n, err := strconv.Atoi(strings.TrimSpace(string(b)))
	if err != nil {
		return -1
	}
	return n
}

// sourceFilterProblem judges the read-back values (-1 when unreadable). The
// kernel uses the larger of all and the interface for rp_filter, and accepts
// local sources on an interface if either accept_local is set.
func sourceFilterProblem(acceptAll, acceptBridge, rpAll, rpBridge int) string {
	switch {
	case acceptAll != 0 || acceptBridge != 0:
		return "accept_local is not 0"
	case max(rpAll, rpBridge) < 1:
		return "rp_filter is off for the bridge"
	}
	return ""
}

// The guards above and in Setup are IPv4 only, and so is the container
// network: addresses, routes and NAT. IPv6 has neither accept_local nor
// rp_filter, and the manager's listener on :9443 takes IPv6 too. So when the
// kernel has IPv6 at all, the bridge gets none (disable_ipv6, which drops its
// link-local address, the one IPv6 address a container could reach the host
// on), and ip6tables closes :9443 to everything but loopback and drops any
// IPv6 packet forwarded to or from the bridge. A container then has no IPv6
// path to the manager, another container or out, and nothing outside the guest
// reaches :9443 over IPv6. Any step that fails is an error Setup returns.
func guardIPv6() error {
	if _, err := os.Stat(procSysNet + "ipv6"); errors.Is(err, os.ErrNotExist) {
		return nil // IPv6 is not in this kernel (ipv6.disable=1): nothing to guard
	}
	p := procSysNet + "ipv6/conf/" + BridgeName + "/disable_ipv6"
	_ = os.WriteFile(p, []byte("1\n"), 0o644)
	if v := readSysctl(p); v != 1 {
		return fmt.Errorf("IPv6 is still on for %s (disable_ipv6 = %d)", BridgeName, v)
	}
	input, forward := ipv6Guards()
	for _, g := range input {
		if !ip6tablesHas(g) {
			if err := ip6tables(append([]string{"-A"}, g...)...); err != nil {
				return fmt.Errorf("manager-port IPv6 guard: %w", err)
			}
		}
	}
	for _, rule := range forward {
		g := append([]string{"FORWARD"}, rule...)
		if !ip6tablesHas(g) {
			if err := ip6tables(append([]string{"-I", "FORWARD", "1"}, rule...)...); err != nil {
				return fmt.Errorf("forward IPv6 guard %v: %w", rule, err)
			}
		}
	}
	return nil
}

// ip6tables and ip6tablesHas run the binary; a test replaces them.
var (
	ip6tables    = func(args ...string) error { return run("ip6tables", args...) }
	ip6tablesHas = func(rule []string) bool {
		return exec.Command("ip6tables", append([]string{"-C"}, rule...)...).Run() == nil
	}
)

// ipv6Guards are the IPv6 rules: INPUT rules with their chain, appended in
// order (the loopback ACCEPT must precede the DROP, as for IPv4: health probes
// may dial localhost as ::1), and FORWARD rules without it, inserted at the
// head. Unlike IPv4, the bridge is not accepted on :9443: nothing legitimate
// arrives there over IPv6.
func ipv6Guards() (input, forward [][]string) {
	port := strconv.Itoa(ManagerPort)
	input = [][]string{
		{"INPUT", "-p", "tcp", "--dport", port, "-i", "lo", "-j", "ACCEPT"},
		{"INPUT", "-p", "tcp", "--dport", port, "-j", "DROP"},
	}
	forward = [][]string{
		{"-i", BridgeName, "-j", "DROP"},
		{"-o", BridgeName, "-j", "DROP"},
	}
	return input, forward
}
