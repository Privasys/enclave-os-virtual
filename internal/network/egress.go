package network

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"net"
	"net/url"
	"os/exec"
	"regexp"
	"strconv"
	"strings"

	"github.com/Privasys/enclave-os-virtual/internal/manifest"
)

// Egress proxy-only: the container's own netns refuses every connection it
// did not ask for, and lets out only the app's proxy uid.
//
// An app that sends its traffic through an in-container proxy with an
// allow-list cannot stop a process it runs, under another uid, from opening
// sockets directly: the app is the thing being confined, so it cannot be the
// one enforcing it. The manifest asks for proxy-only, and the runtime writes
// the rules into the container's netns after the task is created and before
// it starts, so the app's first instruction already runs under them. The
// container holds neither CAP_NET_ADMIN nor CAP_NET_RAW, so nothing inside it
// can read or change them.
//
// The rules are read back from the netns after they are installed, and the
// load goes on only if the read-back is exactly the ruleset built here: no
// rules, or other rules, and the task is never started. The fact attested in
// the leaf (OID 5.3) is a hash of that read-back.

// Egress is what network.Attach installs for a proxy-only container.
type Egress struct {
	// ProxyUID is the only uid whose new connections may leave the
	// container. Never 0 (manifest.Network.Validate).
	ProxyUID int
	// InPorts are the TCP ports the host (the bridge gateway, on eth0) may
	// open connections to: the app's port, and the health check's port when
	// the manifest names a different one. Sorted, no duplicates.
	InPorts []int
}

// EgressFor returns the rules a container's manifest asks for, or nil when
// it asks for none. appPort is the port Caddy and the health check reach;
// hc is the health check as the manager will run it.
func EgressFor(n *manifest.Network, appPort int, hc *manifest.HealthCheck) (*Egress, error) {
	if err := n.Validate(); err != nil {
		return nil, err
	}
	if n == nil || n.Egress == "" {
		return nil, nil
	}
	if appPort <= 0 || appPort > 65535 {
		return nil, fmt.Errorf("network: egress %s needs the app's port", n.Egress)
	}
	ports := []int{appPort}
	if p, err := healthCheckPort(hc); err != nil {
		return nil, err
	} else if p > 0 && p != appPort {
		ports = append(ports, p)
		if ports[1] < ports[0] {
			ports[0], ports[1] = ports[1], ports[0]
		}
	}
	return &Egress{ProxyUID: n.ProxyUID, InPorts: ports}, nil
}

// healthCheckPort is the TCP port the manager's health check dials: the
// port of its http URL, or of its tcp address. 0 when there is no check.
func healthCheckPort(hc *manifest.HealthCheck) (int, error) {
	if hc == nil {
		return 0, nil
	}
	var hostport string
	switch {
	case hc.HTTP != "":
		u, err := url.Parse(hc.HTTP)
		if err != nil || u.Host == "" {
			return 0, fmt.Errorf("network: health check URL %q has no host", hc.HTTP)
		}
		hostport = u.Host
		if u.Port() == "" {
			switch u.Scheme {
			case "http":
				return 80, nil
			case "https":
				return 443, nil
			}
			return 0, fmt.Errorf("network: health check URL %q has no port", hc.HTTP)
		}
	case hc.TCP != "":
		hostport = hc.TCP
	default:
		return 0, nil
	}
	_, p, err := net.SplitHostPort(hostport)
	if err != nil {
		return 0, fmt.Errorf("network: health check address %q: %w", hostport, err)
	}
	port, err := strconv.Atoi(p)
	if err != nil || port <= 0 || port > 65535 {
		return 0, fmt.Errorf("network: health check port %q", p)
	}
	return port, nil
}

// Rules is the filter table for one family, in the exact form iptables-save
// prints it back, so the read-back can be compared line for line.
//
// OUTPUT: loopback, replies to connections already accepted, and new
// connections from the proxy uid only. INPUT: loopback, replies, and new TCP
// connections from the bridge gateway on eth0 to InPorts (IPv4 only:
// containers have no IPv6 address, and the gateway is IPv4). FORWARD: none.
// Every chain's policy is DROP, for both families.
func (e *Egress) Rules(v6 bool) string {
	var b strings.Builder
	b.WriteString("*filter\n:INPUT DROP [0:0]\n:FORWARD DROP [0:0]\n:OUTPUT DROP [0:0]\n")
	b.WriteString("-A INPUT -i lo -j ACCEPT\n")
	b.WriteString("-A INPUT -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT\n")
	if !v6 {
		for _, p := range e.InPorts {
			fmt.Fprintf(&b, "-A INPUT -s %s/32 -i eth0 -p tcp -m tcp --dport %d -j ACCEPT\n", GatewayIP, p)
		}
	}
	b.WriteString("-A OUTPUT -o lo -j ACCEPT\n")
	b.WriteString("-A OUTPUT -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT\n")
	fmt.Fprintf(&b, "-A OUTPUT -m owner --uid-owner %d -j ACCEPT\n", e.ProxyUID)
	b.WriteString("COMMIT\n")
	return b.String()
}

var counters = regexp.MustCompile(` \[\d+:\d+\]$`)

// normaliseSave keeps what iptables-save says about the rules and drops what
// changes from one read to the next: its comment lines (a timestamp) and the
// chain counters. Lines keep their order: rule order is meaning.
func normaliseSave(save string) string {
	var b strings.Builder
	for _, line := range strings.Split(strings.ReplaceAll(save, "\r\n", "\n"), "\n") {
		line = strings.TrimRight(line, " \t")
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if strings.HasPrefix(line, ":") {
			line = counters.ReplaceAllString(line, " [0:0]")
		}
		b.WriteString(line)
		b.WriteByte('\n')
	}
	return b.String()
}

// EgressFact is the value attested at OID 5.3: the mode, then the SHA-256 of
// the normalised read-back of both families (IPv4, a NUL byte, IPv6).
func EgressFact(read4, read6 string) string {
	h := sha256.New()
	h.Write([]byte(normaliseSave(read4)))
	h.Write([]byte{0})
	h.Write([]byte(normaliseSave(read6)))
	return manifest.EgressProxyOnly + " sha256:" + hex.EncodeToString(h.Sum(nil))
}

// The netns commands, replaced in tests. ns is the container's init PID.
var (
	nsRestore = func(ns string, v6 bool, rules string) error {
		cmd := exec.Command("nsenter", "-t", ns, "-n", tool(v6, "restore"))
		cmd.Stdin = strings.NewReader(rules)
		if out, err := cmd.CombinedOutput(); err != nil {
			return fmt.Errorf("%s: %w: %s", tool(v6, "restore"), err, bytes.TrimSpace(out))
		}
		return nil
	}
	nsSave = func(ns string, v6 bool) (string, error) {
		out, err := exec.Command("nsenter", "-t", ns, "-n", tool(v6, "save"), "-t", "filter").Output()
		if err != nil {
			return "", fmt.Errorf("%s: %w", tool(v6, "save"), err)
		}
		return string(out), nil
	}
)

func tool(v6 bool, verb string) string {
	if v6 {
		return "ip6tables-" + verb
	}
	return "iptables-" + verb
}

// installEgress writes e's rules into the netns of ns, reads them back, and
// returns the attested fact. Any failure, or a read-back that differs from
// what was written, is an error: the caller does not start the task.
func installEgress(ns string, e *Egress) (string, error) {
	var read [2]string
	for i, v6 := range []bool{false, true} {
		want := e.Rules(v6)
		if err := nsRestore(ns, v6, want); err != nil {
			return "", fmt.Errorf("network: egress rules not installed: %w", err)
		}
		got, err := nsSave(ns, v6)
		if err != nil {
			return "", fmt.Errorf("network: egress rules not read back: %w", err)
		}
		if normaliseSave(got) != normaliseSave(want) {
			return "", fmt.Errorf("network: egress rules read back differ from the rules written (%s)", tool(v6, "save"))
		}
		read[i] = got
	}
	return EgressFact(read[0], read[1]), nil
}

// PlannedEgressFact is the fact OID 5.3 will carry once e's rules are
// installed: the EgressFact of the rules as built. installEgress refuses any
// read-back that differs from what it wrote, so an installed confinement
// always reads back to this value; the runtime computes it before any vault
// call, so the vault-leg identity can carry it, and refuses the start if the
// installed fact is not this one. Empty when e is nil (no confinement).
func PlannedEgressFact(e *Egress) string {
	if e == nil {
		return ""
	}
	return EgressFact(e.Rules(false), e.Rules(true))
}
