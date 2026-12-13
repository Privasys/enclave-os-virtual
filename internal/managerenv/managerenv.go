// Package managerenv reads and writes /data/manager.env, the per-machine
// settings the control plane delivers at registration.
//
// The file is data, never code or an environment: no shell sources it and no
// unit loads it as an EnvironmentFile, so nothing in it can reach a process
// environment (LD_PRELOAD, SSL_CERT_FILE, GODEBUG, a proxy). Each binary
// reads the keys it needs through Read, which keeps only the keys listed
// here, each with its own grammar. Merge, which writes the control plane's
// settings, applies the same rules, so a key or value Read would drop is
// never written.
package managerenv

import (
	"fmt"
	"net"
	"net/url"
	"os"
	"regexp"
	"sort"
	"strconv"
	"strings"
)

// Path is where the settings live, on the encrypted /data volume.
const Path = "/data/manager.env"

// MaxValue bounds one value. The longest legitimate one, a gateway list, is
// far shorter.
const MaxValue = 1024

var (
	dnsName = regexp.MustCompile(`^([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)*[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$`)
	label   = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$`)
	uuidRe  = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)
	// Today's credentials are base64url; older hand-made ones may be
	// standard base64. No value is ever sourced, so the charset only keeps
	// out what no credential holds.
	tokenRe = regexp.MustCompile(`^[A-Za-z0-9._~+/=-]+$`)
	keyRe   = regexp.MustCompile(`^[A-Z][A-Z0-9_]{0,63}$`)
)

// rules maps each accepted key to its grammar.
var rules = map[string]func(string) bool{
	"MGMT_URL":                  httpsOrigin,
	"ENCLAVE_ID":                uuidRe.MatchString,
	"ENCLAVE_TOKEN":             func(v string) bool { return len(v) >= 16 && tokenRe.MatchString(v) },
	"MACHINE_NAME":              label.MatchString,
	"HOSTNAME_SUFFIX":           isDNSName,
	"PLATFORM_HOSTNAME":         isDNSName,
	"TUNNEL_SERVER_NAME":        isDNSName,
	"TUNNEL_GATEWAYS":           hostPortList,
	"PROXY_PROTOCOL_FROM":       addrList,
	"PRIVASYS_ISOLATION_USERNS": func(v string) bool { return v == "true" || v == "false" },
}

// ignored are keys the control plane still sends that the image pins
// itself (internal/pinned): accepted silently, never used, never written.
var ignored = map[string]bool{
	"OIDC_ISSUER":         true,
	"OIDC_AUDIENCE":       true,
	"ATTESTATION_SERVERS": true,
}

// Keys lists the accepted keys, sorted.
func Keys() []string {
	out := make([]string, 0, len(rules))
	for k := range rules {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

// Check reports why key=value is refused, or nil when it is accepted. The
// error names the key, never the value.
func Check(key, value string) error {
	if !keyRe.MatchString(key) {
		return fmt.Errorf("a key is malformed")
	}
	if ignored[key] {
		return errIgnored
	}
	ok, known := rules[key]
	if !known {
		return fmt.Errorf("%s is not an accepted setting", key)
	}
	if len(value) > MaxValue {
		return fmt.Errorf("%s is longer than %d bytes", key, MaxValue)
	}
	if value == "" || !ok(value) {
		return fmt.Errorf("%s has a malformed value", key)
	}
	return nil
}

var errIgnored = fmt.Errorf("pinned by the image")

// Settings are the accepted settings of one file.
type Settings map[string]string

// Get returns key's value, or "".
func (s Settings) Get(key string) string { return s[key] }

// Read parses path and keeps only accepted settings. A missing file gives
// no settings and no error (an enclave not yet registered). Each line
// dropped gives one warning, naming its key only. When a key appears twice,
// the first accepted line wins, as Merge never replaces a written key.
func Read(path string) (Settings, []string, error) {
	s, r, err := ReadReport(path)
	return s, r.Warnings, err
}

// Report is what Read dropped: one warning per refused line, and the names
// of the keys the image pins itself, which are skipped without a warning.
type Report struct {
	Warnings []string
	Ignored  []string
}

// ReadReport is Read with the ignored keys named, so a start log can prove
// they were skipped.
func ReadReport(path string) (Settings, Report, error) {
	raw, err := os.ReadFile(path)
	if os.IsNotExist(err) {
		return Settings{}, Report{}, nil
	}
	if err != nil {
		return nil, Report{}, err
	}
	return parse(string(raw))
}

func parse(raw string) (Settings, Report, error) {
	out := Settings{}
	var warnings []string
	skipped := map[string]bool{}
	for i, line := range strings.Split(raw, "\n") {
		line = strings.TrimSuffix(line, "\r")
		t := strings.TrimSpace(line)
		if t == "" || strings.HasPrefix(t, "#") {
			continue
		}
		k, v, ok := strings.Cut(line, "=")
		if !ok {
			warnings = append(warnings, fmt.Sprintf("manager.env line %d: no '=': ignored", i+1))
			continue
		}
		if err := Check(k, v); err != nil {
			if err == errIgnored {
				skipped[k] = true
			} else {
				warnings = append(warnings, fmt.Sprintf("manager.env line %d: %v: ignored", i+1, err))
			}
			continue
		}
		if _, dup := out[k]; dup {
			warnings = append(warnings, fmt.Sprintf("manager.env line %d: %s repeated: the first is kept", i+1, k))
			continue
		}
		out[k] = v
	}
	ignoredKeys := make([]string, 0, len(skipped))
	for k := range skipped {
		ignoredKeys = append(ignoredKeys, k)
	}
	sort.Strings(ignoredKeys)
	return out, Report{Warnings: warnings, Ignored: ignoredKeys}, nil
}

// Merge adds kv's accepted settings that path does not hold yet, keeping
// every key already written (the first registration's values stand), and
// rewrites the file with accepted settings only. It returns one warning per
// setting refused, naming its key only.
func Merge(path string, kv map[string]string, write func(path string, data []byte) error) ([]string, error) {
	cur, warnings, err := Read(path)
	if err != nil {
		return nil, err
	}
	keys := make([]string, 0, len(kv))
	for k := range kv {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		if err := Check(k, kv[k]); err != nil {
			if err != errIgnored {
				warnings = append(warnings, fmt.Sprintf("registration setting refused: %v", err))
			}
			continue
		}
		if _, have := cur[k]; !have {
			cur[k] = kv[k]
		}
	}
	return warnings, write(path, cur.encode())
}

func (s Settings) encode() []byte {
	keys := make([]string, 0, len(s))
	for k := range s {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	var b strings.Builder
	b.WriteString("# Written by manager-bootstrap. Data only: never sourced.\n")
	for _, k := range keys {
		b.WriteString(k + "=" + s[k] + "\n")
	}
	return []byte(b.String())
}

func isDNSName(v string) bool { return len(v) <= 253 && dnsName.MatchString(v) }

func httpsOrigin(v string) bool {
	u, err := url.Parse(v)
	if err != nil || u.Scheme != "https" || u.User != nil || u.RawQuery != "" || u.Fragment != "" || u.Opaque != "" {
		return false
	}
	if u.Path != "" && u.Path != "/" {
		return false
	}
	if !isDNSName(u.Hostname()) {
		return false
	}
	if p := u.Port(); p != "" && !validPort(p) {
		return false
	}
	return u.Host == u.Hostname() || u.Host == u.Hostname()+":"+u.Port()
}

func validPort(p string) bool {
	n, err := strconv.Atoi(p)
	return err == nil && n > 0 && n < 65536 && strconv.Itoa(n) == p
}

func hostPortList(v string) bool {
	for _, item := range strings.Split(v, ",") {
		h, p, err := net.SplitHostPort(item)
		if err != nil || !validPort(p) {
			return false
		}
		if net.ParseIP(h) == nil && !isDNSName(h) {
			return false
		}
	}
	return true
}

func addrList(v string) bool {
	for _, item := range strings.Split(v, ",") {
		if net.ParseIP(item) != nil {
			continue
		}
		if _, _, err := net.ParseCIDR(item); err != nil {
			return false
		}
	}
	return true
}
