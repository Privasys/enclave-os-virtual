package bootstrap

import (
	"context"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"

	"github.com/Privasys/enclave-os-virtual/internal/tdx"
)

// The boot locator check (F2 (b)). The LUKS header names where the /data key
// lives, in plaintext, so a host could rewrite it and boot the enclave on a
// key the host controls. Before trusting it, the enclave asks the control
// plane (at the pinned URL, over WebPKI TLS) for a nonce, quotes over the
// nonce and the header's locator, and the control plane answers only for the
// locator it issued to this enclave, which the enclave then compares with its
// header. Must match management-service boot_locator.go.

const (
	// bootBindingLabelV2: report data is sha512(label || enclave_id ||
	// nonce || sha256(canonical locator)).
	bootBindingLabelV2 = "privasys-enclave-boot-v2"
	// locatorCanonicalDomain prefixes the canonical locator text.
	locatorCanonicalDomain = "privasys-locator-v1"
)

// getQuote obtains the boot quote, and bootMgmtURL the pinned control plane.
// Tests replace them.
var (
	getQuote    = tdx.GetQuote
	bootMgmtURL = pinnedMgmtURL
)

// issuedLocator is the part of a header locator the control plane issues and
// checks: which vaults hold the key and how they are verified.
type issuedLocator struct {
	Handle            string   `json:"handle"`
	Endpoints         []string `json:"endpoints"`
	Mrenclave         string   `json:"mrenclave"`
	AttestationServer string   `json:"attestation_server"`
	Threshold         int      `json:"threshold"`
}

func issuedOf(loc *vaultLocator) issuedLocator {
	return issuedLocator{Handle: loc.Handle, Endpoints: loc.Endpoints, Mrenclave: loc.Mrenclave,
		AttestationServer: loc.AttestationServer, Threshold: loc.Threshold}
}

// normalized is the locator as both sides compare it: endpoints lowercase,
// sorted and unique; mrenclave lowercase; a threshold of 0 or less is 2.
func (l issuedLocator) normalized() issuedLocator {
	seen := map[string]bool{}
	eps := make([]string, 0, len(l.Endpoints))
	for _, e := range l.Endpoints {
		e = strings.ToLower(strings.TrimSpace(e))
		if e != "" && !seen[e] {
			seen[e] = true
			eps = append(eps, e)
		}
	}
	sort.Strings(eps)
	t := l.Threshold
	if t <= 0 {
		t = 2
	}
	return issuedLocator{
		Handle:            strings.TrimSpace(l.Handle),
		Endpoints:         eps,
		Mrenclave:         strings.ToLower(strings.TrimSpace(l.Mrenclave)),
		AttestationServer: strings.TrimSpace(l.AttestationServer),
		Threshold:         t,
	}
}

func (l issuedLocator) same(o issuedLocator) bool {
	a, b := l.normalized(), o.normalized()
	if a.Handle != b.Handle || a.Mrenclave != b.Mrenclave || a.AttestationServer != b.AttestationServer ||
		a.Threshold != b.Threshold || len(a.Endpoints) != len(b.Endpoints) {
		return false
	}
	for i := range a.Endpoints {
		if a.Endpoints[i] != b.Endpoints[i] {
			return false
		}
	}
	return true
}

var enclaveIDForm = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)

// canonicalEnclaveID is the enclave id as the control plane writes it:
// lowercase, dashed.
func canonicalEnclaveID(id string) (string, error) {
	id = strings.ToLower(strings.TrimSpace(id))
	if !enclaveIDForm.MatchString(id) {
		return "", fmt.Errorf("enclave id %q is not a UUID", id)
	}
	return id, nil
}

// canonical is the text hashed into the boot quote.
func (l issuedLocator) canonical(enclaveID string) (string, error) {
	n := l.normalized()
	lines := []string{locatorCanonicalDomain, enclaveID, n.Handle, strconv.Itoa(len(n.Endpoints))}
	lines = append(lines, n.Endpoints...)
	lines = append(lines, n.Mrenclave, n.AttestationServer, strconv.Itoa(n.Threshold))
	for _, s := range lines {
		if strings.ContainsAny(s, "\r\n") {
			return "", errors.New("a locator value contains a line break")
		}
	}
	if n.Handle == "" || len(n.Endpoints) == 0 || n.Mrenclave == "" {
		return "", errors.New("a locator names a handle, at least one endpoint and a mrenclave")
	}
	return strings.Join(lines, "\n"), nil
}

// bootBindingV2 is the report data of a v2 boot quote.
func bootBindingV2(enclaveID, nonce string, locatorDigest [32]byte) [64]byte {
	h := sha512.New()
	h.Write([]byte(bootBindingLabelV2))
	h.Write([]byte(enclaveID))
	h.Write([]byte(nonce))
	h.Write(locatorDigest[:])
	var out [64]byte
	copy(out[:], h.Sum(nil))
	return out
}

// errLocatorRefused: the control plane did not issue the header's locator to
// this enclave, or answered for another one. The boot stops; retrying does
// not help.
var errLocatorRefused = errors.New("boot-token: the disk's key locator is not the one this enclave was issued")

// FetchBootAttestationToken gets the attestation-server bearer for the /data
// unlock, authenticated by a fresh TDX quote over a control-plane nonce and
// the header's locator (the per-enclave credential is still locked inside
// /data at this point). It fails unless the control plane confirms the
// header's locator as the one it issued.
func FetchBootAttestationToken(ctx context.Context, cfg Config, loc *vaultLocator) (string, error) {
	return fetchBootToken(ctx, cfg, loc, "", "")
}

// purposeKeyCheck asks for a challenge the control plane records nothing for:
// a check is not a boot, and it can run on another machine than the enclave
// the locator names (a check-only boot).
const purposeKeyCheck = "key_check"

// errNoKeyCheckPurpose: the control plane did not confirm the purpose of the
// challenge.
var errNoKeyCheckPurpose = errors.New("the control plane does not support a key check")

// fetchBootToken is FetchBootAttestationToken; with the enclave's credential
// (credential, from the opened /data) it also confirms the locator, which may
// move the control plane's record from pending to current. purpose is empty
// for a boot; otherwise the control plane must echo it, or no quote is sent.
func fetchBootToken(ctx context.Context, cfg Config, loc *vaultLocator, credential, purpose string) (string, error) {
	cfg = applyDefaults(cfg)
	mgmtURL, err := bootMgmtURL(loc.MgmtURL)
	if err != nil {
		return "", fmt.Errorf("boot-token: %w", err)
	}
	id, err := canonicalEnclaveID(loc.EnclaveID)
	if err != nil {
		return "", fmt.Errorf("boot-token: %w", err)
	}
	presented := issuedOf(loc)
	canon, err := presented.canonical(id)
	if err != nil {
		return "", fmt.Errorf("boot-token: %w", err)
	}
	base := strings.TrimRight(mgmtURL, "/") + "/api/v1/enclave/"
	client := &http.Client{Timeout: cfg.HTTPTimeout}

	var challenge struct {
		Nonce   string `json:"nonce"`
		Purpose string `json:"purpose"`
	}
	ask := map[string]any{"enclave_id": id}
	if purpose != "" {
		ask["purpose"] = purpose
	}
	if err := postJSON(ctx, client, base+"boot-challenge", ask, &challenge); err != nil {
		return "", fmt.Errorf("boot-challenge: %w", err)
	}
	if challenge.Nonce == "" || len(challenge.Nonce) > 128 {
		return "", errors.New("boot-challenge: bad response")
	}
	if challenge.Purpose != purpose {
		if purpose == purposeKeyCheck {
			return "", errNoKeyCheckPurpose
		}
		return "", errors.New("boot-challenge: the answer is for another purpose")
	}
	binding := bootBindingV2(id, challenge.Nonce, sha256.Sum256([]byte(canon)))
	quote, err := getQuote(binding)
	if err != nil {
		return "", fmt.Errorf("boot-token: tdx quote: %w", err)
	}
	var out struct {
		Token   string         `json:"token"`
		Locator *issuedLocator `json:"locator"`
	}
	err = postJSONAuth(ctx, client, base+"boot-attestation-token", credential, map[string]any{
		"v": 2, "enclave_id": id, "nonce": challenge.Nonce,
		"tdx_quote": base64.StdEncoding.EncodeToString(quote), "locator": presented.normalized(),
	}, &out)
	if errors.Is(err, errHTTPForbidden) && strings.Contains(err.Error(), "locator") {
		return "", fmt.Errorf("%w: %v", errLocatorRefused, err)
	}
	if err != nil {
		return "", fmt.Errorf("boot-token: %w", err)
	}
	if out.Token == "" || out.Locator == nil {
		return "", errors.New("boot-token: bad response")
	}
	// The control plane answers with the locator it holds: it must be the
	// header's, field by field.
	if !out.Locator.same(presented) {
		return "", fmt.Errorf("%w: the control plane holds handle %q on %v", errLocatorRefused, out.Locator.Handle, out.Locator.Endpoints)
	}
	return out.Token, nil
}

// errHTTPUnauthorized and errHTTPForbidden mark a 401 and a 403 answer.
var (
	errHTTPUnauthorized = errors.New("HTTP 401")
	errHTTPForbidden    = errors.New("HTTP 403")
)

// postJSON POSTs body as JSON and decodes a 200 answer into out.
func postJSON(ctx context.Context, client *http.Client, url string, body any, out any) error {
	return postJSONAuth(ctx, client, url, "", body, out)
}

// postJSONAuth is postJSON with a bearer credential when one is given.
func postJSONAuth(ctx context.Context, client *http.Client, url, credential string, body any, out any) error {
	raw, err := json.Marshal(body)
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, url, strings.NewReader(string(raw)))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	if credential != "" {
		req.Header.Set("Authorization", "Bearer "+credential)
	}
	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	data, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<16))
	if resp.StatusCode == http.StatusUnauthorized {
		return fmt.Errorf("%w: %s", errHTTPUnauthorized, truncateStr(strings.TrimSpace(string(data)), 200))
	}
	if resp.StatusCode == http.StatusForbidden {
		return fmt.Errorf("%w: %s", errHTTPForbidden, truncateStr(strings.TrimSpace(string(data)), 200))
	}
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("HTTP %d: %s", resp.StatusCode, truncateStr(strings.TrimSpace(string(data)), 200))
	}
	if err := json.Unmarshal(data, out); err != nil {
		return errors.New("bad response")
	}
	return nil
}

// ConfirmDataKeyLocator presents a locator the enclave itself uses (the one
// its boot opened /data with, or the one it just wrote) with the enclave's
// own credential from the opened /data, so the control plane records it: a
// renewal's or a rotation's pending locator becomes current, and an
// enclave's first locator is recorded. Never a fresh read of the disk, which
// the host could have rewritten while /data is open.
func ConfirmDataKeyLocator(ctx context.Context, cfg Config, loc *vaultLocator) error {
	cfg = applyDefaults(cfg)
	env, err := readEnvFile(cfg.ManagerEnvPath)
	if err != nil {
		return fmt.Errorf("confirm the locator: %w", err)
	}
	credential := env["ENCLAVE_TOKEN"]
	if credential == "" {
		return fmt.Errorf("confirm the locator: no enclave credential in manager.env: %w", errNothingToReport)
	}
	if _, err := fetchBootToken(ctx, cfg, loc, credential, ""); err != nil {
		return fmt.Errorf("confirm the locator: %w", err)
	}
	return nil
}

// bootLocatorStash is where the enclave keeps the locator of its /data key: the
// one the boot opened /data with, then the one a renewal or a rotation wrote.
// tmpfs inside the TD, which the host cannot write.
var bootLocatorStash = "/run/enclave/boot-locator.json"

// stashBootLocator keeps the locator in use, for ConfirmBootLocator.
func stashBootLocator(loc *vaultLocator) error {
	raw, err := json.Marshal(loc)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(bootLocatorStash), 0o700); err != nil {
		return err
	}
	return writeFileAtomic(bootLocatorStash, raw, 0o600)
}

// keepMovedLocator keeps the locator a renewal or a rotation just wrote to the
// header. The previous one must not be confirmed any more: when the new one
// cannot be kept, none is.
func keepMovedLocator(loc *vaultLocator) {
	if err := stashBootLocator(loc); err != nil {
		fmt.Fprintf(os.Stderr, "the new /data key locator is not kept for its confirmation: %v\n", err)
		_ = os.Remove(bootLocatorStash)
	}
}

// ConfirmBootLocator confirms the locator of the /data key in use, as this
// enclave kept it (run once /data is open, at every boot). ErrDataKeyBusy while
// a renewal or a rotation runs, which confirms its own. No stash (a BYOK
// volume) is errNothingToReport.
func ConfirmBootLocator(ctx context.Context, cfg Config) error {
	unlock, err := lockDataKey()
	if err != nil {
		return fmt.Errorf("confirm the locator: %w", err)
	}
	defer unlock()
	raw, err := os.ReadFile(bootLocatorStash)
	if errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("confirm the locator: no boot locator kept: %w", errNothingToReport)
	}
	if err != nil {
		return fmt.Errorf("confirm the locator: no boot locator kept: %w", err)
	}
	loc, err := parseLocator(raw)
	if err != nil {
		return fmt.Errorf("confirm the locator: %w", err)
	}
	return ConfirmDataKeyLocator(ctx, cfg, loc)
}
