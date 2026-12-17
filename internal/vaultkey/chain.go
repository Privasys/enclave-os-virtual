package vaultkey

import (
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"

	vault "github.com/Privasys/enclave-vaults-client/go/vault"
	"go.uber.org/zap"
)

// Predecessor is an earlier generation of a volume key that lives on another
// vault group: recorded by the runtime when a renewal moves the key, so OID
// 6.2 can check it is gone. A later load cannot learn it from the vaults (a
// carried create does not return where it was carried from).
type Predecessor struct {
	Handle            string   `json:"handle"`
	Endpoints         []string `json:"endpoints"`
	Threshold         int      `json:"threshold,omitempty"`
	Mrenclave         string   `json:"mrenclave"`
	AttestationServer string   `json:"attestation_server,omitempty"`
	// ExpiresAt is the generation's expiry (Unix seconds) as its vaults
	// reported it at the renewal. A vault refuses every operation on a key
	// past its expiry, so once this (plus a day for clock drift) has passed,
	// an unreadable predecessor is gone.
	ExpiresAt uint64 `json:"expires_at"`
}

// chainWindow bounds how many earlier generations on the same group are
// checked.
const chainWindow = 8

// expiryMargin is the clock drift allowed between this TD and the vaults
// before an expired, unreadable predecessor counts as gone.
const expiryMargin = 24 * time.Hour

// KeyExportableChain is OID 6.2 for a key whose earlier generations may still
// live: the bytes of every generation are the same, so a person who may
// export any live one may export the key. It answers true if the opened
// generation, or any live earlier one, lets a person export; false only when
// the opened generation does not and every earlier one is gone; and an error
// (6.2 left out) when that cannot be established.
//
// Earlier generations are looked for on the opened group, starting at the
// opened key's RenewedInPlaceFrom (otherwise the next lower generation) and
// going back up to chainWindow generations, and on each recorded predecessor's
// own group. A key above generation 1 with no in-place predecessor and nothing
// recorded may have been carried from another group: it is never said not
// exportable.
func KeyExportableChain(ctx context.Context, log *zap.Logger, cfg Config, handle string, imageDigest, appID []byte, recorded []Predecessor, now time.Time) (bool, error) {
	if handle == "" {
		return false, errors.New("vaultkey: empty key handle")
	}
	attToken, err := attestationToken(ctx, cfg)
	if err != nil {
		return false, fmt.Errorf("vaultkey: %w", err)
	}
	opts, err := dialOptions(cfg, imageDigest, appID, attToken)
	if err != nil {
		return false, err
	}
	appIDHex := hex.EncodeToString(appID)
	cur, err := readGeneration(ctx, log, cfg, opts, handle, appIDHex)
	if err != nil {
		return false, err
	}
	if cur.gone {
		return false, fmt.Errorf("vaultkey: the opened key %q is not held by its vaults", handle)
	}
	if cur.exportable {
		return true, nil
	}

	// The same group: earlier generations.
	prev := cur.renewedFrom
	if prev == "" {
		prev = lowerGeneration(handle)
		if prev != "" && len(recorded) == 0 {
			return false, fmt.Errorf("vaultkey: %q was not renewed in place and no predecessor is recorded: it may have been carried from another group", handle)
		}
	}
	for i := 0; i < chainWindow && prev != ""; i++ {
		g, err := readGeneration(ctx, log, cfg, opts, prev, appIDHex)
		if err != nil {
			return false, fmt.Errorf("vaultkey: earlier generation %q: %w", prev, err)
		}
		if !g.gone && g.exportable {
			return true, nil
		}
		prev = lowerGeneration(prev)
	}

	// Earlier generations recorded on other groups.
	for _, p := range recorded {
		pc := Config{Endpoints: p.Endpoints, Threshold: p.Threshold, MrenclaveHex: p.Mrenclave,
			AttestationServerURL: p.AttestationServer, AttestationToken: attToken,
			PinnedAttestationServers: cfg.PinnedAttestationServers,
			MgmtURL:                  cfg.MgmtURL, EnclaveID: cfg.EnclaveID, EnclaveToken: cfg.EnclaveToken,
			EgressFact: cfg.EgressFact}
		g, err := readRecorded(ctx, log, pc, p.Handle, imageDigest, appID, appIDHex)
		if err != nil {
			if p.ExpiresAt > 0 && now.After(time.Unix(int64(p.ExpiresAt), 0).Add(expiryMargin)) {
				continue // expired: the vaults refuse it whatever they are
			}
			return false, fmt.Errorf("vaultkey: recorded predecessor %q: %w", p.Handle, err)
		}
		if !g.gone && g.exportable {
			return true, nil
		}
	}
	return false, nil
}

func readRecorded(ctx context.Context, log *zap.Logger, cfg Config, handle string, imageDigest, appID []byte, appIDHex string) (generation, error) {
	opts, err := dialOptions(cfg, imageDigest, appID, cfg.AttestationToken)
	if err != nil {
		return generation{}, err
	}
	return readGeneration(ctx, log, cfg, opts, handle, appIDHex)
}

// generation is what one key generation's vaults say about it.
type generation struct {
	gone        bool // fewer members can still hold it than the threshold
	exportable  bool // a person may export it (when not gone)
	renewedFrom string
}

// readGeneration asks every vault of cfg about handle. It is gone when the
// members that report it absent or deleted leave fewer possible holders than
// the threshold (unreachable members count as holders); held when at least
// the threshold answer with the same policy, version and attribute; anything
// else is an error.
func readGeneration(ctx context.Context, log *zap.Logger, cfg Config, opts vault.DialOptions, handle, appIDHex string) (generation, error) {
	var answers []exportAnswer
	goneVotes := 0
	var lastErr error
	for _, ep := range cfg.Endpoints {
		a, err := readExportable(ctx, ep, opts, handle, appIDHex)
		switch {
		case err == nil:
			answers = append(answers, a)
		case vault.IsKeyNotFound(err) || vault.IsKeyDeleted(err):
			goneVotes++
		default:
			lastErr = err
			if log != nil {
				log.Warn("key policy not read from a vault", zap.String("vault", ep), zap.String("handle", handle), zap.Error(err))
			}
		}
	}
	if len(cfg.Endpoints)-goneVotes < cfg.threshold() {
		return generation{gone: true}, nil
	}
	if len(answers) < cfg.threshold() {
		return generation{}, fmt.Errorf("vaultkey: the policy of %q was read from %d vaults, fewer than the threshold %d: %v", handle, len(answers), cfg.threshold(), lastErr)
	}
	first := answers[0]
	for _, a := range answers[1:] {
		if a.digest != first.digest || a.version != first.version || a.attribute != first.attribute {
			return generation{}, fmt.Errorf("vaultkey: the vaults disagree on the policy of %q", handle)
		}
	}
	from := ""
	for _, a := range answers {
		if a.renewedFrom != "" {
			if from != "" && from != a.renewedFrom {
				return generation{}, fmt.Errorf("vaultkey: the vaults disagree on what %q renewed", handle)
			}
			from = a.renewedFrom
		}
	}
	return generation{exportable: first.exportable, renewedFrom: from}, nil
}

// lowerGeneration is ".../v<N-1>" for ".../v<N>", or "" at v1 or for a handle
// with no generation.
func lowerGeneration(handle string) string {
	i := strings.LastIndex(handle, "/v")
	if i < 0 {
		return ""
	}
	n, err := strconv.Atoi(handle[i+2:])
	if err != nil || n <= 1 {
		return ""
	}
	return handle[:i] + "/v" + strconv.Itoa(n-1)
}

// KeyExpiry is a key generation's expiry (Unix seconds) as its vaults report
// it: at least the threshold must answer and agree.
func KeyExpiry(ctx context.Context, log *zap.Logger, cfg Config, handle string, imageDigest, appID []byte) (uint64, error) {
	attToken, err := attestationToken(ctx, cfg)
	if err != nil {
		return 0, fmt.Errorf("vaultkey: %w", err)
	}
	opts, err := dialOptions(cfg, imageDigest, appID, attToken)
	if err != nil {
		return 0, err
	}
	counts := map[uint64]int{}
	for _, ep := range cfg.Endpoints {
		c, err := dial(ctx, ep, opts)
		if err != nil {
			continue
		}
		info, err := c.GetKeyInfo(ctx, handle)
		c.Close()
		if err != nil {
			if log != nil {
				log.Warn("key expiry not read from a vault", zap.String("vault", ep), zap.String("handle", handle), zap.Error(err))
			}
			continue
		}
		counts[info.ExpiresAt]++
	}
	for exp, n := range counts {
		if n >= cfg.threshold() && len(counts) == 1 {
			return exp, nil
		}
	}
	return 0, fmt.Errorf("vaultkey: the expiry of %q was not read from the threshold of agreeing vaults", handle)
}
