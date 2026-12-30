package vaultkey

// Renewals and rotations that keep the key's policy (vault key ownership,
// formats §9).
//
// The next generation of a key takes its predecessor's policy verbatim; the
// grant only pays. On the same constellation the vault copies the policy
// itself (CreateKey with a predecessor). To another constellation, or for a
// rotation (a new value under the current policy), this enclave reads the
// policy, its version and the source's billing id from the source vaults at
// that moment, over the attested sessions it already uses for its shares, and
// carries them to each target vault. Nothing is read from disk: a stale copy
// would undo a policy update the owner made since.

import (
	"context"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	vault "github.com/Privasys/enclave-vaults-client/go/vault"
	"go.uber.org/zap"
)

// constellation is what the vaults of one Config say about themselves.
type constellation struct {
	members   []string // sorted member ids
	billingID string
	// narrowable: every member lists vault.CapabilityCarryNarrow, read over
	// its own pinned connection, so a renewal may ask for a narrower policy.
	narrowable bool
}

func (c constellation) same(o constellation) bool {
	return slices.Equal(c.members, o.members)
}

// identify asks every vault of cfg for its identity. Every vault must answer:
// routing a renewal on a partial view could take a move for an in-place
// renewal. Every vault must also know the request: v1 builds, which do not, are
// no longer supported.
func identify(ctx context.Context, cfg Config, opts vault.DialOptions) (constellation, error) {
	var out constellation
	var ids []vault.VaultIdentity
	billing := map[string]bool{}
	for _, ep := range cfg.Endpoints {
		c, err := dial(ctx, ep, opts)
		if err != nil {
			return constellation{}, fmt.Errorf("vaultkey: identify %s: %w", ep, err)
		}
		id, err := c.GetVaultIdentity(ctx)
		c.Close()
		switch {
		case err != nil && vault.IsUnsupported(err):
			return constellation{}, fmt.Errorf("vaultkey: %s is a v1 vault build, which is no longer supported", ep)
		case err != nil:
			return constellation{}, fmt.Errorf("vaultkey: identify %s: %w", ep, err)
		}
		if !strings.EqualFold(id.MRENCLAVE, cfg.MrenclaveHex) {
			return constellation{}, fmt.Errorf("vaultkey: %s reports build %s, expected %s", ep, id.MRENCLAVE, cfg.MrenclaveHex)
		}
		if id.MemberID == "" {
			return constellation{}, fmt.Errorf("vaultkey: %s reports no member id", ep)
		}
		ids = append(ids, id)
		out.members = append(out.members, strings.ToLower(id.MemberID))
		billing[id.BillingID] = true
		out.billingID = id.BillingID
	}
	switch {
	case len(billing) != 1:
		return constellation{}, errors.New("vaultkey: the vaults of one constellation report different billing configurations")
	}
	out.narrowable = vault.AllHaveCapability(ids, vault.CapabilityCarryNarrow)
	slices.Sort(out.members)
	if len(slices.Compact(slices.Clone(out.members))) != len(out.members) {
		return constellation{}, errors.New("vaultkey: two endpoints report the same member id")
	}
	return out, nil
}

// carried is a key's policy as its source vaults hold it now.
type carried struct {
	policy        json.RawMessage
	policyVersion uint32
	billingID     string
	// The source key's shape, which the target keeps (formats §9.1).
	keyType    vault.KeyType
	exportable bool
}

// readCarried reads handle's policy, its version and the key's shape from
// EVERY source vault, and all must agree (by the policy's JCS digest, as vault
// builds may serialise differently). An owner's policy update lands vault by
// vault, so k agreeing answers could still be the version before it; carrying
// that would undo the update. Any vault that does not answer, or disagrees,
// fails the renewal closed, and it is retried later.
//
// billing is the source's billing id: the one identify read from every
// source vault.
func readCarried(ctx context.Context, cfg Config, opts vault.DialOptions, handle, billing string) (carried, error) {
	c, _, err := readSource(ctx, cfg, opts, handle, billing)
	return c, err
}

// readSource is readCarried with each source member's policy state (version
// and digest), in endpoint order, as the post-write check compares them.
func readSource(ctx context.Context, cfg Config, opts vault.DialOptions, handle, billing string) (carried, []vault.SourceState, error) {
	type answer struct {
		c      carried
		digest string
	}
	var answers []answer
	for _, ep := range cfg.Endpoints {
		a, err := func() (answer, error) {
			c, err := dial(ctx, ep, opts)
			if err != nil {
				return answer{}, err
			}
			defer c.Close()
			policy, version, err := c.GetPolicyRaw(ctx, handle)
			if err != nil {
				return answer{}, err
			}
			info, err := c.GetKeyInfo(ctx, handle)
			if err != nil {
				return answer{}, err
			}
			digest, err := vault.PolicyDigestJSON(policy)
			if err != nil {
				return answer{}, err
			}
			return answer{carried{policy, version, billing, info.KeyType, info.Exportable}, digest}, nil
		}()
		if err != nil {
			return carried{}, nil, fmt.Errorf("vaultkey: source vault %s did not give the policy of %q (every source vault must): %w", ep, handle, err)
		}
		answers = append(answers, a)
	}
	if len(answers) == 0 {
		return carried{}, nil, errors.New("vaultkey: no source vaults")
	}
	first := answers[0]
	for _, a := range answers[1:] {
		if a.digest != first.digest || a.c.policyVersion != first.c.policyVersion {
			return carried{}, nil, fmt.Errorf("vaultkey: the source vaults disagree on the policy of %q (versions %d and %d); retry once they converge", handle, first.c.policyVersion, a.c.policyVersion)
		}
		if a.c.keyType != first.c.keyType || a.c.exportable != first.c.exportable {
			return carried{}, nil, fmt.Errorf("vaultkey: the source vaults disagree on the type or exportability of %q", handle)
		}
	}
	if first.c.keyType == "" {
		return carried{}, nil, fmt.Errorf("vaultkey: the source vaults report no key type for %q", handle)
	}
	states := make([]vault.SourceState, len(answers))
	for i, a := range answers {
		states[i] = vault.SourceState{Version: a.c.policyVersion, Digest: a.digest}
	}
	return first.c, states, nil
}

// Renew re-creates material (the key held under oldHandle on src) under
// newHandle on dst, keeping the key's policy. Same constellation: in place,
// with oldHandle as predecessor. Another one: the policy is carried. Returns
// the hex key dst holds under newHandle (the caller compares it with material:
// a retried renewal finds newHandle created already) and its origin. It returns
// only once every vault of dst has given its share back (readBackNew); if not,
// the error is a *ReadBackError and the key stays under oldHandle.
//
// With narrow, the new generation takes the GRANT's policy instead of the
// carried one, which the vaults accept only if it narrows the carried policy
// (the app key export roles roll). It is asked only when every target member
// lists carry-narrow-v1 (otherwise the renewal carries as before, so no
// member keeps a different policy), and only after checkNarrowPolicy: the
// narrowed policy must still let this enclave open its key. narrowed reports
// whether this call created the new generation narrowed.
func Renew(ctx context.Context, log *zap.Logger, src, dst Config, oldHandle, newHandle, grant string, material, imageDigest, appID []byte, narrow bool) (string, string, NarrowResult, error) {
	plan, check, res, err := planRenewal(ctx, log, src, dst, oldHandle, grant, imageDigest, appID, narrow)
	if err != nil {
		return "", "", NarrowResult{}, err
	}
	narrowed := res.Narrowed
	dst.Material = material
	// On a retry the new handle may hold shares that disagree: the key in use
	// tells which are right, and the read-back then reports the others.
	dst.TestKey = func(k string) error {
		if subtle.ConstantTimeCompare([]byte(k), []byte(hex.EncodeToString(material))) != 1 {
			return errors.New("not the key in use")
		}
		return nil
	}
	hexKey, origin, existed, err := resolveOrProvision(ctx, log, dst, newHandle, grant, imageDigest, appID, plan)
	if err != nil && narrowed {
		// The vaults refused the narrowed create (the grant's policy is not a
		// strict narrowing of the carried one, for one). A refused narrowing
		// must never cost the renewal, which keeps the key away from its
		// expiry: renew as before, carried, and say it was not narrowed.
		if log != nil {
			log.Warn("narrowed renewal refused by the vaults; renewing with the carried policy", zap.String("handle", oldHandle), zap.Error(err))
		}
		plan, check, perr := planCarry(ctx, log, src, dst, oldHandle, imageDigest, appID, true)
		if perr != nil {
			return "", "", NarrowResult{}, perr
		}
		hexKey, origin, existed, err = resolveOrProvision(ctx, log, dst, newHandle, grant, imageDigest, appID, plan)
		if err != nil {
			return "", "", NarrowResult{}, err
		}
		if err := check.run(ctx); err != nil {
			return "", "", NarrowResult{}, discardCarried(ctx, log, dst, oldHandle, newHandle, imageDigest, appID, err)
		}
		if err := readBackNew(ctx, log, dst, newHandle, hex.EncodeToString(material), imageDigest, appID); err != nil {
			return "", "", NarrowResult{}, err
		}
		if existed {
			if err := checkAdopted(ctx, src, dst, oldHandle, newHandle, grant, imageDigest, appID); err != nil {
				return "", "", NarrowResult{}, err
			}
		}
		return hexKey, origin, NarrowResult{Reason: "the vaults refused the narrowed create"}, nil
	}
	// A retry that finds newHandle already created did not create it now, and
	// cannot tell which policy it was created with: it reports not narrowed, so
	// the platform leaves the app for a later renewal rather than wrongly
	// counting it as moved to the new rules.
	if err != nil {
		return "", "", NarrowResult{}, err
	}
	// The source's policy must still be the one this renewal read: a change
	// landing meanwhile (a retire or revoke) would be lost on the new
	// generation, so the renewal is then not reported done.
	if err := check.run(ctx); err != nil {
		return "", "", NarrowResult{}, discardCarried(ctx, log, dst, oldHandle, newHandle, imageDigest, appID, err)
	}
	// hexKey is only the copy this enclave split, or what a threshold gave on
	// a retry. Every vault of the new group must return a right share of the
	// key in use before the caller moves to newHandle. After the check above:
	// a key that was read can no longer be discarded.
	if err := readBackNew(ctx, log, dst, newHandle, hex.EncodeToString(material), imageDigest, appID); err != nil {
		return "", "", NarrowResult{}, err
	}
	if existed {
		narrowGrant := ""
		if narrowed {
			narrowGrant = grant
		}
		if err := checkAdopted(ctx, src, dst, oldHandle, newHandle, narrowGrant, imageDigest, appID); err != nil {
			return "", "", NarrowResult{}, err
		}
		if narrowed {
			return hexKey, origin, NarrowResult{Reason: "the new generation already existed"}, nil
		}
	}
	return hexKey, origin, res, nil
}

// NarrowResult says whether a renewal created the new generation narrowed,
// and if it was asked to but did not, why.
type NarrowResult struct {
	Narrowed bool
	Reason   string
}

// planRenewal is planCarry for a renewal, narrowed when asked and allowed.
func planRenewal(ctx context.Context, log *zap.Logger, src, dst Config, oldHandle, grant string, imageDigest, appID []byte, narrow bool) (renewalFor, sourceCheck, NarrowResult, error) {
	if !narrow || len(src.Gone) > 0 {
		plan, check, err := planCarry(ctx, log, src, dst, oldHandle, imageDigest, appID, true)
		res := NarrowResult{}
		if narrow {
			res.Reason = "the source group lost members"
		}
		return plan, check, res, err
	}
	p, err := newRenewalPair(ctx, src, dst, imageDigest, appID)
	if err != nil {
		return nil, nil, NarrowResult{}, err
	}
	if err := p.identify(ctx, src, dst); err != nil {
		return nil, nil, NarrowResult{}, err
	}
	// On the same group the narrowed generation could not retire the old one
	// (a carried create names its predecessor for the audit only), which would
	// keep the old rules on the same bytes. Narrowing needs a move to another
	// group, whose retirement takes the old generation with it.
	if p.source.same(p.target) {
		if log != nil {
			log.Warn("renewal not narrowed: same group, narrowing needs a move; renewing as before", zap.String("handle", oldHandle))
		}
		plan, check, err := planCarry(ctx, log, src, dst, oldHandle, imageDigest, appID, true)
		return plan, check, NarrowResult{Reason: "same group: narrowing needs a move"}, err
	}
	if !p.target.narrowable {
		if log != nil {
			log.Warn("renewal not narrowed: a target vault does not list carry-narrow-v1; carrying the policy as before", zap.String("handle", oldHandle))
		}
		plan, check, err := planCarry(ctx, log, src, dst, oldHandle, imageDigest, appID, true)
		return plan, check, NarrowResult{Reason: "a target vault does not list carry-narrow-v1"}, err
	}
	// A narrowing this enclave cannot accept is not taken, and the renewal
	// goes on carried: it must never be lost to the narrowing.
	if err := narrowAcceptable(grant, imageDigest, appID, dst.EgressFact); err != nil {
		if log != nil {
			log.Error("renewal not narrowed: the grant's policy would not keep this app's key open to it; carrying the policy as before", zap.String("handle", oldHandle), zap.Error(err))
		}
		plan, check, err := planCarry(ctx, log, src, dst, oldHandle, imageDigest, appID, true)
		return plan, check, NarrowResult{Reason: "the grant's policy would not keep this app's key open to it"}, err
	}
	got, states, err := readSource(ctx, src, p.srcOpts, oldHandle, p.source.billingID)
	if err != nil {
		return nil, nil, NarrowResult{}, err
	}
	plan, err := carriedPlan(oldHandle, got, p.target, true)
	if err != nil {
		return nil, nil, NarrowResult{}, err
	}
	check, err := freezeSource(ctx, log, src, p.srcOpts, oldHandle, states)
	if err != nil {
		return nil, nil, NarrowResult{}, err
	}
	return func(key []byte) (*vault.Renewal, error) {
		r, err := plan(key)
		if err != nil {
			return nil, err
		}
		r.Narrow = true
		return r, nil
	}, check, NarrowResult{Narrowed: true}, nil
}

// Rotate creates a fresh key at newHandle on dst under the current policy of
// oldHandle on src, read now and carried (never in place: the value is new).
// Same returns as ResolveOrProvision. A newHandle an earlier attempt created is
// used only if it carries that policy.
func Rotate(ctx context.Context, log *zap.Logger, src, dst Config, oldHandle, newHandle, grant string, imageDigest, appID []byte) (string, string, bool, error) {
	plan, check, err := planCarry(ctx, log, src, dst, oldHandle, imageDigest, appID, false)
	if err != nil {
		return "", "", false, err
	}
	hexKey, origin, existed, err := resolveOrProvision(ctx, log, dst, newHandle, grant, imageDigest, appID, plan)
	if err != nil {
		return "", "", false, err
	}
	if err := check.run(ctx); err != nil {
		return "", "", false, discardCarried(ctx, log, dst, oldHandle, newHandle, imageDigest, appID, err)
	}
	if err := readBackNew(ctx, log, dst, newHandle, hexKey, imageDigest, appID); err != nil {
		return "", "", false, err
	}
	// A /data rotation keeps its handle on another group, so it cannot step
	// over a mismatch: it stays refused, on the old group, and a renewal, which
	// takes the next generation, is what can move the key there.
	if existed {
		if err := checkAdopted(ctx, src, dst, oldHandle, newHandle, "", imageDigest, appID); err != nil {
			return "", "", false, err
		}
	}
	return hexKey, origin, existed, nil
}

// planCarry decides how the next key is created on dst. renew is true when
// the value is the old key's (Renew), false for a fresh value (Rotate): a
// renewal may go in place, and a carried renewal names oldHandle as its
// predecessor so the target vaults record "carried from oldHandle" on the
// key itself. The vaults keep that name for the audit only: a carried
// create never supersedes anything, so it cannot be used to retire a key.
func planCarry(ctx context.Context, log *zap.Logger, src, dst Config, oldHandle string, imageDigest, appID []byte, renew bool) (renewalFor, sourceCheck, error) {
	if len(src.Gone) > 0 {
		return planGone(ctx, log, src, dst, oldHandle, imageDigest, appID, renew)
	}
	p, err := newRenewalPair(ctx, src, dst, imageDigest, appID)
	if err != nil {
		return nil, nil, err
	}
	if err := p.identify(ctx, src, dst); err != nil {
		return nil, nil, err
	}
	source, target := p.source, p.target
	billing := source.billingID
	if renew && source.same(target) {
		// In place: the vaults take the predecessor's policy themselves at
		// the create, so nothing read here can go stale.
		return func([]byte) (*vault.Renewal, error) {
			return &vault.Renewal{Predecessor: oldHandle}, nil
		}, nil, nil
	}
	got, states, err := readSource(ctx, src, p.srcOpts, oldHandle, billing)
	if err != nil {
		return nil, nil, err
	}
	plan, err := carriedPlan(oldHandle, got, target, renew)
	if err != nil {
		return nil, nil, err
	}
	check, err := freezeSource(ctx, log, src, p.srcOpts, oldHandle, states)
	if err != nil {
		return nil, nil, err
	}
	return plan, check, nil
}

// sourceCheck re-reads the source's policy once the target is written; nil
// when nothing was carried (an in-place renewal).
type sourceCheck func(context.Context) error

func (c sourceCheck) run(ctx context.Context) error {
	if c == nil {
		return nil
	}
	return c(ctx)
}

// carryFreezeSeconds is how long a source key is frozen against widening
// changes while it is carried (the vaults cap it at 600).
const carryFreezeSeconds = 600

// preFreezeVaultBuilds are the vault builds (MRENCLAVE, lower-case hex) that
// predate FreezeForCarry and can still be the source of a carry. Only a source
// group pinned to one of these may run a carry unfrozen; every other build
// must freeze. A var so tests can set it.
var preFreezeVaultBuilds = map[string]string{
	// prod-v0.54.0 (Vaults, 2026-12-14): the only pre-freeze group that holds
	// TDX keys (m1 and Imperial).
	"4f9f9b50814e650ce35a431f0c87e7823acdce7988e89e9152e132c8369b1c20": "vault-v0.62.1",
}

// freezeSource freezes handle on every source member at the version read, then
// returns the check that the policy each member holds is still the one read,
// once the target is written. A member answers ErrUnsupported (the vault
// echoed the request over the attested connection) when its build predates
// FreezeForCarry: if the source group is pinned to a build listed in
// preFreezeVaultBuilds, the carry then runs unfrozen on it, relying on the
// check and the discard. Any other case (an unlisted build that answers
// unsupported, the version moved, a freeze already holds, the hourly limit,
// an error) fails before anything is written.
func freezeSource(ctx context.Context, log *zap.Logger, src Config, opts vault.DialOptions, handle string, read []vault.SourceState) (sourceCheck, error) {
	if len(read) != len(src.Endpoints) {
		return nil, fmt.Errorf("vaultkey: %d source states for %d members of %q", len(read), len(src.Endpoints), handle)
	}
	for i, ep := range src.Endpoints {
		if err := freezeOn(ctx, ep, opts, handle, read[i].Version); err != nil {
			if release, old := preFreezeVaultBuilds[strings.ToLower(src.MrenclaveHex)]; old && vault.IsUnsupported(err) {
				if log != nil {
					log.Warn("carry ran unfrozen: the source vault runs a build without FreezeForCarry", zap.String("vault", ep), zap.String("handle", handle), zap.String("build", release))
				}
				continue
			}
			return nil, fmt.Errorf("vaultkey: source vault %s refused to freeze %q for the carry: %w", ep, handle, err)
		}
	}
	return func(ctx context.Context) error {
		_, after, err := readSource(ctx, src, opts, handle, "")
		if err != nil {
			return fmt.Errorf("vaultkey: the policy of %q could not be read again after the new generation was written, so the renewal is not reported done: %w", handle, err)
		}
		if err := vault.SourceUnchanged(read, after); err != nil {
			return fmt.Errorf("vaultkey: the policy of %q changed during the renewal (version %d, now %d): the new generation carries the older policy, so the renewal is not reported done; renew again from a fresh read: %w", handle, read[0].Version, after[0].Version, err)
		}
		return nil
	}, nil
}

func freezeOn(ctx context.Context, endpoint string, opts vault.DialOptions, handle string, version uint32) error {
	c, err := dial(ctx, endpoint, opts)
	if err != nil {
		return err
	}
	defer c.Close()
	_, _, err = c.FreezeForCarry(ctx, handle, version, carryFreezeSeconds)
	return err
}

// StaleGenerationError is a carried generation written with a source policy
// that changed during the move, which some target members did not discard: it
// carries the OLDER policy, so if the change was a retire or revoke, the
// retired image could still read it there by naming its handle. The runtime
// records it (stale_key_generations) until every listed member answers it
// absent.
type StaleGenerationError struct {
	StaleHandle  string
	SourceHandle string
	Members      []string // target endpoints still holding it
	At           time.Time
	Cause        error
	// Who can re-check it: the target group and the identity that wrote it.
	VaultMrenclave    string
	AttestationServer string
	ImageDigest       []byte
	AppID             []byte
	// EgressFact is the 5.3 the writer's vault leg carried (Config.EgressFact).
	EgressFact string
}

func (e *StaleGenerationError) Error() string {
	return fmt.Sprintf("%v; the new generation %q could not be discarded on %d target vaults (%s) and is recorded as stale", e.Cause, e.StaleHandle, len(e.Members), strings.Join(e.Members, ", "))
}

func (e *StaleGenerationError) Unwrap() error { return e.Cause }

// discardCarried discards newHandle, written with a source policy that
// changed meanwhile, on every target member, and returns the error the
// renewal fails with: cause alone when every member discarded it, or a
// *StaleGenerationError naming the members that did not.
func discardCarried(ctx context.Context, log *zap.Logger, dst Config, oldHandle, newHandle string, imageDigest, appID []byte, cause error) error {
	left := discardOn(ctx, log, dst, newHandle, imageDigest, appID)
	if len(left) == 0 {
		if log != nil {
			log.Warn("carried generation discarded: the source policy changed during the move", zap.String("handle", newHandle), zap.String("source_handle", oldHandle))
		}
		return cause
	}
	if log != nil {
		log.Error("STALE KEY GENERATION: written with a source policy that changed during the move; it carries the older policy and must be deleted on the target group",
			zap.String("stale_handle", newHandle), zap.String("source_handle", oldHandle),
			zap.Strings("target_endpoints", left), zap.Error(cause))
	}
	return &StaleGenerationError{StaleHandle: newHandle, SourceHandle: oldHandle, Members: left, At: time.Now().UTC(), Cause: cause,
		VaultMrenclave: dst.MrenclaveHex, AttestationServer: dst.AttestationServerURL, ImageDigest: imageDigest, AppID: appID, EgressFact: dst.EgressFact}
}

// discardOn asks every member of dst to discard handle and returns the
// endpoints that did not (refused, unreachable, or no session).
func discardOn(ctx context.Context, log *zap.Logger, dst Config, handle string, imageDigest, appID []byte) []string {
	opts, err := optsFor(ctx, dst, imageDigest, appID)
	if err != nil {
		return append([]string(nil), dst.Endpoints...)
	}
	var left []string
	for _, ep := range dst.Endpoints {
		if err := discardAt(ctx, ep, opts, handle); err != nil {
			if log != nil {
				log.Warn("carried generation not discarded", zap.String("vault", ep), zap.String("handle", handle), zap.Error(err))
			}
			left = append(left, ep)
		}
	}
	return left
}

func discardAt(ctx context.Context, endpoint string, opts vault.DialOptions, handle string) error {
	c, err := dial(ctx, endpoint, opts)
	if err != nil {
		return err
	}
	defer c.Close()
	return c.DiscardCarry(ctx, handle)
}

// carriedPlan creates the next key with got (the policy, its version and the
// key's shape, read from the source) carried to target. A renewal names
// oldHandle as the predecessor; a rotation (a fresh value) names none.
func carriedPlan(oldHandle string, got carried, target constellation, renew bool) (renewalFor, error) {
	if got.billingID != target.billingID {
		// The target refuses it too (formats §9); saying so here is clearer.
		return nil, fmt.Errorf("vaultkey: %q is under billing configuration %s and the target under %s; keys do not cross billing configurations", oldHandle, got.billingID, target.billingID)
	}
	return func(key []byte) (*vault.Renewal, error) {
		check, err := vault.NewKeyCheck(key)
		if err != nil {
			return nil, fmt.Errorf("key check: %w", err)
		}
		exportable := got.exportable
		predecessor := ""
		if renew {
			predecessor = oldHandle
		}
		return &vault.Renewal{
			Predecessor:       predecessor,
			Policy:            got.policy,
			PolicyVersion:     got.policyVersion,
			SourceBillingID:   got.billingID,
			KeyCheck:          &check,
			CarriedExportable: &exportable,
			CarriedKeyType:    got.keyType,
		}, nil
	}, nil
}

// renewalPair is the source and the target of a renewal or a retire: how to
// dial each over attested sessions, and what each says about itself.
type renewalPair struct {
	srcOpts, dstOpts vault.DialOptions
	source, target   constellation
}

// newRenewalPair validates both configurations and prepares the dial options
// of each.
func newRenewalPair(ctx context.Context, src, dst Config, imageDigest, appID []byte) (*renewalPair, error) {
	for _, c := range []Config{src, dst} {
		if err := c.validate(); err != nil {
			return nil, err
		}
	}
	srcOpts, err := optsFor(ctx, src, imageDigest, appID)
	if err != nil {
		return nil, err
	}
	dstOpts, err := optsFor(ctx, dst, imageDigest, appID)
	if err != nil {
		return nil, err
	}
	return &renewalPair{srcOpts: srcOpts, dstOpts: dstOpts}, nil
}

// identify asks both constellations who they are, the target first.
func (p *renewalPair) identify(ctx context.Context, src, dst Config) error {
	var err error
	if p.target, err = identify(ctx, dst, p.dstOpts); err != nil {
		return err
	}
	p.source, err = identify(ctx, src, p.srcOpts)
	return err
}

func optsFor(ctx context.Context, cfg Config, imageDigest, appID []byte) (vault.DialOptions, error) {
	attToken, err := attestationToken(ctx, cfg)
	if err != nil {
		return vault.DialOptions{}, fmt.Errorf("vaultkey: %w", err)
	}
	return dialOptions(cfg, imageDigest, appID, attToken)
}

// ErrSameKeyValue refuses a rotation whose next generation holds the value of
// the key it is to replace. Both would open the volume with one passphrase, so
// "removing the old key" would remove the key in use.
var ErrSameKeyValue = errors.New("the old and the new key hold the same value")

// ErrNotRetired means the previous generation was left in place, to expire on
// its own: the successor is not confirmed on every target vault, or not every
// source vault deleted the predecessor. Never a reason to retry the renewal.
var ErrNotRetired = errors.New("vaultkey: previous generation not retired")

// RetirePredecessor deletes oldHandle after a successful in-place renewal to
// newHandle, with no owner approval (formats §9.1). The caller has already
// made newHandle the key its own state points at. A move is never retired
// here. Every vault must hold newHandle (a create succeeds at k acks, and a
// retried renewal can find the successor on only some vaults), and both
// generations, rebuilt now, must hold the same value. A predecessor already
// gone counts as deleted. Returns nil only when every vault has none.
func RetirePredecessor(ctx context.Context, log *zap.Logger, src, dst Config, oldHandle, newHandle string, imageDigest, appID []byte) error {
	if oldHandle == "" || newHandle == "" || oldHandle == newHandle {
		return fmt.Errorf("vaultkey: retire needs two distinct handles")
	}
	if len(src.Gone) > 0 {
		return fmt.Errorf("%w: a move off a group with members gone is never retired", ErrNotRetired)
	}
	p, err := newRenewalPair(ctx, src, dst, imageDigest, appID)
	if err != nil {
		return err
	}
	// Only in place: a vault retires only a generation it can see superseded
	// on itself (formats §9.1). After a move the old generation expires on its
	// own constellation, or goes when that constellation retires.
	if err := p.identify(ctx, src, dst); err != nil {
		return fmt.Errorf("%w: %v", ErrNotRetired, err)
	}
	srcOpts, dstOpts, source, target := p.srcOpts, p.dstOpts, p.source, p.target
	switch {
	case !source.same(target):
		return fmt.Errorf("%w: the key moved; %q expires on its own constellation", ErrNotRetired, oldHandle)
	}
	for _, ep := range dst.Endpoints {
		if err := holds(ctx, ep, dstOpts, newHandle); err != nil {
			return fmt.Errorf("%w: %s does not confirm %q: %v", ErrNotRetired, ep, newHandle, err)
		}
	}
	// Existing is not enough: the successor must hold the predecessor's value.
	// Both are rebuilt now, each from a threshold of its own vaults over their
	// attested connections. A predecessor gone everywhere was already retired.
	// Export only: a retire can never create a key.
	newHex, absent, err := rebuild(ctx, log, dst, dstOpts, newHandle)
	switch {
	case err != nil:
		return fmt.Errorf("%w: rebuild %q: %v", ErrNotRetired, newHandle, err)
	case absent:
		return fmt.Errorf("%w: %q is on no vault", ErrNotRetired, newHandle)
	}
	oldHex, absent, err := rebuild(ctx, log, src, srcOpts, oldHandle)
	switch {
	case err != nil:
		return fmt.Errorf("%w: rebuild %q: %v", ErrNotRetired, oldHandle, err)
	case absent:
		log.Info("previous generation already retired", zap.String("handle", oldHandle))
		return nil
	case subtle.ConstantTimeCompare([]byte(newHex), []byte(oldHex)) != 1:
		return fmt.Errorf("%w: %q does not hold the value of %q", ErrNotRetired, newHandle, oldHandle)
	}
	// A rebuild needs a threshold only. Every vault must return a right share
	// of the value, so nothing is deleted while the successor lacks one.
	if err := readBack(ctx, log, dst, dstOpts, newHandle, oldHex, true); err != nil {
		return fmt.Errorf("%w: %w", ErrNotRetired, err)
	}
	// Each vault checks it holds the successor, recorded with this predecessor,
	// and that it is one of the successor's members.
	failed := 0
	for _, ep := range src.Endpoints {
		if err := retireOn(ctx, ep, srcOpts, oldHandle, newHandle, target.members); err != nil {
			failed++
			log.Warn("previous generation not deleted", zap.String("vault", ep), zap.String("handle", oldHandle), zap.Error(err))
		}
	}
	if failed > 0 {
		return fmt.Errorf("%w: %d of %d source vaults still hold %q", ErrNotRetired, failed, len(src.Endpoints), oldHandle)
	}
	log.Info("previous generation retired", zap.String("handle", oldHandle), zap.String("successor", newHandle))
	return nil
}

func holds(ctx context.Context, endpoint string, opts vault.DialOptions, handle string) error {
	c, err := dial(ctx, endpoint, opts)
	if err != nil {
		return err
	}
	defer c.Close()
	info, err := c.GetKeyInfo(ctx, handle)
	if err != nil {
		return err
	}
	if info.Handle != handle {
		return fmt.Errorf("answered for %q", info.Handle)
	}
	return nil
}

// retireOn deletes the predecessor on one source vault (RetireKey; a
// predecessor already gone is success).
func retireOn(ctx context.Context, endpoint string, opts vault.DialOptions, oldHandle, newHandle string, members []string) error {
	c, err := dial(ctx, endpoint, opts)
	if err != nil {
		return err
	}
	defer c.Close()
	_, err = c.RetireKey(ctx, oldHandle, newHandle, members)
	return err
}
