package vaultkey

// Moving a key off a group that lost members (source_gone).
//
// A renewal or a move reads the key's policy from EVERY source vault, so a
// group that lost one member cannot move its keys at all, though enough
// members are left to open them. Config.Gone names the members that are gone
// for good. With it, a move goes ahead on the members left, under rules that
// keep it from being a way to drop a member that is only slow, or one that
// knows something the others do not:
//
//   - It is a move only: the target shares no member id and no endpoint with
//     the source group, the policy is always read and carried, and the old
//     generation is never retired (RetirePredecessor refuses).
//   - Every entry must be one of the group's endpoints, named once; the
//     members left must reach the group's threshold (never below 2) and be a
//     majority of the group, counted as distinct endpoints and distinct
//     member ids.
//   - Each gone member is still asked once, within the same time limit. It
//     counts as having nothing only if it cannot be reached (an address that
//     now runs another build fails attestation, which is the same thing) or
//     answers, attested, that it has no such key. A tombstone ("key
//     deleted"), the key itself, or any other answer stops the move.
//
// Only an administrator's renewal sends the list; the runtime logs it and
// each gone member's answer.

import (
	"context"
	"errors"
	"fmt"
	"net"
	"slices"
	"strconv"
	"strings"

	vault "github.com/Privasys/enclave-vaults-client/go/vault"
	"go.uber.org/zap"
)

// normEndpoint is the one spelling of host:port used to compare endpoints:
// host in lowercase, port as a plain number.
func normEndpoint(ep string) (string, error) {
	host, port, err := net.SplitHostPort(strings.TrimSpace(ep))
	if err != nil || host == "" {
		return "", fmt.Errorf("vaultkey: %q is not host:port", ep)
	}
	n, err := strconv.Atoi(port)
	if err != nil || n < 1 || n > 65535 {
		return "", fmt.Errorf("vaultkey: %q has no valid port", ep)
	}
	return net.JoinHostPort(strings.ToLower(host), strconv.Itoa(n)), nil
}

// splitGone returns the source with only the members left, and the gone
// endpoints as the group names them. It refuses an entry that is empty,
// unknown or repeated, a group naming one endpoint twice, and a group where
// the members left are not a majority.
func splitGone(src Config) (Config, []string, error) {
	all := map[string]string{} // normalised -> as the group names it
	for _, ep := range src.Endpoints {
		n, err := normEndpoint(ep)
		if err != nil {
			return Config{}, nil, err
		}
		if _, dup := all[n]; dup {
			return Config{}, nil, fmt.Errorf("vaultkey: the source group names %s twice", n)
		}
		all[n] = ep
	}
	goneSet := map[string]bool{}
	var gone []string
	for _, g := range src.Gone {
		if strings.TrimSpace(g) == "" {
			return Config{}, nil, errors.New("vaultkey: source_gone holds an empty entry")
		}
		n, err := normEndpoint(g)
		if err != nil {
			return Config{}, nil, err
		}
		orig, known := all[n]
		switch {
		case !known:
			return Config{}, nil, fmt.Errorf("vaultkey: source_gone names %s, which is not a member of the source group", g)
		case goneSet[n]:
			return Config{}, nil, fmt.Errorf("vaultkey: source_gone names %s twice", n)
		}
		goneSet[n] = true
		gone = append(gone, orig)
	}
	left := src
	left.Gone = nil
	left.Endpoints = nil
	for _, ep := range src.Endpoints {
		n, _ := normEndpoint(ep)
		if !goneSet[n] {
			left.Endpoints = append(left.Endpoints, ep)
		}
	}
	// Without destroyed marks the majority is checked here, before anything is
	// dialled. With marks it waits until they are verified against the key's
	// owner (planGone), which needs the policy read from the members left.
	if len(src.Destroyed) == 0 {
		if err := checkMajority(len(left.Endpoints), len(src.Endpoints), 0); err != nil {
			return Config{}, nil, err
		}
	}
	return left, gone, nil
}

// checkMajority refuses a move unless the members left are a strict majority
// of the group's members not marked destroyed.
func checkMajority(left, members, destroyed int) error {
	counted := members - destroyed
	if 2*left <= counted {
		if destroyed > 0 {
			return fmt.Errorf("vaultkey: %d of %d members left (%d destroyed) is not a majority of the source group", left, counted, destroyed)
		}
		return fmt.Errorf("vaultkey: %d of %d members left is not a majority of the source group", left, members)
	}
	return nil
}

// goneThreshold is the number of members that must be left: the group's own
// threshold, never below 2.
func goneThreshold(src Config) int {
	return max(src.threshold(), 2)
}

// askGone asks one gone member, once, whether it holds handle. ok means it
// has nothing: unreachable, or an attested "not found".
//
// destroyedID is the member id a destroyed mark names for this endpoint, or "".
// A member that answers with that very id is not destroyed: the move stops. A
// new vault at the address (another id) is asked like any gone member.
func askGone(ctx context.Context, endpoint string, opts vault.DialOptions, handle, destroyedID string) (answer string, ok bool) {
	c, err := dial(ctx, endpoint, opts)
	if err != nil {
		return "unreachable: " + err.Error(), true
	}
	defer c.Close()
	if destroyedID != "" {
		if id, ierr := c.GetVaultIdentity(ctx); ierr == nil && strings.EqualFold(id.MemberID, destroyedID) {
			return "answers as member " + destroyedID + ", which was marked destroyed", false
		}
	}
	_, err = c.GetKeyInfo(ctx, handle)
	switch {
	case err == nil:
		return "holds the key", false
	case vault.IsKeyDeleted(err):
		return "key deleted: " + err.Error(), false
	case strings.Contains(err.Error(), "key not found"):
		return "not found", true
	default:
		return "answered: " + err.Error(), false
	}
}

// planGone is planCarry for a source with members gone: the policy is read
// from the members left and carried to a target outside the source group.
func planGone(ctx context.Context, log *zap.Logger, src, dst Config, oldHandle string, imageDigest, appID []byte, renew bool) (renewalFor, sourceCheck, error) {
	left, gone, err := splitGone(src)
	if err != nil {
		return nil, nil, err
	}
	log.Warn("moving a key off a group with members gone",
		zap.String("handle", oldHandle), zap.Strings("gone", gone), zap.Strings("left", left.Endpoints))
	need := goneThreshold(src)
	if len(left.Endpoints) < need {
		return nil, nil, fmt.Errorf("vaultkey: %d members left, the group needs %d", len(left.Endpoints), need)
	}
	// A move only: nothing of the source group, gone members included, may
	// be part of the target. Checked before anything is dialled.
	srcEnds := map[string]bool{}
	for _, ep := range src.Endpoints {
		n, _ := normEndpoint(ep)
		srcEnds[n] = true
	}
	for _, ep := range dst.Endpoints {
		if n, err := normEndpoint(ep); err != nil || srcEnds[n] {
			return nil, nil, fmt.Errorf("vaultkey: with members gone the target must be another group; %s is in the source group", ep)
		}
	}
	p, err := newRenewalPair(ctx, left, dst, imageDigest, appID)
	if err != nil {
		return nil, nil, err
	}
	if err := p.identify(ctx, left, dst); err != nil {
		return nil, nil, err
	}
	if len(p.source.members) < need {
		return nil, nil, fmt.Errorf("vaultkey: %d distinct members left, the group needs %d", len(p.source.members), need)
	}
	for _, m := range p.target.members {
		if slices.Contains(p.source.members, m) {
			return nil, nil, fmt.Errorf("vaultkey: with members gone the target must be another group; member %s is in both", m)
		}
	}
	got, states, err := readSource(ctx, left, p.srcOpts, oldHandle, p.source.billingID)
	if err != nil {
		return nil, nil, err
	}
	// Destroyed marks, checked against the owner the key's policy names (read
	// just now from every member left), then the majority over the members
	// not destroyed.
	destroyed := map[string]destroyedMember{}
	if len(src.Destroyed) > 0 {
		owner, err := ownerOf(got.policy)
		if err != nil {
			return nil, nil, err
		}
		srcEnds, goneSet := map[string]bool{}, map[string]bool{}
		for _, ep := range src.Endpoints {
			n, _ := normEndpoint(ep)
			srcEnds[n] = true
		}
		for _, ep := range gone {
			n, _ := normEndpoint(ep)
			goneSet[n] = true
		}
		if destroyed, err = verifyDestroyed(src.Destroyed, src.VerifyMark, owner, srcEnds, goneSet); err != nil {
			return nil, nil, err
		}
		for _, d := range destroyed {
			log.Warn("member counted as destroyed, per its owner's signed mark",
				zap.String("handle", oldHandle), zap.String("endpoint", d.endpoint), zap.String("member", d.memberID),
				zap.String("group", d.groupID), zap.String("evidence", d.evidence))
		}
		if err := checkMajority(len(p.source.members), len(src.Endpoints), len(destroyed)); err != nil {
			return nil, nil, err
		}
	}
	for _, ep := range gone {
		n, _ := normEndpoint(ep)
		answer, ok := askGone(ctx, ep, p.srcOpts, oldHandle, destroyed[n].memberID)
		log.Warn("gone member asked", zap.String("handle", oldHandle), zap.String("endpoint", ep),
			zap.String("answer", answer), zap.Bool("counts_as_empty", ok))
		if !ok {
			return nil, nil, fmt.Errorf("vaultkey: %s was named gone but %s; the move is stopped", ep, answer)
		}
	}
	plan, err := carriedPlan(oldHandle, got, p.target, renew)
	if err != nil {
		return nil, nil, err
	}
	check, err := freezeSource(ctx, log, left, p.srcOpts, oldHandle, states)
	if err != nil {
		return nil, nil, err
	}
	return plan, check, nil
}
