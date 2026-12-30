package vaultkey

// Reading a key back from its vaults.
//
// A vault's answer to a create does not show that it stored its share, nor
// that it will return it. So a key that was just created is read back from the
// vaults before anything depends on it, and a renewal or a rotation needs
// EVERY vault of the new group to return a right share before the app, or the
// /data header, moves to the new generation. The old generation goes last.
//
// The same rules read an existing key. Shares that agree are shares on one
// polynomial of degree threshold-1. When more than threshold of them agree,
// they prove each other. With exactly threshold there is nothing to compare
// them with: the volume's header decides (Config.TestKey, or the open that
// follows). A wrong share is left out and reported; it no longer spoils the
// key the other vaults give.

import (
	"context"
	"crypto/subtle"
	"encoding/hex"
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync"

	vault "github.com/Privasys/enclave-vaults-client/go/vault"
	"go.uber.org/zap"
)

// What one vault answered for a key.
const (
	StateOK          = "ok"           // a share, and it belongs to the key
	StateUnproven    = "unproven"     // a share, but too few to tell whether it is right
	StateWrong       = "wrong"        // a share that does not belong to the key
	StateRepeated    = "repeated"     // the same share as another vault
	StateUndecodable = "undecodable"  // something that is not a share
	StateAbsent      = "absent"       // no such key
	StateDeleted     = "deleted"      // deleted, reserved until it expires
	StateDenied      = "denied"       // held, but this measurement may not read it
	StateNoAnswer    = "no_answer"    // no answer about the key
	StateOtherPolicy = "other_policy" // held under a policy the key in use no longer has
	StateStale       = "stale"        // written with a policy that changed meanwhile, and not discarded
)

// MemberRead is what one vault answered for a key. It never holds a value
// derived from the key.
type MemberRead struct {
	Endpoint string `json:"endpoint"`
	State    string `json:"state"`
}

// memberAnswer is a MemberRead with the share, when there is one.
type memberAnswer struct {
	endpoint, state string
	generation      string
	share           *vault.Share
}

// maxShares bounds the search for shares that agree: it tries every choice of
// threshold shares when they do not all agree.
const maxShares = 16

// candidate is one key value and the answers (by index) whose shares give it.
type candidate struct {
	key     []byte
	members []int
}

// sharesGive reports the key the shares at idx give, or nil.
func sharesGive(answers []memberAnswer, idx []int) []byte {
	shares := make([]*vault.Share, len(idx))
	for i, j := range idx {
		shares[i] = answers[j].share
	}
	key, err := vault.ShamirReconstruct(shares)
	if err != nil || len(key) != dekSize {
		return nil
	}
	return key
}

// combinations calls f with every choice of k of idx, until f returns false.
func combinations(idx []int, k int, f func([]int) bool) {
	pick := make([]int, 0, k)
	var walk func(from int) bool
	walk = func(from int) bool {
		if len(pick) == k {
			return f(slices.Clone(pick))
		}
		for i := from; i <= len(idx)-(k-len(pick)); i++ {
			pick = append(pick, idx[i])
			if !walk(i + 1) {
				return false
			}
			pick = pick[:len(pick)-1]
		}
		return true
	}
	walk(0)
}

// candidates is every key that at least threshold of the shares give, the one
// with the most shares first. A share given twice counts once.
func candidates(answers []memberAnswer, threshold int) ([]candidate, error) {
	byGen := map[string][]int{}
	var gens []string
	for i, a := range answers {
		if a.share == nil || repeats(answers, i) {
			continue
		}
		if byGen[a.generation] == nil {
			gens = append(gens, a.generation)
		}
		byGen[a.generation] = append(byGen[a.generation], i)
	}
	var out []candidate
	for _, g := range gens {
		idx := byGen[g]
		if len(idx) < threshold {
			continue
		}
		if len(idx) > maxShares {
			return nil, fmt.Errorf("vaultkey: %d shares, more than the %d this runtime compares", len(idx), maxShares)
		}
		combinations(idx, threshold, func(base []int) bool {
			for _, c := range out {
				if containsAll(c.members, base) {
					return true // the same polynomial, already found
				}
			}
			key := sharesGive(answers, base)
			if key == nil {
				return true
			}
			// The first threshold-1 shares and the key fix the polynomial: a
			// share is on it exactly when, with those, it gives the key.
			members := slices.Clone(base)
			xs := map[byte]bool{}
			for _, i := range base {
				xs[answers[i].share.X] = true
			}
			for _, i := range idx {
				if xs[answers[i].share.X] {
					continue
				}
				got := sharesGive(answers, append(slices.Clone(base[:threshold-1]), i))
				if got != nil && subtle.ConstantTimeCompare(got, key) == 1 {
					members = append(members, i)
					xs[answers[i].share.X] = true
				}
			}
			slices.Sort(members)
			out = append(out, candidate{key, members})
			// Every share is on it: there is no other candidate here.
			return len(members) != len(idx)
		})
	}
	slices.SortStableFunc(out, func(a, b candidate) int { return len(b.members) - len(a.members) })
	return out, nil
}

// repeats reports whether answer i is the very share an earlier vault gave.
func repeats(answers []memberAnswer, i int) bool {
	a := answers[i]
	for _, o := range answers[:i] {
		if o.share != nil && o.generation == a.generation && o.share.X == a.share.X &&
			subtle.ConstantTimeCompare(o.share.Data, a.share.Data) == 1 {
			return true
		}
	}
	return false
}

func containsAll(set, sub []int) bool {
	for _, i := range sub {
		if !slices.Contains(set, i) {
			return false
		}
	}
	return true
}

// judge sets each share's state against the chosen candidate; ok is the state
// its own shares get.
func judge(answers []memberAnswer, chosen *candidate, ok string) {
	for i := range answers {
		a := &answers[i]
		switch {
		case a.share == nil:
		case repeats(answers, i):
			a.state = StateRepeated
		case chosen == nil:
			a.state = StateUnproven
		case slices.Contains(chosen.members, i):
			a.state = ok
		default:
			a.state = StateWrong
		}
	}
}

// choose picks the key the answers give and sets every state. nil means too
// few shares. More than threshold agreeing shares prove their key when no
// other key has as many. Otherwise a single possible key is returned with its
// shares unproven: the open of the volume, or test, decides. With several
// possible keys test decides here; without test the key is refused.
func choose(answers []memberAnswer, threshold int, test func(keyHex string) error) (*candidate, error) {
	all, err := candidates(answers, threshold)
	switch {
	case err != nil:
		return nil, err
	case len(all) == 0:
		judge(answers, nil, "")
		return nil, nil
	case len(all[0].members) > threshold && (len(all) == 1 || len(all[1].members) < len(all[0].members)):
		judge(answers, &all[0], StateOK)
		return &all[0], nil
	case len(all) == 1:
		judge(answers, &all[0], StateUnproven)
		return &all[0], nil
	}
	judge(answers, nil, "")
	if test == nil {
		return nil, fmt.Errorf("vaultkey: the vaults return shares that disagree (%s) and there is no volume to test them on; not using any of them", describe(reads(answers)))
	}
	var lastErr error
	for i := range all {
		if lastErr = test(hex.EncodeToString(all[i].key)); lastErr == nil {
			judge(answers, &all[i], StateOK)
			return &all[i], nil
		}
	}
	return nil, fmt.Errorf("vaultkey: the vaults return shares that disagree (%s) and none of the %d possible keys is the right one: %w", describe(reads(answers)), len(all), lastErr)
}

func reads(answers []memberAnswer) []MemberRead {
	out := make([]MemberRead, len(answers))
	for i, a := range answers {
		out[i] = MemberRead{a.endpoint, a.state}
	}
	return out
}

func describe(rs []MemberRead) string {
	parts := make([]string, len(rs))
	for i, r := range rs {
		parts[i] = r.Endpoint + " " + r.State
	}
	return strings.Join(parts, ", ")
}

// ReadBackError is a key whose vaults did not return it as they must. The key
// is not used, and whatever it was to replace stays in use.
type ReadBackError struct {
	Handle  string
	Members []MemberRead
	// GivenUp is true on definite evidence that this handle can never be
	// complete: once the create had finished, a vault answered that it does not
	// hold the key, or returned a share that is not the key's. No answer, or a
	// refusal, is not evidence: the same handle may be read again later.
	GivenUp bool
}

func (e *ReadBackError) Error() string {
	if len(e.Members) > 0 && e.Members[0].State == StateOtherPolicy {
		return fmt.Sprintf("vaultkey: %q was created earlier with a policy that is no longer the current one (%s); it is not used", e.Handle, describe(e.Members))
	}
	return fmt.Sprintf("vaultkey: the vaults do not return the key %q as it was created (%s); it is not used", e.Handle, describe(e.Members))
}

// readBack reads handle from every vault of cfg, at the same time, and checks
// each returned share against key, the value in use. With every, all the
// vaults must return a right share. Without, a threshold must, and no vault
// may return a wrong one.
//
// It reads the key, after which a vault no longer accepts DiscardCarry: call
// it only after the last step that may discard.
func readBack(ctx context.Context, log *zap.Logger, cfg Config, opts vault.DialOptions, handle, keyHex string, every bool) error {
	if log == nil {
		log = zap.NewNop()
	}
	key, err := hex.DecodeString(keyHex)
	if err != nil || len(key) != dekSize {
		return errors.New("vaultkey: read-back: bad key")
	}
	answers := make([]memberAnswer, len(cfg.Endpoints))
	var wg sync.WaitGroup
	for i, ep := range cfg.Endpoints {
		wg.Add(1)
		go func() {
			defer wg.Done()
			// One retry, as for a create: a failed dial says nothing about
			// the key.
			for range 2 {
				if answers[i], _ = ask(ctx, ep, opts, handle, decodeShare); answers[i].state != StateNoAnswer {
					return
				}
			}
		}()
	}
	wg.Wait()
	return checkReadBack(log, cfg.threshold(), handle, key, answers, every)
}

// checkReadBack is readBack's decision on the answers.
func checkReadBack(log *zap.Logger, threshold int, handle string, key []byte, answers []memberAnswer, every bool) error {
	all, err := candidates(answers, threshold)
	if err != nil {
		return err
	}
	// Threshold shares that give the key in use prove themselves.
	var chosen *candidate
	for i := range all {
		if subtle.ConstantTimeCompare(all[i].key, key) == 1 {
			chosen = &all[i]
			break
		}
	}
	good, bad, givenUp := 0, false, false
	if chosen == nil && len(all) > 0 {
		// Enough shares came back to give a key, and it is another one.
		judge(answers, &candidate{}, StateOK)
	} else {
		judge(answers, chosen, StateOK)
	}
	for _, a := range answers {
		switch a.state {
		case StateOK:
			good++
		case StateWrong, StateRepeated, StateUndecodable:
			bad, givenUp = true, true
		case StateAbsent, StateDeleted:
			givenUp = true
		}
	}
	rs := reads(answers)
	if good < threshold || bad || (every && good != len(answers)) {
		log.Error("KEY NOT READ BACK: the vaults do not return the key that was created; not using it",
			zap.String("handle", handle), zap.Any("members", rs), zap.Bool("given_up", givenUp))
		return &ReadBackError{Handle: handle, Members: rs, GivenUp: givenUp}
	}
	if good != len(answers) {
		log.Error("key read back, but not from every vault", zap.String("handle", handle), zap.Any("members", rs))
	} else {
		log.Info("key read back from every vault", zap.String("handle", handle), zap.Int("members", good))
	}
	return nil
}

// readBackNew is readBack of a new generation that is to replace another:
// every vault must return it.
func readBackNew(ctx context.Context, log *zap.Logger, dst Config, handle, keyHex string, imageDigest, appID []byte) error {
	opts, err := optsFor(ctx, dst, imageDigest, appID)
	if err != nil {
		return err
	}
	return readBack(ctx, log, dst, opts, handle, keyHex, true)
}

// policyDigestOn is the digest of handle's policy, which every vault of c must
// give, and all the same.
func policyDigestOn(ctx context.Context, c Config, handle string, imageDigest, appID []byte) (string, error) {
	opts, err := optsFor(ctx, c, imageDigest, appID)
	if err != nil {
		return "", err
	}
	_, states, err := readSource(ctx, c, opts, handle, "")
	if err != nil {
		return "", err
	}
	return states[0].Digest, nil
}

// checkAdopted requires newHandle, found already created by an earlier
// attempt, to carry the policy oldHandle has now. A change of policy since then
// (a retired image, or a new one approved) is not on it, and moving to it would
// undo that change.
//
// narrowGrant, for a narrowed renewal, is the grant whose policy newHandle may
// carry instead: that one differs from the source's on purpose, but it must be
// the one asked for now.
func checkAdopted(ctx context.Context, src, dst Config, oldHandle, newHandle, narrowGrant string, imageDigest, appID []byte) error {
	if len(src.Gone) > 0 {
		left, _, err := splitGone(src)
		if err != nil {
			return err
		}
		src = left
	}
	was, err := policyDigestOn(ctx, dst, newHandle, imageDigest, appID)
	if err != nil {
		return err
	}
	if narrowGrant != "" {
		raw, err := grantPolicyRaw(narrowGrant)
		if err != nil {
			return err
		}
		asked, err := vault.PolicyDigestJSON(raw)
		if err != nil {
			return err
		}
		if was == asked {
			return nil
		}
	}
	now, err := policyDigestOn(ctx, src, oldHandle, imageDigest, appID)
	if err != nil {
		return err
	}
	if was == now {
		return nil
	}
	e := &ReadBackError{Handle: newHandle, GivenUp: true}
	for _, ep := range dst.Endpoints {
		e.Members = append(e.Members, MemberRead{ep, StateOtherPolicy})
	}
	return e
}

// LostIn returns what err itself shows about the generation a renewal failed
// on. known is false when it says nothing and the vaults must be asked. A
// generation written with a policy that changed meanwhile is lost for good,
// and must not be read: the vaults that still hold it may yet discard it.
func LostIn(err error) (members []MemberRead, known bool) {
	var stale *StaleGenerationError
	if errors.As(err, &stale) {
		for _, ep := range stale.Members {
			members = append(members, MemberRead{ep, StateStale})
		}
		return members, true
	}
	var rb *ReadBackError
	if errors.As(err, &rb) {
		if rb.GivenUp {
			return rb.Members, true
		}
		return nil, true
	}
	return nil, false
}

// GenerationLost asks every vault of cfg about handle, a generation meant to
// hold keyHex, and returns what they answered when it can never be complete:
// some vault holds it and another answers that it does not, a vault has
// deleted it, or a returned share is not the key's. A vault never creates a
// handle twice, so none of these can be repaired. nil means nothing shows it:
// absent everywhere, complete, or not enough answers.
//
// Call it only once the create has finished. It asks who holds the key before
// it reads any share, so a generation some vault may still discard is not read
// when that already settles it.
func GenerationLost(ctx context.Context, log *zap.Logger, cfg Config, handle, keyHex string, imageDigest, appID []byte) []MemberRead {
	opts, err := optsFor(ctx, cfg, imageDigest, appID)
	if err != nil {
		return nil
	}
	rs := make([]MemberRead, len(cfg.Endpoints))
	n := map[string]int{}
	for i, ep := range cfg.Endpoints {
		err := keyInfoAt(ctx, ep, opts, handle)
		state := StateNoAnswer
		switch {
		case err == nil:
			state = StateUnproven
		case vault.IsKeyDeleted(err):
			state = StateDeleted
		case vault.IsKeyNotFound(err):
			state = StateAbsent
		case strings.Contains(err.Error(), "policy.principals"):
			state = StateDenied
		}
		rs[i] = MemberRead{ep, state}
		n[state]++
	}
	held := n[StateUnproven] + n[StateDenied]
	switch {
	case n[StateDeleted] > 0, held > 0 && n[StateAbsent] > 0:
		return rs
	case held != len(rs):
		return nil
	}
	var rb *ReadBackError
	if errors.As(readBack(ctx, log, cfg, opts, handle, keyHex, true), &rb) && rb.GivenUp {
		return rb.Members
	}
	return nil
}
