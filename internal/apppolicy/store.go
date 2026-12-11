// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0.

package apppolicy

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"sort"
	"sync"
)

// TokenVerifier verifies an identity-provider token and returns its claims. The
// runtime's OIDC verifier satisfies it; a test supplies its own.
type TokenVerifier interface {
	VerifyApprovalToken(token string) (map[string]interface{}, error)
}

// pin is what an app remembers about its own policy: who may approve a change,
// and the last sequence accepted.
type pin struct {
	Approver string `json:"approver"`
	Seq      uint64 `json:"seq"`
	// Constellation is where the owner approved this app's data key to live.
	// Kept with the pin so it is known at the next boot, before any policy
	// has been delivered: that is exactly when a key would be resolved.
	Constellation *Constellation `json:"constellation,omitempty"`
	// Domains are the direct adopter hostnames the owner approved. Kept with
	// the pin for the same reason as the constellation: a reload re-sends the
	// stored document, which is refused as not newer, so the next load must
	// find them here.
	Domains []string `json:"domains,omitempty"`
	// Backup is where the owner approved the app's backups to go, kept for
	// the same reason: a scheduled backup armed at the next load must find
	// it before any document is delivered again.
	Backup *BackupDestination `json:"backup,omitempty"`
	// AllowedCallers, Dependencies and Owners are the accepted document's
	// members, kept for the same reason: a signed policy applies them live,
	// but every later load (a deploy, the boot replay, the reconciler) carries
	// the control plane's unsigned copy, which goes stale for a pinned app
	// because its owner now changes them by signing. The load applies these
	// instead. Absent in a document keeps the previous value.
	AllowedCallers json.RawMessage `json:"allowed_callers,omitempty"`
	Dependencies   json.RawMessage `json:"dependencies,omitempty"`
	Owners         []string        `json:"owners,omitempty"`
	// DocSHA256 and Doc are the accepted document itself (its SHA-256, hex,
	// and its exact bytes). The certificate stamp (OID 7.3) is rebuilt from
	// them at every load, so a restart keeps advertising the policy it
	// enforces without the approval token, which has long expired by then.
	// Absent in a pin written before they were kept: see Accept.
	DocSHA256 string `json:"doc_sha256,omitempty"`
	Doc       []byte `json:"doc,omitempty"`
}

// ErrAlreadyInForce answers a re-delivery of the document an app already
// enforces (same seq, same bytes): nothing changes, and no token is needed to
// recognise it.
var ErrAlreadyInForce = errors.New("apppolicy: this document is already in force")

// ErrStampRestored answers the one re-delivery that lets a pin written before
// documents were kept record its document: every field the document carries
// equals what the pin already enforces (see matchesPin). The pin then keeps the
// document, and its stamp comes from the pin from then on.
var ErrStampRestored = errors.New("apppolicy: stamp restored from a matching re-delivery")

// Store keeps each app's pin. It lives on the manager's /data volume, which is
// encrypted under a key from the vault, so the host cannot edit it. A host that
// restores an older /data can roll a pin back, which is why the accepted
// document is also advertised in the app's certificate: an old policy is then
// visible to anyone attesting the app rather than silent.
type Store struct {
	path     string
	verifier TokenVerifier
	mu       sync.Mutex
	pins     map[string]pin
}

// NewStore loads the pins at path, creating an empty set when the file does not
// exist. An empty path gives an in-memory store (dev and tests). Without a
// verifier no document can be accepted: an approval nobody checks is not one.
func NewStore(path string, verifier TokenVerifier) (*Store, error) {
	s := &Store{path: path, verifier: verifier, pins: make(map[string]pin)}
	if path == "" {
		return s, nil
	}
	raw, err := os.ReadFile(path)
	if os.IsNotExist(err) {
		return s, nil
	}
	if err != nil {
		return nil, fmt.Errorf("apppolicy: read pins: %w", err)
	}
	if err := json.Unmarshal(raw, &s.pins); err != nil {
		return nil, fmt.Errorf("apppolicy: parse pins: %w", err)
	}
	if s.pins == nil {
		s.pins = make(map[string]pin)
	}
	return s, nil
}

// Pinned reports whether the app has accepted a policy document before. Until
// it has, the runtime still takes policy from the control plane, which is how
// an app that predates signed policy keeps working.
func (s *Store) Pinned(appID string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	_, ok := s.pins[appID]
	return ok
}

// Approver returns the subject whose approval this app's policy requires, or
// "" when it has accepted none yet.
func (s *Store) Approver(appID string) string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.pins[appID].Approver
}

// Accept verifies an approved policy document for the app appID against what
// the app already knows and, when it holds, records the new pin. It returns
// the document and the exact bytes that were approved, which is what the
// certificate advertises.
//
// The rules are:
//   - the document must name appID, the app it was delivered to; anything
//     else is refused before the store is touched;
//   - the first document must be approved by one of the app's owners (owners,
//     the subjects its load request names): anyone can obtain an approval for
//     any app's handle from the identity provider, which holds no app data,
//     so ownership is checked here. It pins the subject who approved it, and
//     its seq;
//   - later documents must be approved by that subject and carry a higher seq;
//   - a document may name the NEXT approver, which is how an app changes hands,
//     but it must still be approved by the current one.
func (s *Store) Accept(raw []byte, appID string, owners []string) (*Document, []byte, error) {
	doc, rawDoc, token, err := Parse(raw)
	if err != nil {
		return nil, nil, err
	}
	if appID == "" || doc.AppID != appID {
		return nil, nil, fmt.Errorf("apppolicy: the document is for a different app")
	}
	// The control plane re-sends the stored document after every load, with
	// its original token. A document the pin already holds is recognised by
	// its bytes alone: it changes nothing, so its expired token does not
	// matter. Anything else at that seq goes on to the full checks below,
	// which refuse it.
	if done, err := s.redelivery(doc, rawDoc); done {
		return doc, rawDoc, err
	}
	if s.verifier == nil {
		return nil, nil, fmt.Errorf("apppolicy: no token verifier configured")
	}
	claims, err := s.verifier.VerifyApprovalToken(token)
	if err != nil {
		return nil, nil, fmt.Errorf("apppolicy: approval token: %w", err)
	}
	sub, err := CheckApproval(appID, doc, rawDoc, claims)
	if err != nil {
		return nil, nil, err
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	// One app per direct domain on this host, durably: the first accepted
	// policy that names a domain owns it until that app's own policy drops
	// it. Who happens to be loaded at the moment (boot replay, a redeploy, a
	// stopped app) never decides it. A domain the app already names stays
	// allowed, so an app holding a contested domain can still update the
	// rest of its policy (the domain stays unserved until it is settled).
	current, pinned := s.pins[doc.AppID]
	// Ownership first, so a stranger learns nothing about other apps'
	// domains from the answer.
	if !pinned && !slices.Contains(owners, sub) {
		return nil, nil, fmt.Errorf("apppolicy: %s is not an owner of this app, so cannot approve its first policy", sub)
	}
	for _, d := range doc.Domains {
		if slices.Contains(current.Domains, d) {
			continue
		}
		for _, owner := range s.domainOwnersLocked(d) {
			if owner != doc.AppID {
				return nil, nil, fmt.Errorf("%w: %s", ErrDomainTaken, d)
			}
		}
	}
	if pinned {
		if sub != current.Approver {
			return nil, nil, fmt.Errorf("apppolicy: %s does not approve this app's policy", sub)
		}
		if doc.Seq <= current.Seq {
			return nil, nil, fmt.Errorf("apppolicy: document seq %d is not newer than %d", doc.Seq, current.Seq)
		}
	}

	next := sub
	if doc.Approver != "" {
		next = doc.Approver
	}
	// A document that names no constellation leaves the approved one alone,
	// so an owner editing their peers does not silently unpin their vault.
	constellation := current.Constellation
	if doc.Constellation.Valid() {
		constellation = doc.Constellation
	}
	// Likewise for domains: a document without the field keeps them, and an
	// explicit empty list removes them all.
	domains := current.Domains
	if doc.Domains != nil {
		domains = doc.Domains
	}
	// And for the backup destination: absent keeps it, the empty object
	// removes it.
	backupDest := current.Backup
	if doc.Backup != nil {
		backupDest = nil
		if !doc.Backup.IsZero() {
			backupDest = doc.Backup.clone()
		}
	}
	callers, deps, owners := current.AllowedCallers, current.Dependencies, current.Owners
	if len(doc.AllowedCallers) > 0 {
		callers = append(json.RawMessage(nil), doc.AllowedCallers...)
	}
	if len(doc.Dependencies) > 0 {
		deps = append(json.RawMessage(nil), doc.Dependencies...)
	}
	if len(doc.Owners) > 0 {
		owners = append([]string(nil), doc.Owners...)
	}
	sum := sha256.Sum256(rawDoc)
	s.pins[doc.AppID] = pin{Approver: next, Seq: doc.Seq, Constellation: constellation, Domains: domains,
		Backup:         backupDest,
		AllowedCallers: callers, Dependencies: deps, Owners: owners,
		DocSHA256: hex.EncodeToString(sum[:]), Doc: append([]byte(nil), rawDoc...)}
	if err := s.saveLocked(); err != nil {
		delete(s.pins, doc.AppID)
		if pinned {
			s.pins[doc.AppID] = current
		}
		return nil, nil, err
	}
	return doc, rawDoc, nil
}

// redelivery recognises a re-sent document at the pin's own seq. done is false
// when the document is not one: the caller then runs the full checks, which
// refuse any other document at that seq (it is not newer).
//
//   - The pin holds the document: the same bytes are already in force.
//   - The pin predates kept documents (no DocSHA256): the document may restore
//     the stamp once, only if every field it carries equals what the pin
//     enforces (matchesPin). The control plane can then supply only a
//     document whose content the owner signed and the manager already
//     enforces, so the stamp claims nothing new. Parse has already refused
//     unknown fields. The pin keeps it from then on.
func (s *Store) redelivery(doc *Document, rawDoc []byte) (bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	current, pinned := s.pins[doc.AppID]
	if !pinned || doc.Seq != current.Seq {
		return false, nil
	}
	sum := sha256.Sum256(rawDoc)
	digest := hex.EncodeToString(sum[:])
	if current.DocSHA256 != "" {
		if current.DocSHA256 == digest {
			return true, ErrAlreadyInForce
		}
		return false, nil
	}
	if !matchesPin(doc, current) {
		return false, nil
	}
	updated := current
	updated.DocSHA256, updated.Doc = digest, append([]byte(nil), rawDoc...)
	s.pins[doc.AppID] = updated
	if err := s.saveLocked(); err != nil {
		s.pins[doc.AppID] = current
		return true, err
	}
	return true, ErrStampRestored
}

// matchesPin reports whether every member of doc equals the pin: seq,
// constellation, backup destination, domains, callers, dependencies and
// owners, each compared whole, an absent member only matching an absent one.
// The approver is
// compared when the document names one; when it does not, the pin's approver
// is the subject who signed it, which only the expired token could say, and
// the document cannot change it.
func matchesPin(doc *Document, p pin) bool {
	if doc.Seq != p.Seq {
		return false
	}
	if doc.Approver != "" && doc.Approver != p.Approver {
		return false
	}
	switch {
	case doc.Constellation == nil && p.Constellation == nil:
	case doc.Constellation == nil || p.Constellation == nil:
		return false
	case !reflect.DeepEqual(*doc.Constellation, *p.Constellation):
		return false
	}
	// A pin from before documents were kept never holds a backup
	// destination, so a document naming one claims something new.
	if (doc.Backup == nil) != (p.Backup == nil) ||
		(doc.Backup != nil && !reflect.DeepEqual(*doc.Backup, *p.Backup)) {
		return false
	}
	if !slices.Equal(doc.Domains, p.Domains) || (doc.Domains == nil) != (p.Domains == nil) {
		return false
	}
	if !slices.Equal(doc.Owners, p.Owners) {
		return false
	}
	return sameJSON(doc.AllowedCallers, p.AllowedCallers) && sameJSON(doc.Dependencies, p.Dependencies)
}

// sameJSON compares two JSON values by meaning, so a pin's re-encoded copy
// matches the bytes it came from. Both absent is equal; one absent is not.
func sameJSON(a, b json.RawMessage) bool {
	if len(a) == 0 || len(b) == 0 {
		return len(a) == len(b)
	}
	var x, y any
	if json.Unmarshal(a, &x) != nil || json.Unmarshal(b, &y) != nil {
		return false
	}
	return reflect.DeepEqual(x, y)
}

// StampFor returns what an app's certificate advertises for its accepted
// policy: the seq and the SHA-256 of the document. ok is false when the app
// has no pin, or a pin from before documents were kept.
func (s *Store) StampFor(appID string) (seq uint64, digest [32]byte, ok bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	p, pinned := s.pins[appID]
	if !pinned || p.DocSHA256 == "" {
		return 0, digest, false
	}
	b, err := hex.DecodeString(p.DocSHA256)
	if err != nil || len(b) != len(digest) {
		return 0, digest, false
	}
	copy(digest[:], b)
	return p.Seq, digest, true
}

// PinSummary is one app's pin as the listing shows it: no document body.
type PinSummary struct {
	AppID     string `json:"app_id"`
	Seq       uint64 `json:"seq"`
	DocSHA256 string `json:"doc_sha256,omitempty"`
}

// Pins lists every pin (app id, seq and document digest), sorted by app id.
func (s *Store) Pins() []PinSummary {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]PinSummary, 0, len(s.pins))
	for id, p := range s.pins {
		out = append(out, PinSummary{AppID: id, Seq: p.Seq, DocSHA256: p.DocSHA256})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].AppID < out[j].AppID })
	return out
}

// Forget drops an app's pin, for when the app itself is removed. A policy pin
// outliving its app would refuse the next app that reused the id.
func (s *Store) Forget(appID string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.pins[appID]; !ok {
		return nil
	}
	delete(s.pins, appID)
	return s.saveLocked()
}

func (s *Store) saveLocked() error {
	if s.path == "" {
		return nil
	}
	raw, err := json.Marshal(s.pins)
	if err != nil {
		return fmt.Errorf("apppolicy: encode pins: %w", err)
	}
	dir := filepath.Dir(s.path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return fmt.Errorf("apppolicy: create %s: %w", dir, err)
	}
	tmp, err := os.CreateTemp(dir, ".app-policy.*.tmp")
	if err != nil {
		return fmt.Errorf("apppolicy: temp file: %w", err)
	}
	defer os.Remove(tmp.Name())
	if err := tmp.Chmod(0o600); err != nil {
		tmp.Close()
		return err
	}
	if _, err := tmp.Write(raw); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), s.path)
}

// ConstellationFor returns the constellation the app's owner approved, or nil
// when they approved none. The launcher consults it before resolving a key.
func (s *Store) ConstellationFor(appID string) *Constellation {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.pins[appID].Constellation
}

// BackupDestinationFor returns where the app's owner approved its backups to
// go (a copy), or nil when they approved none.
func (s *Store) BackupDestinationFor(appID string) *BackupDestination {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.pins[appID].Backup.clone()
}

// SignedFor returns the allowed callers, dependency set and owners of the
// app's accepted policy (each nil when the owner never signed it), which a
// load applies over the control plane's unsigned copy.
func (s *Store) SignedFor(appID string) (callers, deps json.RawMessage, owners []string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	p := s.pins[appID]
	return append(json.RawMessage(nil), p.AllowedCallers...), append(json.RawMessage(nil), p.Dependencies...), append([]string(nil), p.Owners...)
}

// ErrDomainTaken refuses a document naming a direct domain that another
// app's accepted policy holds on this host.
var ErrDomainTaken = errors.New("apppolicy: the domain is approved for another app on this host")

// DomainOwner returns the app whose accepted policy names the direct domain
// name, or "" when none does or when more than one does. It is the record of
// who owns a direct domain on this host; the launcher serves a domain only
// for its owner. Two pins naming one domain can only come from a runtime
// before one-owner-per-domain: nobody serves such a domain until an operator
// settles it (ContestedDomains lists them).
func (s *Store) DomainOwner(name string) string {
	s.mu.Lock()
	defer s.mu.Unlock()
	if owners := s.domainOwnersLocked(name); len(owners) == 1 {
		return owners[0]
	}
	return ""
}

// ContestedDomains returns each direct domain that more than one app's
// accepted policy names, with those apps.
func (s *Store) ContestedDomains() map[string][]string {
	s.mu.Lock()
	defer s.mu.Unlock()
	all := map[string][]string{}
	for appID, p := range s.pins {
		for _, d := range p.Domains {
			all[d] = append(all[d], appID)
		}
	}
	out := map[string][]string{}
	for d, apps := range all {
		if len(apps) > 1 {
			sort.Strings(apps)
			out[d] = apps
		}
	}
	return out
}

// domainOwnersLocked returns every app whose accepted policy names name.
func (s *Store) domainOwnersLocked(name string) []string {
	var owners []string
	for appID, p := range s.pins {
		for _, d := range p.Domains {
			if d == name {
				owners = append(owners, appID)
				break
			}
		}
	}
	return owners
}

// DomainsFor returns the direct adopter hostnames the app's owner approved,
// nil when none.
func (s *Store) DomainsFor(appID string) []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]string(nil), s.pins[appID].Domains...)
}
