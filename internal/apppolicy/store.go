// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0.

package apppolicy

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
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
	// AllowedCallers, Dependencies and Owners are the accepted document's
	// members, kept for the same reason: a signed policy applies them live,
	// but every later load (a deploy, the boot replay, the reconciler) carries
	// the control plane's unsigned copy, which goes stale for a pinned app
	// because its owner now changes them by signing. The load applies these
	// instead. Absent in a document keeps the previous value.
	AllowedCallers json.RawMessage `json:"allowed_callers,omitempty"`
	Dependencies   json.RawMessage `json:"dependencies,omitempty"`
	Owners         []string        `json:"owners,omitempty"`
}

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
	s.pins[doc.AppID] = pin{Approver: next, Seq: doc.Seq, Constellation: constellation, Domains: domains,
		AllowedCallers: callers, Dependencies: deps, Owners: owners}
	if err := s.saveLocked(); err != nil {
		delete(s.pins, doc.AppID)
		if pinned {
			s.pins[doc.AppID] = current
		}
		return nil, nil, err
	}
	return doc, rawDoc, nil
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
