// Package stalekeys keeps the carried key generations a move could not
// discard (vaultkey.StaleGenerationError) on /data until every member that
// held one answers it absent, so a restart never hides them. The manager
// serves the list on GET /api/v1/key-health for the monitor to page on.
package stalekeys

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"sync"
	"time"

	"github.com/Privasys/enclave-os-virtual/internal/vaultkey"
)

// Path is where the list lives, on the encrypted /data volume.
const Path = "/data/manager-stale-keys.json"

// Entry is one stale generation. Nothing in it is secret: the handles and
// endpoints are the platform's, and the identity fields only say which
// session re-checks it.
type Entry struct {
	StaleHandle     string    `json:"stale_handle"`
	SourceHandle    string    `json:"source_handle"`
	TargetEndpoints []string  `json:"target_endpoints"`
	At              time.Time `json:"at"`
	// The re-check dials the members as the app (or the manager) that wrote it.
	VaultMrenclave    string `json:"vault_mrenclave"`
	AttestationServer string `json:"attestation_server,omitempty"`
	ImageDigest       []byte `json:"image_digest,omitempty"`
	AppID             []byte `json:"app_id,omitempty"`
	// EgressFact is the OID 5.3 the writer's vault leg carried.
	EgressFact string `json:"egress_fact,omitempty"`
}

// View is what the key-health route shows of an entry.
type View struct {
	StaleHandle     string    `json:"stale_handle"`
	SourceHandle    string    `json:"source_handle"`
	TargetEndpoints []string  `json:"target_endpoints"`
	At              time.Time `json:"at"`
}

// Store is the persisted list.
type Store struct {
	mu      sync.Mutex
	path    string
	entries []Entry
}

// Open loads path; a missing file is an empty list. An unreadable or corrupt
// file is an error: the list must never silently read as empty.
func Open(path string) (*Store, error) {
	s := &Store{path: path}
	raw, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return s, nil
	}
	if err != nil {
		return nil, err
	}
	if err := json.Unmarshal(raw, &s.entries); err != nil {
		return nil, err
	}
	return s, nil
}

// Add records e, merging its members into an entry for the same handle.
func (s *Store) Add(e Entry) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	for i := range s.entries {
		if s.entries[i].StaleHandle == e.StaleHandle {
			for _, ep := range e.TargetEndpoints {
				if !slices.Contains(s.entries[i].TargetEndpoints, ep) {
					s.entries[i].TargetEndpoints = append(s.entries[i].TargetEndpoints, ep)
				}
			}
			return s.save()
		}
	}
	s.entries = append(s.entries, e)
	return s.save()
}

// Entries returns a copy of the list.
func (s *Store) Entries() []Entry {
	s.mu.Lock()
	defer s.mu.Unlock()
	return slices.Clone(s.entries)
}

// Views returns what the key-health route shows, never nil.
func (s *Store) Views() []View {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]View, 0, len(s.entries))
	for _, e := range s.entries {
		out = append(out, View{StaleHandle: e.StaleHandle, SourceHandle: e.SourceHandle, TargetEndpoints: slices.Clone(e.TargetEndpoints), At: e.At})
	}
	return out
}

// Update sets the members still holding handle; none left removes the entry.
func (s *Store) Update(handle string, left []string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	for i := range s.entries {
		if s.entries[i].StaleHandle != handle {
			continue
		}
		if len(left) == 0 {
			s.entries = slices.Delete(s.entries, i, i+1)
		} else {
			s.entries[i].TargetEndpoints = slices.Clone(left)
		}
		return s.save()
	}
	return nil
}

// save writes the list atomically, owner-only.
func (s *Store) save() error {
	if s.entries == nil {
		s.entries = []Entry{}
	}
	raw, err := json.Marshal(s.entries)
	if err != nil {
		return err
	}
	tmp, err := os.CreateTemp(filepath.Dir(s.path), ".stale-keys-*")
	if err != nil {
		return err
	}
	name := tmp.Name()
	defer os.Remove(name)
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
	return os.Rename(name, s.path)
}

// Record adds the stale generation err carries, if any (a
// *vaultkey.StaleGenerationError anywhere in its chain), and reports whether
// it did. A nil store records nothing.
func (s *Store) Record(err error) (bool, error) {
	var st *vaultkey.StaleGenerationError
	if s == nil || !errors.As(err, &st) {
		return false, nil
	}
	return true, s.Add(Entry{
		StaleHandle: st.StaleHandle, SourceHandle: st.SourceHandle, TargetEndpoints: slices.Clone(st.Members), At: st.At,
		VaultMrenclave: st.VaultMrenclave, AttestationServer: st.AttestationServer,
		ImageDigest: slices.Clone(st.ImageDigest), AppID: slices.Clone(st.AppID), EgressFact: st.EgressFact,
	})
}
