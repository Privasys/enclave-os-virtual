package bootstrap

// Generations of the /data key a renewal gave up.
//
// A renewal that fails can leave its new generation on some of the vaults. A
// vault never creates a handle twice, so that generation can never be
// complete, and the next renewal must name a later one. This list, on the
// encrypted /data volume, is what lets a renewal step over it: only over a
// generation this runtime found to be lost, never on the control plane's word.
//
// What a given-up generation left on the vaults may still be the /data key.
// So each one stays listed until it has expired there, and the manager shows
// the list on GET /api/v1/key-health, for a retire or a revoke to cover it.

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/Privasys/enclave-os-virtual/internal/vaultkey"
)

// GivenUpPath is where the list lives.
const GivenUpPath = "/data/manager-given-up-generations.json"

// maxGenerationStep is how far past the header's generation a renewal may go:
// at most 8 given-up ones in between.
const maxGenerationStep = 9

// givenUpKept is how long an entry stays listed. A vault key expires 90 days
// after its creation.
const givenUpKept = 100 * 24 * time.Hour

// GivenUpGeneration is one generation a renewal gave up. Nothing in it is
// secret.
type GivenUpGeneration struct {
	Handle       string `json:"handle"`
	SourceHandle string `json:"source_handle"`
	// Endpoints is the group it was created on, and Members what each vault
	// answered when it was given up.
	Endpoints []string              `json:"endpoints"`
	Members   []vaultkey.MemberRead `json:"members"`
	At        time.Time             `json:"at"`
}

// GivenUpStore is the persisted list.
type GivenUpStore struct {
	mu      sync.Mutex
	path    string
	entries []GivenUpGeneration
}

// OpenGivenUp loads path; a missing file is an empty list. An unreadable or
// corrupt one is an error: it must never read as empty.
func OpenGivenUp(path string) (*GivenUpStore, error) {
	s := &GivenUpStore{path: path}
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

// List returns the entries not yet expired, never nil.
func (s *GivenUpStore) List() []GivenUpGeneration {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.live()
}

func (s *GivenUpStore) live() []GivenUpGeneration {
	out := make([]GivenUpGeneration, 0, len(s.entries))
	for _, e := range s.entries {
		if time.Since(e.At) < givenUpKept {
			out = append(out, e)
		}
	}
	return out
}

// has reports whether handle is listed, expired or not. A nil list has none.
func (s *GivenUpStore) has(handle string) bool {
	if s == nil {
		return false
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	return slices.ContainsFunc(s.entries, func(e GivenUpGeneration) bool { return e.Handle == handle })
}

// add records e and returns only once it is on the disk.
func (s *GivenUpStore) add(e GivenUpGeneration) error {
	if s == nil {
		return errors.New("the list of given-up generations on /data could not be read")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	next := append(slices.DeleteFunc(s.live(), func(o GivenUpGeneration) bool { return o.Handle == e.Handle }), e)
	raw, err := json.Marshal(next)
	if err != nil {
		return err
	}
	if err := writeSynced(s.path, raw); err != nil {
		return err
	}
	s.entries = next
	return nil
}

// remove takes handle off the list: the header names it now, so it is the
// live key and nothing may retire or revoke it as a leftover.
func (s *GivenUpStore) remove(handle string) error {
	if !s.has(handle) {
		return nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	next := slices.DeleteFunc(slices.Clone(s.entries), func(o GivenUpGeneration) bool { return o.Handle == handle })
	raw, err := json.Marshal(next)
	if err != nil {
		return err
	}
	if err := writeSynced(s.path, raw); err != nil {
		return err
	}
	s.entries = next
	return nil
}

// Leftovers is List without the generation the header of device names. The
// list never holds it (one key operation at a time, and remove); this makes
// sure the live key is never shown as one to revoke. An unreadable header is
// an error while anything is listed.
func (s *GivenUpStore) Leftovers(ctx context.Context, device func() (string, error)) ([]GivenUpGeneration, error) {
	list := s.List()
	if len(list) == 0 {
		return list, nil
	}
	dev, err := device()
	if err != nil {
		return nil, err
	}
	loc, err := exportLocator(ctx, dev)
	if err != nil {
		return nil, err
	}
	return slices.DeleteFunc(list, func(e GivenUpGeneration) bool { return e.Handle == loc.Handle }), nil
}

// ErrDataKeyBusy refuses a renewal or a rotation of the /data key while
// another one runs.
var ErrDataKeyBusy = errors.New("another operation on the /data key is running; nothing was done, try again when it has finished")

// dataKeyLock is held for a whole renewal or rotation. A second one beside it
// would see a generation half made and take it for a lost one. Tests move it.
var dataKeyLock = "/run/enclave/data-key.lock"

// lockDataKey takes the lock, or answers ErrDataKeyBusy at once. A file lock,
// so that the manager-bootstrap command is kept out too; the kernel drops it
// with the process.
func lockDataKey() (func(), error) {
	if err := os.MkdirAll(filepath.Dir(dataKeyLock), 0o700); err != nil {
		return nil, err
	}
	f, err := os.OpenFile(dataKeyLock, os.O_CREATE|os.O_RDWR|syscall.O_CLOEXEC, 0o600)
	if err != nil {
		return nil, err
	}
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		f.Close()
		if errors.Is(err, syscall.EWOULDBLOCK) {
			return nil, ErrDataKeyBusy
		}
		return nil, err
	}
	return func() { f.Close() }, nil
}

// testMemory is what must be free before a key is tested on the header: the
// test itself takes 1 GB, and running out of memory would stop some other
// process.
const testMemory = 2 << 20 // KiB

// readMemInfo is the kernel's memory report; tests replace it.
var readMemInfo = func() ([]byte, error) { return os.ReadFile("/proc/meminfo") }

// readyToMove checks, before a new key generation is created, that the current
// key opens the header and that there is memory to test the new one too.
func readyToMove(ctx context.Context, device, currentHex string) error {
	if err := EnoughMemoryToTestAKey(); err != nil {
		return fmt.Errorf("%w; nothing was created", err)
	}
	if err := luksTestKey(ctx, device, currentHex); err != nil {
		return fmt.Errorf("the current key does not open %s; nothing was created: %w", device, err)
	}
	return nil
}

// EnoughMemoryToTestAKey refuses the test of a key on a header when that could
// make the kernel stop an app for its memory.
func EnoughMemoryToTestAKey() error {
	raw, err := readMemInfo()
	if err != nil {
		return err
	}
	free := -1
	for _, l := range strings.Split(string(raw), "\n") {
		if f := strings.Fields(l); len(f) >= 2 && f[0] == "MemAvailable:" {
			free, _ = strconv.Atoi(f[1])
		}
	}
	if free < testMemory {
		return fmt.Errorf("%d KiB of memory available, %d needed to test a key on the header", free, testMemory)
	}
	return nil
}

// writeSynced replaces path with raw, owner-only, flushed before it returns.
func writeSynced(path string, raw []byte) error {
	dir := filepath.Dir(path)
	tmp, err := os.CreateTemp(dir, ".given-up-*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	_, err = tmp.Write(raw)
	err = errors.Join(err, tmp.Chmod(0o600), tmp.Sync(), tmp.Close())
	if err != nil {
		return err
	}
	if err := os.Rename(tmp.Name(), path); err != nil {
		return err
	}
	d, err := os.Open(dir)
	if err != nil {
		return err
	}
	defer d.Close()
	return d.Sync()
}

// GivenUpError is a renewal that failed and whose generation can never be
// used: it is on the list, and the next renewal must name a later one. Any
// other error of RenewDataDEK leaves the same generation to be tried again.
type GivenUpError struct {
	Handle string
	Err    error
}

func (e *GivenUpError) Error() string {
	return fmt.Sprintf("generation %s is given up, name a later one: %v", e.Handle, e.Err)
}

func (e *GivenUpError) Unwrap() error { return e.Err }

// splitGeneration splits a handle into what comes before its /v<N>, and N.
func splitGeneration(handle string) (string, int, error) {
	i := strings.LastIndex(handle, "/v")
	if i < 0 {
		return "", 0, fmt.Errorf("handle %q has no /v<N> generation", handle)
	}
	n, err := strconv.Atoi(handle[i+2:])
	if err != nil || n < 1 || handle[i+2:] != strconv.Itoa(n) {
		return "", 0, fmt.Errorf("handle %q has no /v<N> generation", handle)
	}
	return handle[:i], n, nil
}

// skippedGenerations returns the generations between from (the header's) and
// to (the bundle's), or an error when to is not a later generation of the same
// key within maxGenerationStep.
func skippedGenerations(from, to string) ([]string, error) {
	stem, n, err := splitGeneration(from)
	if err != nil {
		return nil, err
	}
	toStem, m, err := splitGeneration(to)
	if err != nil {
		return nil, err
	}
	if toStem != stem || m <= n || m > n+maxGenerationStep {
		return nil, fmt.Errorf("bundle handle %q is not one of the next %d generations of %q", to, maxGenerationStep, from)
	}
	var out []string
	for i := n + 1; i < m; i++ {
		out = append(out, stem+"/v"+strconv.Itoa(i))
	}
	return out, nil
}

// evidenceFunc asks the vaults whether a generation can never be complete;
// nil when nothing shows it.
type evidenceFunc func(handle string) *GivenUpGeneration

// allowSkips lets a renewal step over skipped only when each one is on the
// list. One that is not (the list was lost, or the control plane is wrong) is
// asked of the vaults now, and listed when they show it is lost.
func allowSkips(s *GivenUpStore, skipped []string, evidence evidenceFunc) error {
	for _, h := range skipped {
		if s.has(h) {
			continue
		}
		e := evidence(h)
		if e == nil {
			return fmt.Errorf("generation %s would be skipped, but this enclave did not give it up and its vaults do not show it is lost", h)
		}
		if err := s.add(*e); err != nil {
			return fmt.Errorf("record the given-up generation %s: %w", h, err)
		}
	}
	return nil
}

// settle decides what a failed renewal to handle leaves: a *GivenUpError only
// when evidence shows the generation is lost AND that is on the disk;
// otherwise err, and the same generation is tried again.
func settle(s *GivenUpStore, handle string, err error, evidence evidenceFunc) error {
	e := evidence(handle)
	if e == nil {
		return err
	}
	if aerr := s.add(*e); aerr != nil {
		return fmt.Errorf("%w (the generation is lost, but that could not be recorded on /data, so it is not given up: %v)", err, aerr)
	}
	return &GivenUpError{Handle: handle, Err: err}
}
