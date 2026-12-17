//go:build testhooks

package launcher

// Test-only entry points, compiled only with -tags testhooks (CI's test
// step): never part of a production binary. They let another package's
// tests reproduce the launcher's real boot order and its real load lock.

import (
	"encoding/hex"
	"os"

	"github.com/Privasys/enclave-os-virtual/internal/apifees"
	"github.com/Privasys/enclave-os-virtual/internal/container"
	"github.com/Privasys/enclave-os-virtual/internal/insights"
	"github.com/Privasys/enclave-os-virtual/internal/manifest"
)

// AttachContainerManagerForTest does what Run does when it has created the
// container manager.
func AttachContainerManagerForTest(l *Launcher, m *container.Manager) {
	l.attachContainerManager(m)
}

// HoldLoadLockForTest takes the lock a load holds while it creates a task
// (the pre-start hooks run under it) and returns its release.
func HoldLoadLockForTest(l *Launcher) (release func()) {
	l.mu.Lock()
	return l.mu.Unlock
}

// RegisterAppForTest makes name a loaded app on hostname, in the state st
// with the fee table prices, as a load leaves it (no task runs).
func RegisterAppForTest(l *Launcher, name, hostname string, st FreezeState, prices apifees.Table) {
	l.mu.Lock()
	l.specs[name] = manifest.Container{Name: name, Hostname: hostname}
	if id, err := hex.DecodeString(st.AppID); err == nil && len(id) == 16 {
		l.appIDs[name] = id
	}
	if st.BillingFrozen {
		l.billingFrozen[name] = st.BillingReason
	}
	l.mu.Unlock()
	l.freezeMu.Lock()
	l.configAPI[name] = st.ConfigAPI
	l.configured[name] = st.Configured
	l.configOwners[name] = st.Owners
	l.routeAuth[name] = st.RouteAuth
	l.prices[name] = prices
	l.freezeMu.Unlock()
}

// SetHolderFoldersForTest gives name the resource declarations decls and the
// holder wrap key wrap, as a load of a vault-backed volume leaves them.
func SetHolderFoldersForTest(l *Launcher, name string, decls []ResourceDecl, wrap []byte) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.resourceDecls[name] = decls
	l.holderWrapKeys[name] = wrap
}

// RotateHolderKeyForTest does to name's holder wrap keys what the add phase
// of a rotation from oldKeyHex to newKeyHex does, and, with retire, what its
// retire phase does after it.
func RotateHolderKeyForTest(l *Launcher, name, oldKeyHex, newKeyHex string, retire bool) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	if retire {
		l.retireHolderWrapKey(name)
		return nil
	}
	return l.addHolderWrapKey(name, oldKeyHex, newKeyHex)
}

// HolderWrapKeyForTest is the wrap key a load of name with the volume key
// keyHex derives.
func HolderWrapKeyForTest(l *Launcher, name, keyHex string) ([]byte, error) {
	l.mu.RLock()
	defer l.mu.RUnlock()
	return holderWrapKey(deriveHolderBranch(keyHex), hex.EncodeToString(l.appIDs[name]))
}

// RegisterContainerIdentityForTest gives name an image digest, an app id and
// a container token, as a load leaves them, so identity minting and the
// container-token routes work without a task.
func RegisterContainerIdentityForTest(l *Launcher, name, token string, digest, appID []byte) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.imageDigests[name] = digest
	l.appIDs[name] = appID
	l.containerTokens[name] = token
}

// UnloadIdentitiesForTest drops name's identities as an unload does.
func UnloadIdentitiesForTest(l *Launcher, name string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	delete(l.imageDigests, name)
	delete(l.containerTokens, name)
	delete(l.mintedIdentities, name)
	delete(l.keptIdentity, name)
}

// SetInsightsForTest gives a registered app usage insights from block (the
// manifest's insights JSON), with its store in a temporary file, and returns
// a reader of its stored rows (after a flush, threshold applied) and a close.
func SetInsightsForTest(l *Launcher, name string, block string, dir string) (read func() ([]InsightsRowForTest, uint32, error), closeFn func(), err error) {
	b, v, err := insightsBlockFromLabel(`{"insights":` + block + `}`)
	if err != nil {
		return nil, nil, err
	}
	a := &appInsights{block: b, vocab: v}
	prev := insightsOpen
	insightsOpen = func(_ string, rows int) (*os.File, *insights.Store, []string, error) {
		f, err := os.CreateTemp(dir, "insights")
		if err != nil {
			return nil, nil, nil, err
		}
		if err := f.Truncate(insights.FileSize(rows)); err != nil {
			return nil, nil, nil, err
		}
		s, err := insights.Format(f, rows)
		return f, s, nil, err
	}
	err = l.openInsightsStore(name, dir, a)
	insightsOpen = prev
	if err != nil {
		return nil, nil, err
	}
	l.mu.Lock()
	l.insightsApps[name] = a
	l.mu.Unlock()
	read = func() ([]InsightsRowForTest, uint32, error) {
		if err := a.counter.Flush(); err != nil {
			return nil, 0, err
		}
		rows, q, err := a.counter.Read(1, 0)
		return rows, q.Held, err
	}
	return read, a.close, nil
}

// InsightsRowForTest is a stored row as the read API gives it.
type InsightsRowForTest = insights.Row

// MarkShuttingDownForTest sets the shutdown flag as SIGTERM would. Built only
// with the testhooks tag: in the binary, only the signal sets it.
func MarkShuttingDownForTest(l *Launcher) { l.markShuttingDown() }
