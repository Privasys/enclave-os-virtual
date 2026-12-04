package manager

// Holder keys across a volume key rotation. An unattended holder's folder key
// is recorded wrapped under a key of the app's volume key, so a rotation,
// which gives the volume key a new value, must wrap it again or the folder
// stays locked from the next load until the holder's wallet delivers it.
//
//   - add: both volume keys open the volume and either may be the one the next
//     load gets, so every record is written under both;
//   - retire: the old copies are dropped, where the running load has the new
//     key. One that still has the old key (loaded between the two phases)
//     leaves the records alone: the new copy is the one that will open.
//
// A record keeps both copies when the retire phase never runs, or removes the
// old slot and then fails here: the old copy then stays until the next
// rotation.
// A renewal keeps the value and needs none of this.

import (
	"errors"
	"fmt"

	"go.uber.org/zap"

	"github.com/Privasys/enclave-os-virtual/internal/launcher"
)

// wrapStoredKey wraps a holder's key for its record: under the app's wrap key
// and, during a rotation, under the next one.
func wrapStoredKey(hf launcher.HolderFolders, raw []byte, holderKey, capID string) (wrapped, next string, err error) {
	aad := holderKey + "|" + capID
	if wrapped, err = wrapKey(hf.WrapKey, raw, aad); err != nil {
		return "", "", err
	}
	if len(hf.NextWrapKey) > 0 {
		if next, err = wrapKey(hf.NextWrapKey, raw, aad); err != nil {
			return "", "", err
		}
	}
	return wrapped, next, nil
}

// openStoredKey unwraps a record's holder key, from the copy made for the
// volume key this load has.
func openStoredKey(hf launcher.HolderFolders, g *capabilityGrant) ([]byte, error) {
	aad := g.HolderKey + "|" + g.CapabilityID
	raw, err := unwrapKey(hf.WrapKey, g.WrappedKey, aad)
	if err != nil && g.NextWrappedKey != "" {
		if next, nerr := unwrapKey(hf.WrapKey, g.NextWrappedKey, aad); nerr == nil {
			return next, nil
		}
	}
	return raw, err
}

// rewrapHolderKeys brings every stored holder key of container's app to the
// wrap keys the launcher has now. A record that does not open is left as it
// is: in the add phase it was locked before, and its holder's wallet mends it.
func (s *Server) rewrapHolderKeys(container string) error {
	if _, _, ok := s.holderResource(container); !ok {
		return nil
	}
	s.holderKeys.Lock()
	defer s.holderKeys.Unlock()
	hf, err := s.launcher.HolderFolders(container)
	if err != nil {
		return err
	}
	appID := s.launcher.ContainerFreezeState(container).AppID
	var errs []error
	moved, locked := 0, 0
	for _, g := range s.caps.grantsFor(appID) {
		if g.Subject == "" {
			continue
		}
		switch done, err := s.rewrapHolderKey(hf, appID, grantKey(appID, g.Resource, g.Subject), g); {
		case errors.Is(err, errHolderLocked):
			locked++
			s.log.Warn("holder key does not open with the app's current key; its record is left as it is",
				zap.String("container", container), zap.String("holder", g.HolderKey))
		case err != nil:
			errs = append(errs, fmt.Errorf("holder %s: %w", g.HolderKey, err))
		case done:
			moved++
		}
	}
	s.log.Info("holder keys wrapped for the volume key", zap.String("container", container),
		zap.Int("moved", moved), zap.Int("locked", locked), zap.Int("failed", len(errs)))
	return errors.Join(errs...)
}

var errHolderLocked = errors.New("the stored key could not be unwrapped")

// rewrapHolderKey does one record under its folder lock, which every reader
// and writer of a stored key holds.
func (s *Server) rewrapHolderKey(hf launcher.HolderFolders, appID, key string, g *capabilityGrant) (bool, error) {
	defer s.holdersOpen.lock(key)()
	if !g.usable() || g.HolderKey == "" || g.WrappedKey == "" {
		return false, nil
	}
	if len(hf.NextWrapKey) == 0 {
		// No rotation under way in this load: what is left of one is the copy
		// for the key it moved to, which becomes the only one if it is ours.
		if g.NextWrappedKey == "" {
			return false, nil
		}
		raw, err := unwrapKey(hf.WrapKey, g.NextWrappedKey, g.HolderKey+"|"+g.CapabilityID)
		if err != nil {
			return false, errHolderLocked
		}
		zeroBytes(raw)
		return s.caps.setStoredKey(appID, key, g, g.NextWrappedKey, "")
	}
	raw, err := openStoredKey(hf, g)
	if err != nil {
		return false, errHolderLocked
	}
	defer zeroBytes(raw)
	wrapped, next, err := wrapStoredKey(hf, raw, g.HolderKey, g.CapabilityID)
	if err != nil {
		return false, err
	}
	return s.caps.setStoredKey(appID, key, g, wrapped, next)
}

// setStoredKey replaces a record's wrapped copies and reports whether it did:
// a record that is no longer the holder's outcome is not written back. The
// change holds only once it is on the volume: a record that cannot be written
// keeps its old copies.
func (b *capabilityBroker) setStoredKey(appID, key string, g *capabilityGrant, wrapped, next string) (bool, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.grants[key] != g {
		return false, nil
	}
	oldWrapped, oldNext := g.WrappedKey, g.NextWrappedKey
	g.WrappedKey, g.NextWrappedKey = wrapped, next
	if err := b.persist(appID, key, g); err != nil {
		g.WrappedKey, g.NextWrappedKey = oldWrapped, oldNext
		return false, err
	}
	return true, nil
}
