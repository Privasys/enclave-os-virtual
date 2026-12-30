package launcher

import (
	"context"
	"errors"
	"fmt"
	"testing"

	"github.com/Privasys/enclave-os-virtual/internal/vaultkey"
	"github.com/Privasys/enclave-os-virtual/internal/volume"
	"go.uber.org/zap"
)

// A rotation removes the old key's slot only when the volume runs on another
// key, that key opens it, and every vault returned a right share of it.
func TestOldSlotGoesOnlyWhenTheNewKeyIsReadBack(t *testing.T) {
	reads := func(states ...string) vaultkey.Margin {
		m := vaultkey.Margin{Members: len(states), Threshold: 2, Gave: 2}
		for _, s := range states {
			m.Reads = append(m.Reads, vaultkey.MemberRead{Endpoint: "v", State: s})
		}
		return m
	}
	for name, tc := range map[string]struct {
		handle string
		margin vaultkey.Margin
		opens  error
		ok     bool
	}{
		"every vault":          {"app/v2", reads("ok", "ok", "ok"), nil, true},
		"two of two":           {"app/v2", reads("unproven", "unproven"), nil, true},
		"one vault lacks it":   {"app/v2", reads("unproven", "absent", "unproven"), nil, false},
		"one share is wrong":   {"app/v2", reads("ok", "wrong", "ok"), nil, false},
		"does not open":        {"app/v2", reads("ok", "ok", "ok"), errors.New("wrong key"), false},
		"still on the old key": {"app/v1", reads("ok", "ok", "ok"), nil, false},
	} {
		t.Run(name, func(t *testing.T) {
			prevTest, prevRebuild := testVolumeKeyFn, rebuildVolumeKeyFn
			t.Cleanup(func() { testVolumeKeyFn, rebuildVolumeKeyFn = prevTest, prevRebuild })
			testVolumeKeyFn = func(*Launcher, string, string) error { return tc.opens }
			rebuildVolumeKeyFn = func(context.Context, *zap.Logger, vaultkey.Config, string, []byte, []byte) (string, vaultkey.Margin, error) {
				return "aa", tc.margin, nil
			}
			l := &Launcher{log: zap.NewNop(), keyMargins: map[string]KeyMargin{},
				backupBases: map[string]LoadRequest{"app": {Name: "app", KeyHandle: tc.handle}}}
			if key, err := l.currentKeyReadBack(context.Background(), "app", "app/v1", []byte{1}); (err == nil) != tc.ok || (key == "aa") != tc.ok {
				t.Fatalf("err = %v, want ok %v", err, tc.ok)
			}
		})
	}
}

// The last step of a rotation reports the old slot gone only when the slot was
// removed, or when a proven old key opens none. Two vaults answering, one with
// a wrong share, give a key that opens nothing while the slot is still there.
func TestRetireNeedsAProvenOldKeyToSayTheSlotIsGone(t *testing.T) {
	margin := func(states ...string) vaultkey.Margin {
		m := vaultkey.Margin{Members: len(states), Threshold: 2}
		for _, s := range states {
			m.Reads = append(m.Reads, vaultkey.MemberRead{Endpoint: "v", State: s})
		}
		return m
	}
	const oldKey, wrongKey = "aa", "ee"
	for name, tc := range map[string]struct {
		key       string
		old       vaultkey.Margin
		slotThere bool
		ok        bool
		slotAfter bool
	}{
		"removed":                             {oldKey, margin("ok", "ok", "ok"), true, true, false},
		"removed, one vault away":             {oldKey, margin("unproven", "unproven", "no_answer"), true, true, false},
		"already gone":                        {oldKey, margin("ok", "ok", "ok"), false, true, false},
		"already gone, group of two":          {oldKey, margin("unproven", "unproven"), false, true, false},
		"already gone, one vault away":        {oldKey, margin("unproven", "unproven", "no_answer"), false, false, false},
		"still there, one wrong share of two": {wrongKey, margin("unproven", "unproven", "no_answer"), true, false, true},
	} {
		t.Run(name, func(t *testing.T) {
			prevResolve, prevRebuild, prevTest, prevRemove := renewResolveFn, rebuildVolumeKeyFn, testVolumeKeyFn, removeVolumeKeyFn
			t.Cleanup(func() {
				renewResolveFn, rebuildVolumeKeyFn, testVolumeKeyFn, removeVolumeKeyFn = prevResolve, prevRebuild, prevTest, prevRemove
			})
			slot := tc.slotThere
			renewResolveFn = func(_ context.Context, _ *zap.Logger, c vaultkey.Config, _, _ string, _, _ []byte) (string, string, bool, error) {
				c.OnRead(tc.old, nil)
				return tc.key, "vault", true, nil
			}
			rebuildVolumeKeyFn = func(context.Context, *zap.Logger, vaultkey.Config, string, []byte, []byte) (string, vaultkey.Margin, error) {
				return "bb", margin("ok", "ok", "ok"), nil
			}
			testVolumeKeyFn = func(*Launcher, string, string) error { return nil }
			removeVolumeKeyFn = func(_ *Launcher, _, key string) error {
				if key != oldKey || !slot {
					return fmt.Errorf("x: %w", volume.ErrKeyOpensNothing)
				}
				slot = false
				return nil
			}
			l := &Launcher{
				log:              zap.NewNop(),
				volMgr:           &volume.Manager{},
				persistentVolume: map[string]bool{"app": true},
				imageDigests:     map[string][]byte{"app": {1}},
				keyMargins:       map[string]KeyMargin{},
				backupBases:      map[string]LoadRequest{"app": {Name: "app", KeyHandle: "app/v2"}},
			}
			err := l.RotateVolumeKey(context.Background(), RotateRequest{Name: "app", Phase: RotatePhaseRetire, OldHandle: "app/v1"})
			if (err == nil) != tc.ok || slot != tc.slotAfter {
				t.Fatalf("err %v, slot there %v", err, slot)
			}
		})
	}
}

// Two generations of one value share a passphrase: a rotation between them is
// refused before it adds a slot, and its last step before it removes one,
// however often it is sent.
func TestRotationBetweenEqualValuesTouchesNoSlot(t *testing.T) {
	prevResolve, prevRotate, prevRebuild := renewResolveFn, rotateFn, rebuildVolumeKeyFn
	prevTest, prevAdd, prevRemove := testVolumeKeyFn, addVolumeKeyFn, removeVolumeKeyFn
	t.Cleanup(func() {
		renewResolveFn, rotateFn, rebuildVolumeKeyFn = prevResolve, prevRotate, prevRebuild
		testVolumeKeyFn, addVolumeKeyFn, removeVolumeKeyFn = prevTest, prevAdd, prevRemove
	})
	every := vaultkey.Margin{Members: 1, Threshold: 1, Reads: []vaultkey.MemberRead{{Endpoint: "v", State: "ok"}}}
	renewResolveFn = func(_ context.Context, _ *zap.Logger, c vaultkey.Config, _, _ string, _, _ []byte) (string, string, bool, error) {
		if c.OnRead != nil {
			c.OnRead(every, nil)
		}
		return "aa", "vault", true, nil
	}
	rotateFn = func(context.Context, *zap.Logger, vaultkey.Config, vaultkey.Config, string, string, string, []byte, []byte) (string, string, bool, error) {
		return "aa", "vault", true, nil
	}
	rebuildVolumeKeyFn = func(context.Context, *zap.Logger, vaultkey.Config, string, []byte, []byte) (string, vaultkey.Margin, error) {
		return "aa", every, nil
	}
	testVolumeKeyFn = func(*Launcher, string, string) error { return nil }
	addVolumeKeyFn = func(*Launcher, string, string, string) error { t.Error("a slot was added"); return nil }
	removeVolumeKeyFn = func(*Launcher, string, string) error { t.Error("a slot was removed"); return nil }
	for phase, handle := range map[RotatePhase]string{RotatePhaseAdd: "app/v1", RotatePhaseRetire: "app/v2"} {
		l := &Launcher{
			log:              zap.NewNop(),
			volMgr:           &volume.Manager{},
			persistentVolume: map[string]bool{"app": true},
			imageDigests:     map[string][]byte{"app": {1}},
			keyMargins:       map[string]KeyMargin{},
			backupBases:      map[string]LoadRequest{"app": {Name: "app", KeyHandle: handle}},
		}
		for range 2 {
			err := l.RotateVolumeKey(context.Background(), RotateRequest{Name: "app", Phase: phase, OldHandle: "app/v1", NewHandle: "app/v2"})
			if !errors.Is(err, vaultkey.ErrSameKeyValue) {
				t.Fatalf("%s: %v", phase, err)
			}
		}
	}
}
