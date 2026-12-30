package launcher

import (
	"context"
	"errors"
	"testing"

	"github.com/Privasys/enclave-os-virtual/internal/vaultkey"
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
			if err := l.currentKeyReadBack(context.Background(), "app", "app/v1", []byte{1}); (err == nil) != tc.ok {
				t.Fatalf("err = %v, want ok %v", err, tc.ok)
			}
		})
	}
}
