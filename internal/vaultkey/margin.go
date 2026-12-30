package vaultkey

import (
	"context"
	"errors"
	"fmt"
	"time"

	"go.uber.org/zap"
)

// Margin is what a group gave for one key at one moment: how many members
// released their share of it to this measurement, out of how many, against
// the group's threshold. It is the margin that matters before a volume is
// closed (Part 0): a member that answers but will not give the key does not
// count.
type Margin struct {
	Gave      int       `json:"gave"`
	Members   int       `json:"members"`
	Threshold int       `json:"threshold"`
	At        time.Time `json:"at"`
	// Reads is what each member answered (readback.go).
	Reads []MemberRead `json:"reads,omitempty"`
}

// Confirm marks the shares that gave the key as right, once the key they gave
// has opened its volume.
func (m *Margin) Confirm() {
	for i := range m.Reads {
		if m.Reads[i].State == StateUnproven {
			m.Reads[i].State = StateOK
		}
	}
}

// Every reports whether every member gave a right share.
func (m Margin) Every() bool {
	for _, r := range m.Reads {
		if r.State != StateOK {
			return false
		}
	}
	return len(m.Reads) > 0 && len(m.Reads) == m.Members
}

// Proven reports whether these answers alone show that the key they gave is the
// right one: no share is unproven. Nothing may be formatted under any other
// key. A group with no more members than its threshold can never show it by
// count, so every member giving its share is accepted there (byCount false).
func (m Margin) Proven() (ok, byCount bool) {
	n := map[string]int{}
	for _, r := range m.Reads {
		n[r.State]++
	}
	switch {
	case n[StateUnproven] == 0 && n[StateOK] >= m.Threshold:
		return true, true
	case m.Members <= m.Threshold && n[StateUnproven] == m.Members:
		return true, false
	}
	return false, false
}

// RebuildVolumeKey reconstructs a volume DEK from its group, export only: it
// never creates a key, whatever the vaults answer. It returns the key and the
// margin seen: how many members gave a share of the key, and each answer.
func RebuildVolumeKey(ctx context.Context, log *zap.Logger, cfg Config, handle string, imageDigest, appID []byte) (string, Margin, error) {
	m := Margin{Members: len(cfg.Endpoints), Threshold: cfg.threshold(), At: time.Now().UTC()}
	if err := cfg.validate(); err != nil {
		return "", m, err
	}
	if handle == "" {
		return "", m, errors.New("vaultkey: empty key handle")
	}
	log = log.Named("vaultkey").With(zap.String("handle", handle))
	attToken, err := attestationToken(ctx, cfg)
	if err != nil {
		return "", m, fmt.Errorf("vaultkey: %w", err)
	}
	opts, err := dialOptions(cfg, imageDigest, appID, attToken)
	if err != nil {
		return "", m, err
	}
	got := collect(ctx, log, cfg, opts, handle, decodeShare)
	dekHex, ok, err := got.reconstruct(cfg.threshold(), cfg.TestKey)
	m = got.margin(cfg)
	switch {
	case err != nil:
		return "", m, err
	case ok:
		got.report(log)
		return dekHex, m, nil
	}
	return "", m, fmt.Errorf("vaultkey: cannot rebuild %q: %d of %d members gave it (threshold %d; %d absent, %d deleted, %d refused; last error: %v)",
		handle, m.Gave, m.Members, m.Threshold, got.notFound, got.deleted, got.denied, got.lastErr)
}
