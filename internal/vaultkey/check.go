package vaultkey

import (
	"errors"
	"fmt"
	"sync"
	"time"
)

// The results of a key check.
const (
	CheckPass    = "pass"    // every vault returned a right share, and the key opens the data
	CheckFail    = "fail"    // definite evidence that a share or the key is not right
	CheckUnknown = "unknown" // neither
)

// Whether the key of a check opens the data.
const (
	OpensYes       = "yes"
	OpensNo        = "no"
	OpensNotTested = "not_tested"
)

// KeyCheck is the answer of a key check: what each vault returned for a key in
// use, and whether that key opens the data. It never holds the key, a share or
// a value derived from one. The WASM runtime answers in the same form.
type KeyCheck struct {
	Handle    string       `json:"handle"`
	Result    string       `json:"result"`
	Reason    string       `json:"reason,omitempty"`
	Threshold int          `json:"threshold"`
	Agreeing  int          `json:"agreeing"`
	Members   []MemberRead `json:"members"`
	OpensData string       `json:"opens_data"`
	CheckedAt time.Time    `json:"checked_at"`
}

// DataTest records what the tests of possible keys on the data showed.
type DataTest struct {
	// Test tries a key on the data; WrongKey says whether its error is the
	// definite answer that the key does not open it.
	Test     func(keyHex string) error
	WrongKey func(error) bool

	mu               sync.Mutex
	yes, no, unclear bool
	opened           string
}

// Try is Config.TestKey: a key that opened the data is not tried again.
func (d *DataTest) Try(keyHex string) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.yes && keyHex == d.opened {
		return nil
	}
	err := d.Test(keyHex)
	switch {
	case err == nil:
		d.yes, d.opened = true, keyHex
	case d.WrongKey(err):
		d.no = true
	default:
		d.unclear = true
	}
	return err
}

// opens is the answer over every key tried. A test that could not be made
// leaves it open: the key it was for may have been the right one.
func (d *DataTest) opens() string {
	d.mu.Lock()
	defer d.mu.Unlock()
	switch {
	case d.yes:
		return OpensYes
	case d.unclear || !d.no:
		return OpensNotTested
	}
	return OpensNo
}

// NewKeyCheck is the check of handle from what its vaults answered (m), the
// error of the read or of the test, and the test's record.
func NewKeyCheck(handle string, m Margin, err error, d *DataTest) KeyCheck {
	c := UnknownKeyCheck(handle, err)
	c.Threshold, c.OpensData = m.Threshold, d.opens()
	if c.OpensData == OpensYes {
		m.Confirm()
	}
	if m.Reads != nil {
		c.Members = m.Reads
	}
	bad := ""
	for _, r := range c.Members {
		switch r.State {
		case StateOK:
			c.Agreeing++
		case StateAbsent, StateDeleted, StateRepeated, StateWrong:
			if bad == "" {
				bad = fmt.Sprintf("vault %s answered %q", r.Endpoint, r.State)
			}
		}
	}
	switch {
	case c.OpensData == OpensNo:
		c.Result, c.Reason = CheckFail, "no key the vaults give opens the data"
	case bad != "":
		c.Result, c.Reason = CheckFail, bad
	case c.OpensData == OpensYes && err == nil && m.Every():
		c.Result, c.Reason = CheckPass, ""
	case c.Reason == "" && c.OpensData == OpensYes:
		c.Reason = "the key opens the data, but not every vault returned its share"
	case c.Reason == "":
		c.Reason = "the key was not tested on the data"
	}
	return c
}

// UnknownKeyCheck is a check that could not be made, and why.
func UnknownKeyCheck(handle string, why error) KeyCheck {
	c := KeyCheck{Handle: handle, Result: CheckUnknown, OpensData: OpensNotTested, Members: []MemberRead{}, CheckedAt: time.Now().UTC()}
	if why != nil {
		c.Reason = why.Error()
	}
	return c
}

// ErrNoVaultKey: there is no vault-held key to check.
var ErrNoVaultKey = errors.New("no key held by the vaults")
