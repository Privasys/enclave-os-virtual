package vaultkey

import (
	"errors"
	"testing"
)

var errWrongKey = errors.New("wrong key")

func dataTest(opens error) *DataTest {
	return &DataTest{Test: func(string) error { return opens }, WrongKey: func(err error) bool { return errors.Is(err, errWrongKey) }}
}

// A check passes only when every vault gave a right share and the key opens
// the data, and fails only on definite evidence. Anything else is unknown.
func TestKeyCheckResults(t *testing.T) {
	const ok, un, absent, away = StateOK, StateUnproven, StateAbsent, StateNoAnswer
	noKey, noTest := errors.New("too few shares"), errors.New("device busy")
	for name, tc := range map[string]struct {
		states []string
		read   error // no key came back
		opens  error
		result string
		data   string
		agree  int
	}{
		"every vault, opens":             {[]string{ok, ok, ok}, nil, nil, CheckPass, OpensYes, 3},
		"two of two, opens":              {[]string{un, un}, nil, nil, CheckPass, OpensYes, 2},
		"one vault away, opens":          {[]string{un, un, away}, nil, nil, CheckUnknown, OpensYes, 2},
		"one denies, opens":              {[]string{ok, ok, ok, StateDenied}, nil, nil, CheckUnknown, OpensYes, 3},
		"one not decodable, opens":       {[]string{ok, ok, ok, StateUndecodable}, nil, nil, CheckUnknown, OpensYes, 3},
		"one lacks it, opens":            {[]string{un, un, absent}, nil, nil, CheckFail, OpensYes, 2},
		"one lacks it, one away":         {[]string{un, un, absent, away}, nil, nil, CheckFail, OpensYes, 2},
		"one wrong, opens":               {[]string{ok, ok, ok, StateWrong}, nil, nil, CheckFail, OpensYes, 3},
		"one repeated":                   {[]string{ok, ok, ok, StateRepeated}, nil, nil, CheckFail, OpensYes, 3},
		"one deleted":                    {[]string{ok, ok, ok, StateDeleted}, nil, nil, CheckFail, OpensYes, 3},
		"does not open":                  {[]string{ok, ok, ok}, nil, errWrongKey, CheckFail, OpensNo, 3},
		"the test could not be made":     {[]string{ok, ok, ok}, nil, noTest, CheckUnknown, OpensNotTested, 3},
		"no vault answers":               {[]string{away, away, away}, noKey, nil, CheckUnknown, OpensNotTested, 0},
		"no vault has it":                {[]string{absent, absent, absent}, noKey, nil, CheckFail, OpensNotTested, 0},
		"no vault could be asked at all": {nil, noKey, nil, CheckUnknown, OpensNotTested, 0},
	} {
		t.Run(name, func(t *testing.T) {
			m := Margin{Members: len(tc.states), Threshold: 2}
			for _, s := range tc.states {
				m.Reads = append(m.Reads, MemberRead{Endpoint: "v:1", State: s})
			}
			d, err := dataTest(tc.opens), tc.read
			if err == nil {
				err = d.Try("aa")
			}
			c := NewKeyCheck("k/v1", m, err, d)
			if c.Result != tc.result || c.OpensData != tc.data || c.Agreeing != tc.agree || c.Handle != "k/v1" || c.Threshold != 2 || c.Members == nil {
				t.Fatalf("%+v", c)
			}
			if (c.Reason == "") != (c.Result == CheckPass) {
				t.Fatalf("reason %q for %s", c.Reason, c.Result)
			}
		})
	}
}

// With several possible keys, one test that could not be made leaves it open
// whether the vaults still give the right key.
func TestDataTestOverSeveralKeys(t *testing.T) {
	answers := map[string]error{"a": errWrongKey, "b": errors.New("device busy"), "c": nil}
	tries := 0
	d := dataTest(nil)
	d.Test = func(k string) error { tries++; return answers[k] }
	for _, step := range []struct{ key, opens string }{{"a", OpensNo}, {"b", OpensNotTested}, {"c", OpensYes}, {"a", OpensYes}} {
		_ = d.Try(step.key)
		if got := d.opens(); got != step.opens {
			t.Fatalf("after %s: %s, want %s", step.key, got, step.opens)
		}
	}
	if err := d.Try("c"); err != nil || tries != 4 {
		t.Fatalf("the key that opened the data was tried again: %d, %v", tries, err)
	}
}
