package volume

import (
	"errors"
	"testing"
)

func TestParseMark(t *testing.T) {
	for in, want := range map[string]mark{
		"":                                   markNone,
		"  \n":                               markNone,
		"other,tag":                          markNone,
		"  " + markReserved + "\n":           markIsReserved,
		"other," + markNoFS:                  markIsNoFS,
		markReserved + "x," + markNoFS + "y": markNone,
	} {
		got, err := parseMark(in)
		if err != nil || got != want {
			t.Errorf("%q: %v, %v", in, got, err)
		}
	}
	if _, err := parseMark(markReserved + "," + markNoFS); err == nil {
		t.Error("both marks accepted")
	}
}

// Only "no header, and marked as never formatted" may be formatted.
func TestMayFormat(t *testing.T) {
	fail := errors.New("read error")
	for _, h := range []headerState{headerPresent, headerAbsent} {
		for _, m := range []mark{markNone, markIsReserved, markIsNoFS} {
			if format, err := mayFormat(h, fail, m); format || err == nil {
				t.Errorf("header %v mark %v, check failed: format %v err %v", h, m, format, err)
			}
			format, err := mayFormat(h, nil, m)
			if want := h == headerAbsent && m == markIsReserved; format != want {
				t.Errorf("header %v mark %v: format %v", h, m, format)
			}
			if refused := h == headerAbsent && m != markIsReserved; (err != nil) != refused {
				t.Errorf("header %v mark %v: err %v", h, m, err)
			}
		}
	}
}

// A volume without a mark never gets a filesystem, and one that has a
// filesystem never gets another, whatever its mark.
func TestMayMakeFS(t *testing.T) {
	fail := errors.New("EIO")
	for _, m := range []mark{markNone, markIsReserved, markIsNoFS} {
		if mk, err := mayMakeFS(true, nil, m); mk || err != nil {
			t.Errorf("mark %v, filesystem there: %v, %v", m, mk, err)
		}
		for _, ferr := range []error{nil, fail} {
			mk, err := mayMakeFS(false, ferr, m)
			if mk != (m != markNone) || (err != nil) != (m == markNone) {
				t.Errorf("mark %v, read error %v: %v, %v", m, ferr, mk, err)
			}
		}
	}
}
