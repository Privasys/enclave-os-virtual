package tdx

import (
	"bytes"
	"strings"
	"testing"
)

func TestMeasurementOfReadsTheQuoteOffsets(t *testing.T) {
	q := make([]byte, 632)
	copy(q[184:], bytes.Repeat([]byte{0xAA}, 48)) // MRTD
	copy(q[376:], bytes.Repeat([]byte{0x11}, 48)) // RTMR0
	copy(q[424:], bytes.Repeat([]byte{0xBB}, 48)) // RTMR1
	copy(q[472:], bytes.Repeat([]byte{0xCC}, 48)) // RTMR2
	m, err := MeasurementOf(q)
	if err != nil {
		t.Fatal(err)
	}
	if m.MRTD != strings.Repeat("aa", 48) || m.RTMR1 != strings.Repeat("bb", 48) || m.RTMR2 != strings.Repeat("cc", 48) {
		t.Fatalf("%+v", m)
	}
	if _, err := MeasurementOf(q[:500]); err == nil {
		t.Fatal("a short quote gave a measurement")
	}
}
