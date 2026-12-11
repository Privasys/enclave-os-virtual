package tdx

import (
	"encoding/hex"
	"fmt"
)

// Offsets in a TDX quote (version 4): a 48-byte header, then the TD report
// body, whose MRTD starts 136 bytes in and whose RTMRs follow 192 bytes after
// it, 48 bytes each.
const (
	quoteMRTD  = 48 + 136
	quoteRTMR0 = 48 + 328
	measLen    = 48
)

// Measurement is this TD's own MRTD, RTMR1 and RTMR2, lowercase hex: the
// identity a vault key's TEE profile pins.
type Measurement struct {
	MRTD, RTMR1, RTMR2 string
}

// OwnMeasurement reads this TD's measurement from a fresh quote.
func OwnMeasurement() (Measurement, error) {
	q, err := GetQuote([64]byte{})
	if err != nil {
		return Measurement{}, err
	}
	return MeasurementOf(q)
}

// MeasurementOf takes the MRTD, RTMR1 and RTMR2 out of a TDX quote.
func MeasurementOf(q []byte) (Measurement, error) {
	end := quoteRTMR0 + 3*measLen
	if len(q) < end {
		return Measurement{}, fmt.Errorf("tdx: quote of %d bytes is too short for its measurements", len(q))
	}
	at := func(off int) string { return hex.EncodeToString(q[off : off+measLen]) }
	return Measurement{
		MRTD:  at(quoteMRTD),
		RTMR1: at(quoteRTMR0 + measLen),
		RTMR2: at(quoteRTMR0 + 2*measLen),
	}, nil
}
