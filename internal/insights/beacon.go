package insights

import (
	"bytes"
	"encoding/json"
	"regexp"
)

// Page beacons (plan 4d): PR #28's batch shape, read strictly, then mapped
// onto rows of the app's closed lists. Nothing in a batch reaches a row
// except as an index into those lists.

// MaxBeacon bounds a batch, in bytes.
const MaxBeacon = 16 << 10

// Refusal is why a beacon was not counted: the closed set the health feed
// reports (refused_beacons).
type Refusal string

const (
	RefusedOrigin       Refusal = "origin"
	RefusedContentType  Refusal = "content_type"
	RefusedTooLarge     Refusal = "too_large"
	RefusedMalformed    Refusal = "malformed"
	RefusedUnsignedIn   Refusal = "unsigned_in"
	RefusedRateLimited  Refusal = "rate_limited"
	RefusedUnknownValue Refusal = "unknown_value"
	RefusedDuplicate    Refusal = "duplicate"
)

// Refusals is every Refusal, in the health feed's order.
var Refusals = []Refusal{RefusedOrigin, RefusedContentType, RefusedTooLarge, RefusedMalformed,
	RefusedUnsignedIn, RefusedRateLimited, RefusedUnknownValue, RefusedDuplicate}

// BeaconSignal is one count in a report.
type BeaconSignal struct {
	Kind    string `json:"kind"`
	From    string `json:"from"`
	To      string `json:"to"`
	Action  string `json:"action"`
	Outcome string `json:"outcome"`
	Via     string `json:"via,omitempty"`
	Bucket  int    `json:"bucket"`
	Count   int    `json:"count"`
}

// BeaconReport is the counts of one view of one screen.
type BeaconReport struct {
	Screen         string         `json:"screen"`
	Revision       int            `json:"revision"`
	View           string         `json:"view"`
	Role           string         `json:"role"`
	Band           string         `json:"band"`
	Sequence       int            `json:"sequence"`
	VisibleSeconds int            `json:"visibleSeconds"`
	ActiveSeconds  int            `json:"activeSeconds"`
	Signals        []BeaconSignal `json:"signals"`
}

// Beacon is what a page sends.
type Beacon struct {
	Vocabulary int            `json:"vocabulary"`
	Build      string         `json:"build"`
	Journey    string         `json:"journey"`
	Sequence   int            `json:"sequence"`
	Dropped    int            `json:"dropped"`
	Reports    []BeaconReport `json:"reports"`
}

var (
	beaconRole    = regexp.MustCompile(`^[a-z][a-z0-9_]{0,39}$`)
	beaconJourney = regexp.MustCompile(`^[a-f0-9]{32}$`)
	beaconBuild   = regexp.MustCompile(`^[\w.+-]{1,64}$`)
)

const (
	beaconMaxCount   = 65535
	beaconMaxReports = 4
	beaconMaxSignals = 20
	beaconMaxBucket  = 5
)

// DecodeBeacon reads a batch: one JSON object, unknown fields refused, every
// field in its range and every word a word (PR #28's rules).
func DecodeBeacon(raw []byte) (*Beacon, Refusal) {
	if len(raw) > MaxBeacon {
		return nil, RefusedTooLarge
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	var b Beacon
	if err := dec.Decode(&b); err != nil {
		return nil, RefusedMalformed
	}
	if len(bytes.TrimSpace(raw[dec.InputOffset():])) != 0 {
		return nil, RefusedMalformed // one JSON object, nothing after it
	}
	if !b.wellFormed() {
		return nil, RefusedMalformed
	}
	return &b, ""
}

func inRange(n, lo, hi int) bool { return n >= lo && n <= hi }

func (b *Beacon) wellFormed() bool {
	if !inRange(b.Vocabulary, 1, beaconMaxCount) || !beaconBuild.MatchString(b.Build) ||
		!beaconJourney.MatchString(b.Journey) || !inRange(b.Sequence, 1, beaconMaxCount) ||
		!inRange(b.Dropped, 0, beaconMaxCount) || !inRange(len(b.Reports), 1, beaconMaxReports) {
		return false
	}
	for _, r := range b.Reports {
		if !routeRule.MatchString(r.Screen) || !inRange(r.Revision, 1, beaconMaxCount) ||
			!inRange(r.Sequence, 1, beaconMaxCount) || !wordRule.MatchString(r.View) ||
			!wordRule.MatchString(r.Band) || !beaconRole.MatchString(r.Role) ||
			!inRange(r.VisibleSeconds, 0, beaconMaxCount) || !inRange(r.ActiveSeconds, 0, beaconMaxCount) ||
			len(r.Signals) > beaconMaxSignals {
			return false
		}
		for _, s := range r.Signals {
			for _, w := range []string{s.Kind, s.From, s.To, s.Action, s.Outcome} {
				if !wordRule.MatchString(w) {
					return false
				}
			}
			if s.Via != "" && !routeRule.MatchString(s.Via) {
				return false
			}
			if !inRange(s.Bucket, 0, beaconMaxBucket) || !inRange(s.Count, 1, beaconMaxCount) {
				return false
			}
		}
	}
	return true
}

// BeaconCount is one row's worth of a batch: the key and what to add.
type BeaconCount struct {
	Key      Key
	Counters Counters
}

// pageField is the report field a page dimension of that name reads.
func pageField(r *BeaconReport, name string) (string, bool) {
	switch name {
	case "view":
		return r.View, true
	case "band":
		return r.Band, true
	}
	return "", false
}

// MapBeacon maps a well-formed batch onto rows, all or nothing:
//
//   - the batch's vocabulary must be the app's;
//   - the screen and via become route indexes (unlisted: other);
//   - an app dimension the report names (today only "role") counts its value
//     only if vouched(d, value) says the app vouched for it on this session,
//     and as Unvouched otherwise, never guessed;
//   - a page dimension (view, band) is taken as sent, and must be listed;
//   - kinds must be listed; action, outcome, from and to must be listed or
//     "none";
//   - the seconds go on the report's row with kind none.
//
// Any value outside the lists refuses the whole batch (RefusedUnknownValue).
func (v *Vocab) MapBeacon(b *Beacon, vouched func(d int, value uint8) bool) ([]BeaconCount, Refusal) {
	if uint32(b.Vocabulary) != v.Version {
		return nil, RefusedUnknownValue
	}
	var out []BeaconCount
	for i := range b.Reports {
		r := &b.Reports[i]
		base := Key{Source: SourceBeacon, Route: v.MatchRoute(r.Screen), SignedIn: true}
		for d, name := range v.DimNames {
			if v.dimPage[d] {
				val, ok := pageField(r, name)
				if !ok {
					continue // a page dimension no report field carries stays none
				}
				idx := v.DimValue(d, val)
				if idx == 0 {
					return nil, RefusedUnknownValue
				}
				base.Dims[d] = idx
				continue
			}
			if name != "role" {
				continue // reports carry no other app dimension
			}
			idx := v.DimValue(d, r.Role)
			if idx != 0 && vouched != nil && vouched(d, idx) {
				base.Dims[d] = idx
			} else {
				base.Dims[d] = Unvouched
			}
		}
		if r.VisibleSeconds > 0 || r.ActiveSeconds > 0 {
			out = append(out, BeaconCount{Key: base, Counters: Counters{Count: 1,
				Visible: uint32(r.VisibleSeconds), Active: uint32(r.ActiveSeconds)}})
		}
		for _, s := range r.Signals {
			k := base
			var ok bool
			if k.Kind = v.kinds.lookup(s.Kind); k.Kind == 0 {
				return nil, RefusedUnknownValue
			}
			if k.Action, ok = noneOr(v.actions, s.Action); !ok {
				return nil, RefusedUnknownValue
			}
			if k.Outcome, ok = noneOr(v.outcomes, s.Outcome); !ok {
				return nil, RefusedUnknownValue
			}
			if k.From, ok = noneOr(v.regions, s.From); !ok {
				return nil, RefusedUnknownValue
			}
			if k.To, ok = noneOr(v.regions, s.To); !ok {
				return nil, RefusedUnknownValue
			}
			if s.Via != "" {
				if k.Via = v.MatchRoute(s.Via); k.Via == 0 {
					k.Via = ViaOther
				}
			}
			k.Latency = uint8(s.Bucket)
			out = append(out, BeaconCount{Key: k, Counters: Counters{Count: uint32(s.Count)}})
		}
	}
	return out, ""
}

// RegionName is the region at index i, "none" for 0.
func (v *Vocab) RegionName(i uint8) string {
	if i == 0 {
		return "none"
	}
	return v.regions.name(i)
}

// ViaName is the route at via index i: "none", a pattern, or "other".
func (v *Vocab) ViaName(i uint8) string {
	switch i {
	case 0:
		return "none"
	case ViaOther:
		return "other"
	}
	return v.RouteName(i)
}
