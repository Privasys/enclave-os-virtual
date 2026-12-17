// Package insights counts how an app is used, for the people who run it:
// closed vocabularies declared in the measured manifest (or the frozen
// configuration), folded into fixed-size counters on the app's own volume,
// and read back only above a threshold of distinct senders. It never keeps
// content, identities or anything finer than the day (plan
// eov-usage-insights.md, sections 2 to 6).
package insights

import (
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"sort"
	"strings"
)

// Limits from the plan (section 3).
const (
	MaxRoutes          = 128
	MaxDimensions      = 4
	MaxDimensionValues = 32
	MaxEventValues     = 32
	MaxRegions         = 64
	DefaultRowsPerSlot = 1000
	MaxRowsPerSlot     = 20000
)

var (
	wordRule  = regexp.MustCompile(`^[a-z][a-z0-9-]{0,39}$`)
	routeRule = regexp.MustCompile(`^/[a-z0-9/:-]{0,80}$`)
)

// Block is the insights block, from the manifest label or from the top-level
// "insights" key of the app's frozen configuration.
type Block struct {
	// Lists is "configuration" when the manifest defers the lists to the
	// frozen configuration; empty when the lists are in this block.
	Lists      string              `json:"lists,omitempty"`
	Vocabulary uint32              `json:"vocabulary"`
	Routes     []string            `json:"routes,omitempty"`
	Dimensions map[string][]string `json:"dimensions,omitempty"`
	// PageDimensions are facts of the page the app cannot know (a display
	// mode, a device size class): taken from a beacon as sent if listed.
	PageDimensions map[string][]string `json:"page_dimensions,omitempty"`
	Events         *Events             `json:"events,omitempty"`
	Beacon         bool                `json:"beacon,omitempty"`
	RowsPerSlot    int                 `json:"rows_per_slot,omitempty"`
}

// Events are the closed lists an app's own counts and page beacons use.
type Events struct {
	Kinds    []string `json:"kinds,omitempty"`
	Actions  []string `json:"actions,omitempty"`
	Outcomes []string `json:"outcomes,omitempty"`
	// Regions are parts of a screen a beacon move goes from and to.
	Regions []string `json:"regions,omitempty"`
}

// FromConfiguration reports whether the manifest defers the lists to the
// frozen configuration.
func (b *Block) FromConfiguration() bool { return b != nil && b.Lists == "configuration" }

// ParseBlock reads a block strictly: unknown fields are refused.
func ParseBlock(raw []byte) (*Block, error) {
	dec := json.NewDecoder(strings.NewReader(string(raw)))
	dec.DisallowUnknownFields()
	var b Block
	if err := dec.Decode(&b); err != nil {
		return nil, fmt.Errorf("insights: block: %w", err)
	}
	if dec.More() {
		return nil, errors.New("insights: block: trailing data")
	}
	return &b, nil
}

// Vocab is a validated block, with every list indexed. Index 0 of every list
// is reserved for "other" (or "none" for an absent dimension or event field),
// so declared values are numbered from 1.
type Vocab struct {
	Version     uint32
	Routes      []route
	routeNames  []string
	DimNames    []string // sorted, at most MaxDimensions
	dimPage     []bool   // per dimension: a page dimension (beacons only)
	dimValues   [][]string
	dimIndex    []map[string]uint8
	kinds       list
	actions     list
	outcomes    list
	regions     list
	Beacon      bool
	RowsPerSlot int
}

type list struct {
	values []string
	index  map[string]uint8
}

func newList(field string, values []string, max int) (list, error) {
	if len(values) > max {
		return list{}, fmt.Errorf("insights: %s: %d values, at most %d", field, len(values), max)
	}
	l := list{values: append([]string(nil), values...), index: make(map[string]uint8, len(values))}
	for i, v := range values {
		if !wordRule.MatchString(v) {
			return list{}, fmt.Errorf("insights: %s: value %d does not follow the word rule", field, i)
		}
		if reservedWords[v] {
			return list{}, fmt.Errorf("insights: %s: value %d is a word the runtime reserves (none, other, unvouched)", field, i)
		}
		if _, dup := l.index[v]; dup {
			return list{}, fmt.Errorf("insights: %s: value %d is listed twice", field, i)
		}
		l.index[v] = uint8(i + 1)
	}
	return l, nil
}

// lookup returns the value's index, or 0 (other) when it is not listed.
func (l list) lookup(v string) uint8 { return l.index[v] }

// name returns the value at index i ("other" for 0 or out of range).
func (l list) name(i uint8) string {
	if i == 0 || int(i) > len(l.values) {
		return "other"
	}
	return l.values[i-1]
}

// route is a declared pattern split into segments; ":x" matches any one
// segment.
type route struct {
	pattern string
	segs    []string
}

// Compile validates a block whose lists are present (from the manifest, or
// the configuration's block) and indexes it. Error messages name the rule
// broken and the position, never the offending value.
func Compile(b *Block) (*Vocab, error) {
	if b == nil {
		return nil, errors.New("insights: no block")
	}
	if b.FromConfiguration() {
		return nil, errors.New("insights: the lists are in the configuration; compile its block instead")
	}
	if b.Lists != "" {
		return nil, errors.New(`insights: lists must be "configuration" or absent`)
	}
	v := &Vocab{Version: b.Vocabulary, Beacon: b.Beacon, RowsPerSlot: b.RowsPerSlot}
	if v.RowsPerSlot == 0 {
		v.RowsPerSlot = DefaultRowsPerSlot
	}
	if v.RowsPerSlot < 1 || v.RowsPerSlot > MaxRowsPerSlot {
		return nil, fmt.Errorf("insights: rows_per_slot must be 1 to %d", MaxRowsPerSlot)
	}
	if len(b.Routes) > MaxRoutes {
		return nil, fmt.Errorf("insights: routes: %d, at most %d", len(b.Routes), MaxRoutes)
	}
	seen := map[string]bool{}
	for i, p := range b.Routes {
		if !routeRule.MatchString(p) {
			return nil, fmt.Errorf("insights: routes: pattern %d does not follow the route rule", i)
		}
		if seen[p] {
			return nil, fmt.Errorf("insights: routes: pattern %d is listed twice", i)
		}
		seen[p] = true
		v.Routes = append(v.Routes, route{pattern: p, segs: splitPath(p)})
		v.routeNames = append(v.routeNames, p)
	}
	// Both sources of dimension share the limit and the names: the key space
	// is bounded here, so an app cannot make every row unique by design.
	if n := len(b.Dimensions) + len(b.PageDimensions); n > MaxDimensions {
		return nil, fmt.Errorf("insights: dimensions and page_dimensions: %d, at most %d in all", n, MaxDimensions)
	}
	page := map[string]bool{}
	for name := range b.Dimensions {
		if !wordRule.MatchString(name) {
			return nil, errors.New("insights: dimensions: a name does not follow the word rule")
		}
		v.DimNames = append(v.DimNames, name)
	}
	for name := range b.PageDimensions {
		if !wordRule.MatchString(name) {
			return nil, errors.New("insights: page_dimensions: a name does not follow the word rule")
		}
		if _, dup := b.Dimensions[name]; dup {
			return nil, errors.New("insights: page_dimensions: a name is also an app dimension")
		}
		page[name] = true
		v.DimNames = append(v.DimNames, name)
	}
	sort.Strings(v.DimNames)
	for _, name := range v.DimNames {
		values := b.Dimensions[name]
		if page[name] {
			values = b.PageDimensions[name]
		}
		l, err := newList("dimension "+name, values, MaxDimensionValues)
		if err != nil {
			return nil, err
		}
		v.dimValues = append(v.dimValues, l.values)
		v.dimIndex = append(v.dimIndex, l.index)
		v.dimPage = append(v.dimPage, page[name])
	}
	if b.Events != nil {
		var err error
		if v.kinds, err = newList("events.kinds", b.Events.Kinds, MaxEventValues); err != nil {
			return nil, err
		}
		if v.actions, err = newList("events.actions", b.Events.Actions, MaxEventValues); err != nil {
			return nil, err
		}
		if v.outcomes, err = newList("events.outcomes", b.Events.Outcomes, MaxEventValues); err != nil {
			return nil, err
		}
		if v.regions, err = newList("events.regions", b.Events.Regions, MaxRegions); err != nil {
			return nil, err
		}
	}
	return v, nil
}

func splitPath(p string) []string {
	p = strings.Trim(p, "/")
	if p == "" {
		return nil
	}
	return strings.Split(p, "/")
}

// MatchRoute returns the index (from 1) of the first declared pattern the
// path matches, or 0 (other). The query and any trailing slash are ignored;
// matching is exact per segment, ":x" matching any one non-empty segment.
func (v *Vocab) MatchRoute(path string) uint8 {
	if i := strings.IndexAny(path, "?#"); i >= 0 {
		path = path[:i]
	}
	segs := splitPath(path)
	for i, r := range v.Routes {
		if len(r.segs) != len(segs) {
			continue
		}
		ok := true
		for j, s := range r.segs {
			if strings.HasPrefix(s, ":") {
				if segs[j] == "" {
					ok = false
					break
				}
				continue
			}
			if s != segs[j] {
				ok = false
				break
			}
		}
		if ok {
			return uint8(i + 1)
		}
	}
	return 0
}

// RouteName is the pattern at index i, or "other".
func (v *Vocab) RouteName(i uint8) string {
	if i == 0 || int(i) > len(v.routeNames) {
		return "other"
	}
	return v.routeNames[i-1]
}

// DimIndex returns the position of the named dimension, or -1.
func (v *Vocab) DimIndex(name string) int {
	for i, n := range v.DimNames {
		if n == name {
			return i
		}
	}
	return -1
}

// DimValue returns the value's index in dimension d (from 1), or 0 when it
// is not listed.
func (v *Vocab) DimValue(d int, value string) uint8 {
	if d < 0 || d >= len(v.dimIndex) {
		return 0
	}
	return v.dimIndex[d][value]
}

// DimValueName is the value at index i of dimension d, "none" for 0.
func (v *Vocab) DimValueName(d int, i uint8) string {
	if i == Unvouched && !v.IsPageDimension(d) {
		return "unvouched"
	}
	if d < 0 || d >= len(v.dimValues) || i == 0 || int(i) > len(v.dimValues[d]) {
		return "none"
	}
	return v.dimValues[d][i-1]
}

// Kind, Action and Outcome return a value's index in its event list, 0 when
// it is not listed.
func (v *Vocab) Kind(s string) uint8    { return v.kinds.lookup(s) }
func (v *Vocab) Action(s string) uint8  { return v.actions.lookup(s) }
func (v *Vocab) Outcome(s string) uint8 { return v.outcomes.lookup(s) }

// KindName, ActionName and OutcomeName are the values at index i.
func (v *Vocab) KindName(i uint8) string    { return v.kinds.name(i) }
func (v *Vocab) ActionName(i uint8) string  { return v.actions.name(i) }
func (v *Vocab) OutcomeName(i uint8) string { return v.outcomes.name(i) }

// ParseDimensionsHeader reads X-Privasys-Insights-Dimensions
// ("role=auditor; plan=team") into per-dimension indexes. A name not
// declared, a value not listed, a repeated name or a malformed pair makes
// the whole header void (ok false): the request is then counted without
// dimensions, never with a guess.
func (v *Vocab) ParseDimensionsHeader(h string) (dims [MaxDimensions]uint8, ok bool) {
	h = strings.TrimSpace(h)
	if h == "" {
		return dims, true
	}
	if len(h) > 512 {
		return dims, false
	}
	seen := [MaxDimensions]bool{}
	for _, part := range strings.Split(h, ";") {
		name, value, found := strings.Cut(strings.TrimSpace(part), "=")
		if !found {
			return [MaxDimensions]uint8{}, false
		}
		d := v.DimIndex(strings.TrimSpace(name))
		// A page dimension is the page's fact, never the app's to name.
		if d < 0 || seen[d] || v.dimPage[d] {
			return [MaxDimensions]uint8{}, false
		}
		i := v.DimValue(d, strings.TrimSpace(value))
		if i == 0 {
			return [MaxDimensions]uint8{}, false
		}
		seen[d] = true
		dims[d] = i
	}
	return dims, true
}

// reservedWords are the names the runtime gives to positions no list holds:
// none (absent), other (unlisted) and unvouched (a beacon's app dimension the
// app did not vouch for). No list may declare them.
var reservedWords = map[string]bool{"none": true, "other": true, "unvouched": true}

// Unvouched is the dimension index of a beacon's app dimension the app did
// not vouch for on that session (plan 4d): counted, never guessed.
const Unvouched uint8 = 255

// IsPageDimension says whether dimension d is a page dimension.
func (v *Vocab) IsPageDimension(d int) bool { return d >= 0 && d < len(v.dimPage) && v.dimPage[d] }

// noneOr reads a beacon field that may be "none" (index 0) or a listed value;
// anything else is not ok.
func noneOr(l list, s string) (uint8, bool) {
	if s == "none" {
		return 0, true
	}
	i := l.lookup(s)
	return i, i != 0
}
