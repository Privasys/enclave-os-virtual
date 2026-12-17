package insights

import (
	"strings"
	"testing"
)

const beaconBlock = `{"vocabulary":4,"routes":["/","/records","/records/:id"],
	"dimensions":{"role":["clerk","auditor"]},
	"page_dimensions":{"view":["compact","continuous"],"band":["phone","laptop"]},
	"events":{"kinds":["view","back","activate"],"actions":["save"],"outcomes":["success"],"regions":["header","search","form"]},
	"beacon":true}`

func beaconVocab(t *testing.T) *Vocab {
	t.Helper()
	b, err := ParseBlock([]byte(beaconBlock))
	if err != nil {
		t.Fatal(err)
	}
	v, err := Compile(b)
	if err != nil {
		t.Fatal(err)
	}
	return v
}

// goodBeacon is PR #28's shape, as the reference adopter sends it.
func goodBeacon(role, view, signals string) string {
	return `{"vocabulary":4,"build":"1.0.0","journey":"0123456789abcdef0123456789abcdef","sequence":1,"dropped":0,` +
		`"reports":[{"screen":"/records/42","revision":1,"view":"` + view + `","role":"` + role + `","band":"laptop",` +
		`"sequence":1,"visibleSeconds":3,"activeSeconds":1,"signals":[` + signals + `]}]}`
}

const viewSignal = `{"kind":"view","from":"none","to":"none","action":"none","outcome":"success","bucket":0,"count":1}`

func TestDecodeBeaconIsStrict(t *testing.T) {
	if _, r := DecodeBeacon([]byte(goodBeacon("clerk", "compact", viewSignal))); r != "" {
		t.Fatalf("good batch refused: %s", r)
	}
	for name, c := range map[string]struct {
		raw  string
		want Refusal
	}{
		"unknown field":   {strings.Replace(goodBeacon("clerk", "compact", viewSignal), `"dropped":0`, `"dropped":0,"extra":1`, 1), RefusedMalformed},
		"trailing data":   {goodBeacon("clerk", "compact", viewSignal) + `{}`, RefusedMalformed},
		"not json":        {`{"vocabulary":`, RefusedMalformed},
		"no reports":      {`{"vocabulary":4,"build":"1","journey":"0123456789abcdef0123456789abcdef","sequence":1,"dropped":0,"reports":[]}`, RefusedMalformed},
		"bad journey":     {strings.Replace(goodBeacon("clerk", "compact", viewSignal), "0123456789abcdef0123456789abcdef", "XYZ", 1), RefusedMalformed},
		"bucket too high": {goodBeacon("clerk", "compact", strings.Replace(viewSignal, `"bucket":0`, `"bucket":6`, 1)), RefusedMalformed},
		"count zero":      {goodBeacon("clerk", "compact", strings.Replace(viewSignal, `"count":1`, `"count":0`, 1)), RefusedMalformed},
		"word rule":       {goodBeacon("clerk", "Compact", viewSignal), RefusedMalformed},
		"too large":       {`{"x":"` + strings.Repeat("a", MaxBeacon) + `"}`, RefusedTooLarge},
	} {
		if _, r := DecodeBeacon([]byte(c.raw)); r != c.want {
			t.Errorf("%s: %q, want %q", name, r, c.want)
		}
	}
}

func TestMapBeacon(t *testing.T) {
	v := beaconVocab(t)
	role := v.DimIndex("role")
	vouchedClerk := func(d int, value uint8) bool { return d == role && value == v.DimValue(role, "clerk") }
	signals := viewSignal + `,{"kind":"back","from":"header","to":"form","action":"save","outcome":"none","via":"/records","bucket":2,"count":3}` +
		`,{"kind":"activate","from":"search","to":"none","action":"none","outcome":"none","via":"/elsewhere","bucket":5,"count":1}`
	b, r := DecodeBeacon([]byte(goodBeacon("clerk", "compact", signals)))
	if r != "" {
		t.Fatal(r)
	}
	counts, r := v.MapBeacon(b, vouchedClerk)
	if r != "" || len(counts) != 4 {
		t.Fatalf("%q %d", r, len(counts))
	}
	seconds := counts[0]
	if seconds.Key.Kind != 0 || seconds.Counters.Visible != 3 || seconds.Counters.Active != 1 || seconds.Counters.Count != 1 {
		t.Fatalf("seconds row %+v", seconds)
	}
	for _, c := range counts {
		k := c.Key
		if k.Source != SourceBeacon || !k.SignedIn || v.RouteName(k.Route) != "/records/:id" {
			t.Fatalf("base %+v", k)
		}
		if v.DimValueName(role, k.Dims[role]) != "clerk" || v.DimValueName(v.DimIndex("view"), k.Dims[v.DimIndex("view")]) != "compact" ||
			v.DimValueName(v.DimIndex("band"), k.Dims[v.DimIndex("band")]) != "laptop" {
			t.Fatalf("dims %+v", k.Dims)
		}
	}
	back := counts[2].Key
	if v.KindName(back.Kind) != "back" || v.RegionName(back.From) != "header" || v.RegionName(back.To) != "form" ||
		v.ActionName(back.Action) != "save" || back.Outcome != 0 || v.ViaName(back.Via) != "/records" ||
		back.Latency != 2 || counts[2].Counters.Count != 3 {
		t.Fatalf("back %+v", counts[2])
	}
	if a := counts[3].Key; v.ViaName(a.Via) != "other" || a.To != 0 || a.Latency != 5 {
		t.Fatalf("activate %+v", a)
	}
	if v.ViaName(counts[1].Key.Via) != "none" {
		t.Fatal("a signal without via has one")
	}

	// A role the app did not vouch for on this session, or not listed, is
	// counted unvouched, never guessed.
	for _, role := range []string{"auditor", "case_worker"} {
		b, _ := DecodeBeacon([]byte(goodBeacon(role, "compact", viewSignal)))
		counts, r := v.MapBeacon(b, vouchedClerk)
		if r != "" || counts[0].Key.Dims[v.DimIndex("role")] != Unvouched || v.DimValueName(v.DimIndex("role"), Unvouched) != "unvouched" {
			t.Fatalf("%s: %q %+v", role, r, counts)
		}
	}

	// Anything else outside the lists refuses the whole batch.
	for name, raw := range map[string]string{
		"page dimension": goodBeacon("clerk", "wide", viewSignal),
		"kind":           goodBeacon("clerk", "compact", strings.Replace(viewSignal, `"kind":"view"`, `"kind":"scroll"`, 1)),
		"action":         goodBeacon("clerk", "compact", strings.Replace(viewSignal, `"action":"none"`, `"action":"delete"`, 1)),
		"region":         goodBeacon("clerk", "compact", strings.Replace(viewSignal, `"from":"none"`, `"from":"footer"`, 1)),
		"kind none":      goodBeacon("clerk", "compact", strings.Replace(viewSignal, `"kind":"view"`, `"kind":"none"`, 1)),
		"vocabulary":     strings.Replace(goodBeacon("clerk", "compact", viewSignal), `"vocabulary":4`, `"vocabulary":3`, 1),
	} {
		b, r := DecodeBeacon([]byte(raw))
		if r != "" {
			t.Fatalf("%s: decode %q", name, r)
		}
		if counts, r := v.MapBeacon(b, vouchedClerk); r != RefusedUnknownValue || counts != nil {
			t.Errorf("%s: %q %v", name, r, counts)
		}
	}
}

// The compiler bounds the key space and keeps the two sources apart.
func TestCompilePageDimensionsAndRegions(t *testing.T) {
	v := beaconVocab(t)
	if !v.IsPageDimension(v.DimIndex("view")) || v.IsPageDimension(v.DimIndex("role")) {
		t.Fatal("sources mixed up")
	}
	// The app's header can never name a page dimension.
	if _, ok := v.ParseDimensionsHeader("view=compact"); ok {
		t.Fatal("the app vouched for a page fact")
	}
	if d, ok := v.ParseDimensionsHeader("role=auditor"); !ok || d[v.DimIndex("role")] == 0 {
		t.Fatal("the app's own dimension refused")
	}
	regions := make([]string, MaxRegions)
	for i := range regions {
		regions[i] = "r" + itoa(i)
	}
	q := func(xs []string) string { return `["` + strings.Join(xs, `","`) + `"]` }
	for name, c := range map[string]struct {
		block string
		ok    bool
	}{
		"64 regions":         {`{"vocabulary":1,"events":{"kinds":["view"],"regions":` + q(regions) + `}}`, true},
		"65 regions":         {`{"vocabulary":1,"events":{"kinds":["view"],"regions":` + q(append(regions, "extra")) + `}}`, false},
		"five dimensions":    {`{"vocabulary":1,"dimensions":{"a":["x"],"b":["x"],"c":["x"]},"page_dimensions":{"d":["x"],"e":["x"]}}`, false},
		"four in all":        {`{"vocabulary":1,"dimensions":{"a":["x"],"b":["x"]},"page_dimensions":{"d":["x"],"e":["x"]}}`, true},
		"same name":          {`{"vocabulary":1,"dimensions":{"view":["x"]},"page_dimensions":{"view":["y"]}}`, false},
		"reserved none":      {`{"vocabulary":1,"events":{"kinds":["view"],"regions":["none"]}}`, false},
		"reserved other":     {`{"vocabulary":1,"dimensions":{"role":["other"]}}`, false},
		"reserved unvouched": {`{"vocabulary":1,"page_dimensions":{"band":["unvouched"]}}`, false},
	} {
		b, err := ParseBlock([]byte(c.block))
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if _, err := Compile(b); (err == nil) != c.ok {
			t.Errorf("%s: %v", name, err)
		}
	}
}

// A row keeps its regions and via, and a row with anything in the reserved
// bytes is malformed.
func TestRowCarriesRegionsAndVia(t *testing.T) {
	k := Key{Source: SourceBeacon, Route: 2, Kind: 1, From: 3, To: 1, Via: ViaOther, Vocab: 4}
	c := Counters{Count: 7, Senders: 5, Visible: 9, Active: 2}
	b := make([]byte, RowSize)
	encodeRow(b, k, c)
	gk, gc, err := decodeRow(b)
	if err != nil || gk != k || gc != c {
		t.Fatalf("%+v %+v %v", gk, gc, err)
	}
	for i := 17; i < 24; i++ {
		bad := append([]byte(nil), b...)
		bad[i] = 1
		if _, _, err := decodeRow(bad); err == nil {
			t.Fatalf("reserved byte %d accepted", i)
		}
	}
}
