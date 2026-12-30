package vaultkey

import (
	"bytes"
	"context"
	"encoding/hex"
	"errors"
	"strings"
	"testing"

	vault "github.com/Privasys/enclave-vaults-client/go/vault"
	"go.uber.org/zap"
)

// split is what n honest vaults return for a key split k of n.
func split(t *testing.T, key []byte, k, n int) []memberAnswer {
	t.Helper()
	shares, err := vault.ShamirSplit(key, k, n)
	if err != nil {
		t.Fatal(err)
	}
	out := make([]memberAnswer, n)
	for i, s := range shares {
		out[i] = memberAnswer{endpoint: string(rune('a' + i)), state: StateUnproven, generation: "g", share: s}
	}
	return out
}

func lost(a *memberAnswer, state string) { a.share, a.state = nil, state }

func alter(a *memberAnswer) {
	d := bytes.Clone(a.share.Data)
	d[len(d)-1] ^= 1
	a.share = &vault.Share{X: a.share.X, Data: d}
}

func states(as []memberAnswer) string {
	var out []string
	for _, a := range as {
		out = append(out, a.state)
	}
	return strings.Join(out, " ")
}

func TestCheckReadBack(t *testing.T) {
	other := bytes.Repeat([]byte{3}, dekSize)
	for _, tc := range []struct {
		name    string
		k, n    int
		change  func([]memberAnswer)
		every   bool
		ok      bool
		givenUp bool
		states  string
	}{
		{"all right", 2, 3, func([]memberAnswer) {}, true, true, false, "ok ok ok"},
		{"3 of 5", 3, 5, func([]memberAnswer) {}, true, true, false, "ok ok ok ok ok"},
		{"stored nothing", 2, 3, func(a []memberAnswer) { lost(&a[1], StateAbsent) }, true, false, true, "ok absent ok"},
		{"stored nothing, first creation", 2, 3, func(a []memberAnswer) { lost(&a[1], StateAbsent) }, false, true, false, "ok absent ok"},
		{"no answer", 2, 3, func(a []memberAnswer) { lost(&a[2], StateNoAnswer) }, true, false, false, "ok ok no_answer"},
		{"denied", 2, 3, func(a []memberAnswer) { lost(&a[0], StateDenied) }, true, false, false, "denied ok ok"},
		{"undecodable, first creation", 2, 3, func(a []memberAnswer) { lost(&a[0], StateUndecodable) }, false, false, true, "undecodable ok ok"},
		{"one left", 2, 3, func(a []memberAnswer) { lost(&a[0], StateNoAnswer); lost(&a[1], StateNoAnswer) }, false, false, false, "no_answer no_answer unproven"},
		{"first altered", 2, 3, func(a []memberAnswer) { alter(&a[0]) }, false, false, true, "wrong ok ok"},
		{"middle altered", 2, 3, func(a []memberAnswer) { alter(&a[1]) }, true, false, true, "ok wrong ok"},
		{"last altered", 3, 5, func(a []memberAnswer) { alter(&a[4]) }, true, false, true, "ok ok ok ok wrong"},
		{"repeated, not adjacent", 2, 4, func(a []memberAnswer) { a[3].share = a[0].share }, true, false, true, "ok ok ok repeated"},
		{"repeated, only two", 2, 2, func(a []memberAnswer) { a[1].share = a[0].share }, true, false, true, "unproven repeated"},
		{"another generation", 2, 4, func(a []memberAnswer) { a[2].generation = "h" }, true, false, true, "ok ok wrong ok"},
		{"another key", 2, 3, func(a []memberAnswer) { copy(a, split(t, other, 2, 3)) }, true, false, true, "wrong wrong wrong"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			a := split(t, material, tc.k, tc.n)
			tc.change(a)
			err := checkReadBack(zap.NewNop(), tc.k, "k/v2", material, a, tc.every)
			if (err == nil) != tc.ok || states(a) != tc.states {
				t.Fatalf("err %v, states %q", err, states(a))
			}
			var rb *ReadBackError
			if !tc.ok && (!errors.As(err, &rb) || rb.GivenUp != tc.givenUp) {
				t.Fatalf("err %+v, want given up %v", err, tc.givenUp)
			}
			if err != nil && strings.Contains(err.Error(), hex.EncodeToString(material)[:8]) {
				t.Fatal("the error holds key material")
			}
		})
	}
}

// Reading an existing key: more shares than the threshold prove each other;
// otherwise the volume decides, and without one nothing is guessed.
func TestChoose(t *testing.T) {
	opens := func(k string) error {
		if k != hex.EncodeToString(material) {
			return errors.New("wrong key")
		}
		return nil
	}
	never := func(string) error { return errors.New("no header") }
	for _, tc := range []struct {
		name   string
		k, n   int
		change func([]memberAnswer)
		test   func(string) error
		key    bool
		fails  bool
		states string
	}{
		{"all agree", 2, 3, func([]memberAnswer) {}, nil, true, false, "ok ok ok"},
		{"one wrong of four", 2, 4, func(a []memberAnswer) { alter(&a[1]) }, nil, true, false, "ok wrong ok ok"},
		{"one away", 2, 3, func(a []memberAnswer) { lost(&a[0], StateNoAnswer) }, nil, true, false, "no_answer unproven unproven"},
		{"one wrong of three, volume decides", 2, 3, func(a []memberAnswer) { alter(&a[0]) }, opens, true, false, "wrong ok ok"},
		{"one wrong of three, no volume", 2, 3, func(a []memberAnswer) { alter(&a[0]) }, nil, false, true, "unproven unproven unproven"},
		{"one wrong of three, volume opens with none", 2, 3, func(a []memberAnswer) { alter(&a[0]) }, never, false, true, "unproven unproven unproven"},
		{"too few", 2, 3, func(a []memberAnswer) { lost(&a[0], StateAbsent); lost(&a[1], StateAbsent) }, opens, false, false, "absent absent unproven"},
		{"a share given twice proves nothing", 2, 3, func(a []memberAnswer) { a[2].share = a[0].share }, nil, true, false, "unproven unproven repeated"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			a := split(t, material, tc.k, tc.n)
			tc.change(a)
			got, err := choose(a, tc.k, tc.test)
			if (got != nil) != tc.key || (err != nil) != tc.fails || states(a) != tc.states {
				t.Fatalf("got %v, err %v, states %q", got, err, states(a))
			}
			if got != nil && !bytes.Equal(got.key, material) {
				t.Fatal("wrong key")
			}
		})
	}
	// Two against two, on two generations: the volume decides.
	a := split(t, material, 2, 4)
	b := split(t, bytes.Repeat([]byte{5}, dekSize), 2, 4)
	for i := range 2 {
		a[i] = b[i]
		a[i].generation = "h"
	}
	if _, err := choose(a, 2, nil); err == nil {
		t.Fatal("two against two was guessed")
	}
	if got, err := choose(a, 2, opens); err != nil || !bytes.Equal(got.key, material) || states(a) != "wrong wrong ok ok" {
		t.Fatalf("err %v, states %q", err, states(a))
	}
}

// deafConn acknowledges a create and stores something else, or nothing.
type deafConn struct {
	fakeConn
	store func(m []byte) []byte
}

func (c deafConn) CreateKey(ctx context.Context, h string, m []byte, g string) (uint64, error) {
	n, err := c.fakeConn.CreateKey(ctx, h, m, g)
	c.keep(h, m)
	return n, err
}

func (c deafConn) CreateKeyRenewal(ctx context.Context, h string, m []byte, g string, r vault.Renewal) (uint64, error) {
	n, err := c.fakeConn.CreateKeyRenewal(ctx, h, m, g, r)
	c.keep(h, m)
	return n, err
}

func (c deafConn) keep(h string, m []byte) {
	if s := c.store(bytes.Clone(m)); s != nil {
		c.v.shares[h] = s
	} else {
		delete(c.v.shares, h)
	}
}

func deaf(t *testing.T, vs map[string]*fakeVault, which string, store func([]byte) []byte) {
	raceFleet(t, vs, func(ep string, fc fakeConn) vaultConn {
		if ep == which {
			return deafConn{fc, store}
		}
		return fc
	})
}

func nothing([]byte) []byte   { return nil }
func damaged(m []byte) []byte { m[len(m)-1] ^= 1; return m }
func three() map[string]*fakeVault {
	return map[string]*fakeVault{"a:1": source("m1"), "b:1": source("m2"), "c:1": source("m3")}
}

// A vault that acknowledges a create and keeps nothing, or keeps a damaged
// share: a renewal and a rotation fail, the old key is untouched, and the
// retry of the same handle fails the same way instead of passing.
func TestRenewalNeedsEveryVaultToReturnItsShare(t *testing.T) {
	for name, store := range map[string]func([]byte) []byte{"nothing": nothing, "damaged": damaged} {
		for _, rotate := range []bool{false, true} {
			vs := three()
			fleet(t, vs)
			seed(t, "k/v1", material, vs["a:1"], vs["b:1"], vs["c:1"])
			deaf(t, vs, "b:1", store)
			c := cfgOf("a:1", "b:1", "c:1")
			run := func() error {
				if rotate {
					_, _, _, err := Rotate(context.Background(), zap.NewNop(), c, c, "k/v1", "k/v2", "g", nil, nil)
					return err
				}
				_, _, _, err := Renew(context.Background(), zap.NewNop(), c, c, "k/v1", "k/v2", "g", material, nil, nil, false)
				return err
			}
			for try := range 2 {
				err := run()
				var rb *ReadBackError
				if err == nil {
					t.Fatalf("%s rotate=%v try %d: passed", name, rotate, try)
				}
				if try == 0 && (!errors.As(err, &rb) || !rb.GivenUp || rb.Handle != "k/v2") {
					t.Fatalf("%s rotate=%v: %v", name, rotate, err)
				}
			}
			if !noneDeleted(vs) {
				t.Fatal("the old generation was touched")
			}
			if err := RetirePredecessor(context.Background(), zap.NewNop(), c, c, "k/v1", "k/v2", nil, nil); !errors.Is(err, ErrNotRetired) || !noneDeleted(vs) {
				t.Fatalf("%s: retire: %v", name, err)
			}
		}
	}
}

// The source's policy is checked before the new key is read: a vault
// discards only a key nobody has read.
func TestReadBackComesAfterTheLastDiscard(t *testing.T) {
	vs := map[string]*fakeVault{"a": source("m1"), "b": source("m2"), "x": {member: "n1", billing: "b1"}, "y": {member: "n2", billing: "b1"}}
	fleet(t, vs)
	before := 0
	prev := dial
	dial = func(ctx context.Context, ep string, o vault.DialOptions) (vaultConn, error) {
		if _, made := vs["y"].created["k/v2"]; made && before == 0 {
			// Written everywhere: the owner's change lands now.
			before = vs["x"].exports
			vs["a"].versions["k/v1"], vs["b"].versions["k/v1"] = 8, 8
		}
		return prev(ctx, ep, o)
	}
	t.Cleanup(func() { dial = prev })
	_, _, _, err := Renew(context.Background(), zap.NewNop(), cfgOf("a", "b"), cfgOf("x", "y"), "k/v1", "k/v2", "g", material, nil, nil, false)
	if err == nil || !vs["x"].discarded["k/v2"] || !vs["y"].discarded["k/v2"] {
		t.Fatalf("not discarded: %v", err)
	}
	if vs["x"].exports != before {
		t.Fatal("the new key was read before its discard")
	}
}

// A first creation needs a threshold of the vaults, and no wrong share.
func TestFirstCreationIsReadBack(t *testing.T) {
	for _, tc := range []struct {
		store func([]byte) []byte
		ok    bool
	}{{nothing, true}, {damaged, false}} {
		vs := three()
		deaf(t, vs, "c:1", tc.store)
		key, _, _, err := ResolveOrProvision(context.Background(), zap.NewNop(), cfgOf("a:1", "b:1", "c:1"), "k/v9", "g", nil, nil)
		if (err == nil) != tc.ok || (key != "") != tc.ok {
			t.Fatalf("want ok %v: %v", tc.ok, err)
		}
	}
}

// Each read of an existing key reports every vault, also when it fails.
func TestOnReadReportsEveryVault(t *testing.T) {
	vs := three()
	fleet(t, vs)
	seed(t, "k/v1", material, vs["a:1"], vs["b:1"], vs["c:1"])
	delete(vs["c:1"].shares, "k/v1")
	c := cfgOf("a:1", "b:1", "c:1")
	var got Margin
	c.OnRead = func(m Margin, _ error) { got = m }
	if _, _, existed, err := ResolveOrProvision(context.Background(), zap.NewNop(), c, "k/v1", "", nil, nil); err != nil || !existed {
		t.Fatal(err)
	}
	if got.Gave != 2 || describe(got.Reads) != "a:1 unproven, b:1 unproven, c:1 absent" || got.Every() {
		t.Fatalf("margin %+v", got)
	}
	got.Confirm()
	if got.Reads[0].State != StateOK || got.Every() {
		t.Fatalf("confirmed margin %+v", got)
	}
}

// A generation is lost only on what the vaults answer now.
func TestGenerationLost(t *testing.T) {
	for _, tc := range []struct {
		name  string
		setup func(vs map[string]*fakeVault)
		want  string
	}{
		{"complete", func(map[string]*fakeVault) {}, ""},
		{"absent everywhere", func(vs map[string]*fakeVault) {
			for _, v := range vs {
				v.drop("k/v2")
			}
		}, ""},
		{"on some only", func(vs map[string]*fakeVault) { vs["b:1"].drop("k/v2") }, "a:1 unproven, b:1 absent, c:1 unproven"},
		{"deleted somewhere", func(vs map[string]*fakeVault) {
			vs["a:1"].tombstones, vs["a:1"].deleted = true, map[string]bool{"k/v2": true}
		}, "a:1 deleted, b:1 unproven, c:1 unproven"},
		{"a vault away", func(vs map[string]*fakeVault) { delete(vs, "c:1") }, ""},
		{"a vault away, another without it", func(vs map[string]*fakeVault) {
			delete(vs, "c:1")
			vs["b:1"].drop("k/v2")
		}, "a:1 unproven, b:1 absent, c:1 no_answer"},
		{"a wrong share", func(vs map[string]*fakeVault) {
			vs["b:1"].shares["k/v2"] = damaged(bytes.Clone(vs["b:1"].shares["k/v2"]))
		}, "a:1 ok, b:1 wrong, c:1 ok"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			vs := three()
			fleet(t, vs)
			seed(t, "k/v2", material, vs["a:1"], vs["b:1"], vs["c:1"])
			tc.setup(vs)
			got := GenerationLost(context.Background(), zap.NewNop(), cfgOf("a:1", "b:1", "c:1"), "k/v2", hex.EncodeToString(material), nil, nil)
			if describe(got) != tc.want {
				t.Fatalf("got %q, want %q", describe(got), tc.want)
			}
		})
	}
}

// A retry that finds a damaged generation reports it as lost, whichever share
// is wrong, and never takes the key the wrong share gives.
func TestARetryReportsADamagedGeneration(t *testing.T) {
	for _, which := range []string{"a:1", "b:1", "c:1"} {
		vs := three()
		fleet(t, vs)
		seed(t, "k/v2", material, vs["a:1"], vs["b:1"], vs["c:1"])
		damaged(vs[which].shares["k/v2"])
		c := cfgOf("a:1", "b:1", "c:1")
		_, _, _, err := Renew(context.Background(), zap.NewNop(), c, c, "k/v1", "k/v2", "g", material, nil, nil, false)
		var rb *ReadBackError
		if !errors.As(err, &rb) || !rb.GivenUp || !strings.Contains(describe(rb.Members), which+" wrong") {
			t.Fatalf("%s: %v", which, err)
		}
	}
}

// A first creation left one damaged share, and later one good vault is away:
// the two shares left give one key, a wrong one, and nothing shows it. Such a
// key must not count as proven, or a new volume would be formatted under it.
func TestTwoSharesOneWrongIsNotProven(t *testing.T) {
	vs := three()
	deaf(t, vs, "c:1", damaged)
	c := cfgOf("a:1", "b:1", "c:1")
	proven, read := true, false
	c.OnRead = func(m Margin, _ error) { proven, _ = m.Proven(); read = true }
	if _, _, _, err := ResolveOrProvision(context.Background(), zap.NewNop(), c, "k/v9", "g", nil, nil); err == nil {
		t.Fatal("the first creation passed its read-back")
	}
	delete(vs, "a:1")
	key, _, existed, err := ResolveOrProvision(context.Background(), zap.NewNop(), c, "k/v9", "g", nil, nil)
	if err != nil || key == "" || !existed {
		t.Fatalf("the scenario no longer happens: %v", err)
	}
	if !read || proven {
		t.Fatal("a wrong key was called proven")
	}
}

func TestProven(t *testing.T) {
	for _, tc := range []struct {
		states      string
		ok, byCount bool
	}{
		{"ok ok ok", true, true},
		{"ok ok absent", true, true},
		{"unproven unproven no_answer", false, false},
		{"unproven unproven wrong", false, false},
		{"unproven unproven", true, false},
		{"unproven repeated", false, false},
		{"absent absent", false, false},
	} {
		m := Margin{Threshold: 2}
		for _, s := range strings.Fields(tc.states) {
			m.Reads = append(m.Reads, MemberRead{State: s})
		}
		m.Members = len(m.Reads)
		if ok, n := m.Proven(); ok != tc.ok || n != tc.byCount {
			t.Errorf("%s: %v %v", tc.states, ok, n)
		}
	}
}

// A retry that finds the generation complete, but with the policy of before a
// change on the old one, gives it up: adopting it would undo the change.
func TestARetryNeverAdoptsAnOlderPolicy(t *testing.T) {
	for _, changed := range []bool{false, true} {
		vs := three()
		fleet(t, vs)
		seed(t, "k/v2", material, vs["a:1"], vs["b:1"], vs["c:1"])
		if changed {
			for _, v := range vs {
				v.policies["k/v1"] = []byte(strings.Replace(policy, `"kept":true`, `"kept":false`, 1))
			}
		}
		c := cfgOf("a:1", "b:1", "c:1")
		_, _, _, err := Renew(context.Background(), zap.NewNop(), c, c, "k/v1", "k/v2", "g", material, nil, nil, false)
		var rb *ReadBackError
		if changed != (err != nil) || (changed && (!errors.As(err, &rb) || !rb.GivenUp || rb.Members[0].State != StateOtherPolicy)) {
			t.Fatalf("changed %v: %v", changed, err)
		}
	}
}

// The same for a rotation: the new key an earlier attempt created is used only
// with the policy the old one has now.
func TestARetriedRotationNeverAdoptsAnOlderPolicy(t *testing.T) {
	for _, changed := range []bool{false, true} {
		vs := three()
		fleet(t, vs)
		seed(t, "k/v2", bytes.Repeat([]byte{4}, dekSize), vs["a:1"], vs["b:1"], vs["c:1"])
		if changed {
			for _, v := range vs {
				v.policies["k/v1"] = []byte(strings.Replace(policy, `"kept":true`, `"kept":false`, 1))
			}
		}
		c := cfgOf("a:1", "b:1", "c:1")
		key, _, existed, err := Rotate(context.Background(), zap.NewNop(), c, c, "k/v1", "k/v2", "g", nil, nil)
		if changed && (err == nil || key != "" || !strings.Contains(err.Error(), "no longer the current one")) {
			t.Fatalf("changed: %q, %v", key, err)
		}
		if !changed && (err != nil || !existed) {
			t.Fatalf("unchanged: %v", err)
		}
	}
}

// A narrowed renewal that finds its generation already created takes it with
// the policy this grant asks for, or the source's current one, and no other.
func TestARetriedNarrowingChecksThePolicyItFinds(t *testing.T) {
	asked := narrowPolicy(true, me, narrowDigest, narrowApp)
	for name, tc := range map[string]struct {
		found []byte
		ok    bool
	}{
		"the grant's":    {asked, true},
		"the source's":   {[]byte(policy), true},
		"an older grant": {narrowPolicy(true, me, bytes.Repeat([]byte{9}, 32), narrowApp), false},
	} {
		t.Run(name, func(t *testing.T) {
			withOwnMeasurement(t, me)
			vs := narrowFleet(t, canNarrow, canNarrow, canNarrow)
			seed(t, "k/v2", material, vs["x"], vs["y"], vs["z"])
			for _, ep := range targets {
				vs[ep].setPolicy("k/v2", tc.found)
			}
			_, _, res, err := Renew(context.Background(), zap.NewNop(), src, dst, "k/v1", "k/v2", grantWith(asked), material, narrowDigest, narrowApp, true)
			if (err == nil) != tc.ok || res.Narrowed {
				t.Fatalf("err %v, result %+v", err, res)
			}
		})
	}
}
