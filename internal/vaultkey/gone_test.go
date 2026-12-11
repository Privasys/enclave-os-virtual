package vaultkey

import (
	"context"
	"errors"
	"strings"
	"testing"

	"go.uber.org/zap"
)

// goneFleet is a source group of n members s1..sn (one member id each, the
// key k/v1 on every one) and a target group t1, t2, all reachable. A test
// then removes or changes members.
func goneFleet(t *testing.T, n int) (map[string]*fakeVault, Config, Config) {
	t.Helper()
	vs := map[string]*fakeVault{}
	var src []string
	for i := 1; i <= n; i++ {
		ep := "s" + string(rune('0'+i)) + ":54304"
		vs[ep] = source("m" + string(rune('0'+i)))
		src = append(src, ep)
	}
	vs["t1:54306"] = &fakeVault{member: "n1", billing: "b1"}
	vs["t2:54306"] = &fakeVault{member: "n2", billing: "b1"}
	fleet(t, vs)
	return vs, cfgOf(src...), cfgOf("t1:54306", "t2:54306")
}

func renewGone(src, dst Config, gone ...string) error {
	src.Gone = gone
	_, _, _, err := Renew(context.Background(), zap.NewNop(), src, dst, "k/v1", "k/v2", "g", material, nil, nil, false)
	return err
}

func createdOnTarget(vs map[string]*fakeVault) int {
	return len(vs["t1:54306"].created) + len(vs["t2:54306"].created)
}

// 3 of 4 left, the gone member unreachable: the key moves, carried (never in
// place), and the policy comes from the members left.
func TestGoneUnreachableMemberMoves(t *testing.T) {
	vs, src, dst := goneFleet(t, 4)
	delete(vs, "s4:54304")
	fleet(t, vs)
	if err := renewGone(src, dst, "s4:54304"); err != nil {
		t.Fatal(err)
	}
	for _, ep := range []string{"t1:54306", "t2:54306"} {
		r := vs[ep].created["k/v2"]
		if r == nil || r.Predecessor != "k/v1" || string(r.Policy) != policy || r.PolicyVersion != 7 {
			t.Fatalf("%s: create = %+v; want the policy carried, naming k/v1 for the audit", ep, r)
		}
	}
	// A retry after a lost answer ends on the same handle and the same key.
	if err := renewGone(src, dst, "s4:54304"); err != nil {
		t.Fatalf("retry: %v", err)
	}
}

// A gone member that answers, attested, that it has no such key counts as
// having nothing.
func TestGoneMemberNotFoundMoves(t *testing.T) {
	vs, src, dst := goneFleet(t, 4)
	vs["s4:54304"] = &fakeVault{member: "m4", billing: "b1"}
	fleet(t, vs)
	if err := renewGone(src, dst, "s4:54304"); err != nil {
		t.Fatal(err)
	}
}

// Any other answer from a member named gone stops the move, and nothing is
// created: it holds the key, it has a tombstone, or it says anything else.
func TestGoneMemberThatAnswersStopsTheMove(t *testing.T) {
	cases := map[string]func(v *fakeVault){
		"holds the key": func(*fakeVault) {},
		"key deleted": func(v *fakeVault) {
			v.tombstones, v.deleted = true, map[string]bool{"k/v1": true}
		},
		"another answer": func(v *fakeVault) { v.keyInfoErr = errors.New("permission denied") },
	}
	for name, set := range cases {
		vs, src, dst := goneFleet(t, 4)
		set(vs["s4:54304"])
		if err := renewGone(src, dst, "s4:54304"); err == nil || !strings.Contains(err.Error(), "move is stopped") {
			t.Errorf("%s: err = %v", name, err)
		}
		if n := createdOnTarget(vs); n != 0 {
			t.Errorf("%s: %d keys created", name, n)
		}
	}
}

// The members left must be a majority of the group and reach its threshold
// (never below 2), counted as distinct endpoints and member ids.
func TestGoneCounts(t *testing.T) {
	// 2 of 3 left, threshold 2: moves.
	vs, src, dst := goneFleet(t, 3)
	delete(vs, "s3:54304")
	fleet(t, vs)
	if err := renewGone(src, dst, "s3:54304"); err != nil {
		t.Fatalf("2 of 3: %v", err)
	}

	// 2 of 4 left: not a majority.
	vs, src, dst = goneFleet(t, 4)
	if err := renewGone(src, dst, "s3:54304", "s4:54304"); err == nil || !strings.Contains(err.Error(), "majority") {
		t.Fatalf("2 of 4: %v", err)
	}
	if createdOnTarget(vs) != 0 {
		t.Fatal("2 of 4: created")
	}

	// 3 of 5 left is a majority, but the group's threshold is 4.
	vs, src, dst = goneFleet(t, 5)
	src.Threshold = 4
	delete(vs, "s4:54304")
	delete(vs, "s5:54304")
	fleet(t, vs)
	if err := renewGone(src, dst, "s4:54304", "s5:54304"); err == nil || !strings.Contains(err.Error(), "needs 4") {
		t.Fatalf("3 of 5 under threshold 4: %v", err)
	}

	// Threshold 1 is read as 2: one member left of two is refused (and is not
	// a majority either).
	vs, src, dst = goneFleet(t, 2)
	src.Threshold = 1
	if err := renewGone(src, dst, "s2:54304"); err == nil {
		t.Fatal("1 of 2 moved")
	}

	// Two endpoints left that are one member: refused (identify).
	vs, src, dst = goneFleet(t, 4)
	vs["s2:54304"].member = "m1"
	delete(vs, "s4:54304")
	fleet(t, vs)
	if err := renewGone(src, dst, "s4:54304"); err == nil {
		t.Fatal("two endpoints of one member were counted twice")
	}
}

// Unknown, repeated (in any spelling) and empty entries are refused.
func TestGoneEntriesAreChecked(t *testing.T) {
	for _, gone := range [][]string{
		{"elsewhere:54304"},
		{"s4:54304", "s4:54304"},
		{"s4:54304", "S4:054304"},
		{""},
		{" "},
		{"s4"},
	} {
		vs, src, dst := goneFleet(t, 4)
		if err := renewGone(src, dst, gone...); err == nil {
			t.Errorf("%q accepted", gone)
		}
		if createdOnTarget(vs) != 0 {
			t.Errorf("%q: created", gone)
		}
	}
	// The group itself may not name one endpoint twice.
	_, src, dst := goneFleet(t, 4)
	src.Endpoints = append(src.Endpoints, "S1:54304")
	if err := renewGone(src, dst, "s4:54304"); err == nil {
		t.Error("a group naming an endpoint twice was accepted")
	}
}

// A move only: the target shares no endpoint (a gone one included) and no
// member id with the source group.
func TestGoneTargetMustBeAnotherGroup(t *testing.T) {
	vs, src, _ := goneFleet(t, 4)
	if err := renewGone(src, cfgOf("t1:54306", "S4:54304"), "s4:54304"); err == nil || !strings.Contains(err.Error(), "another group") {
		t.Fatalf("target with a gone endpoint: %v", err)
	}
	if err := renewGone(src, src, "s4:54304"); err == nil {
		t.Fatal("in place with members gone")
	}
	vs["t2:54306"].member = "m2"
	if err := renewGone(src, cfgOf("t1:54306", "t2:54306"), "s4:54304"); err == nil || !strings.Contains(err.Error(), "another group") {
		t.Fatalf("target sharing a member id: %v", err)
	}
}

// The old generation is never retired after a move off a group with members
// gone.
func TestGoneIsNeverRetired(t *testing.T) {
	vs, src, dst := goneFleet(t, 4)
	src.Gone = []string{"s4:54304"}
	err := RetirePredecessor(context.Background(), zap.NewNop(), src, dst, "k/v1", "k/v2", nil, nil)
	if !errors.Is(err, ErrNotRetired) || !noneDeleted(vs) {
		t.Fatalf("err = %v", err)
	}
}
