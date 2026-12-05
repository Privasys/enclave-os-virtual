package network

import "testing"

func TestSourceFilterProblem(t *testing.T) {
	for _, c := range []struct {
		name                       string
		accAll, accBr, rpAll, rpBr int
		bad                        bool
	}{
		{"defaults after setup", 0, 0, 0, 1, false},
		{"strict everywhere", 0, 0, 1, 1, false},
		{"loose all is enough", 0, 0, 2, 0, false},
		{"accept_local on all", 1, 0, 1, 1, true},
		{"accept_local on the bridge", 0, 1, 1, 1, true},
		{"rp_filter off", 0, 0, 0, 0, true},
		{"unreadable accept_local", -1, 0, 1, 1, true},
		{"unreadable rp_filter", 0, 0, -1, -1, true},
	} {
		if got := sourceFilterProblem(c.accAll, c.accBr, c.rpAll, c.rpBr) != ""; got != c.bad {
			t.Errorf("%s: problem = %v, want %v", c.name, got, c.bad)
		}
	}
}
