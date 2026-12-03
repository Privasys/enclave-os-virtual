// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0.

package sessionrelay

import (
	"math"
	"time"
)

// Requests in flight together arrive in any order, so a session accepts each
// counter once, in any order, within a window: at most windowSize-1 below the
// highest one accepted, and not for longer than one to two windowSteps after a
// higher one overtook it. A gateway that holds a request back can deliver it
// late within those limits, and never twice.
const (
	windowSize = 1024
	windowStep = 5 * time.Minute
)

// counterWindow records which counters a session accepted. The zero value is
// a window that accepted none. Guarded by Manager.mu.
type counterWindow struct {
	next uint64 // one above the highest counter accepted
	// floor is the lowest counter still good. Every windowStep it becomes
	// mark, which is next as it was one step before.
	floor, mark uint64
	stepped     time.Time
	seen        [windowSize / 64]uint64 // one bit per counter in [next-windowSize, next)
}

type counterVerdict int

const (
	counterNew   counterVerdict = iota // accepted now, and recorded
	counterSeen                        // accepted before
	counterStale                       // out of the window: accepted before or not, unknown
)

// take accepts ctr unless it was accepted before or is out of the window.
func (w *counterWindow) take(ctr uint64, now time.Time) counterVerdict {
	w.step(now)
	if ctr == math.MaxUint64 { // next would wrap to 0
		return counterStale
	}
	if ctr >= w.next {
		if ctr-w.next >= windowSize {
			w.seen = [windowSize / 64]uint64{}
		} else {
			for c := w.next; c <= ctr; c++ {
				w.seen[c%windowSize/64] &^= 1 << (c % 64)
			}
		}
		w.next = ctr + 1
	} else if w.next-ctr > windowSize {
		return counterStale
	}
	word, bit := &w.seen[ctr%windowSize/64], uint64(1)<<(ctr%64)
	if *word&bit != 0 {
		return counterSeen
	}
	if ctr < w.floor {
		return counterStale
	}
	*word |= bit
	return counterNew
}

// step raises the floor for the time that passed. Nothing was accepted since
// the last call, so after two steps floor and mark no longer change.
func (w *counterWindow) step(now time.Time) {
	if w.stepped.IsZero() {
		w.stepped = now
		return
	}
	steps := now.Sub(w.stepped) / windowStep
	if steps <= 0 {
		return
	}
	for range min(steps, 2) {
		w.floor, w.mark = w.mark, w.next
	}
	w.stepped = w.stepped.Add(steps * windowStep)
}
