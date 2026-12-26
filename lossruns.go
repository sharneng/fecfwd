package main

// Loss runs (issue #22): how many consecutive shards the wire loses at a time, in send order.
// On the links measured so far, line loss came in short runs and an overflowing receive buffer
// lost long ones. Counting only: nothing here changes the reports or the parity.

import (
	"fmt"
	"math/bits"
	"strings"
)

const runBuckets = 11 // by powers of two: 1, 2-3, 4-7 … 512-1023, 1024+

// lossRuns counts the finished runs and their shards by run length.
type lossRuns struct {
	runs, shards [runBuckets]uint64
	longest      uint64
	unsure       uint64 // extra shards an older block's parity suggests for these runs (see runTracker)
}

func (r *lossRuns) record(n int) {
	if n <= 0 {
		return
	}
	i := min(bits.Len(uint(n)), runBuckets) - 1
	r.runs[i]++
	r.shards[i] += uint64(n)
	r.longest = max(r.longest, uint64(n))
}

func (r *lossRuns) add(o lossRuns) {
	for i := range r.runs {
		r.runs[i] += o.runs[i]
		r.shards[i] += o.shards[i]
	}
	r.longest = max(r.longest, o.longest)
	r.unsure += o.unsure
}

// String is the stats line's part: length:runs/shards for each length class seen, finished runs
// only.
func (r lossRuns) String() string {
	var s strings.Builder
	fmt.Fprintf(&s, " | loss-runs longest %d unsure %d", r.longest, r.unsure)
	for i, n := range r.runs {
		if n == 0 {
			continue
		}
		lo := 1 << i
		switch {
		case i == 0:
			fmt.Fprintf(&s, " 1:%d/%d", n, r.shards[i])
		case i == runBuckets-1:
			fmt.Fprintf(&s, " %d+:%d/%d", lo, n, r.shards[i])
		default:
			fmt.Fprintf(&s, " %d-%d:%d/%d", lo, 2*lo-1, n, r.shards[i])
		}
	}
	return s.String()
}

// runTracker follows the current run across blocks. Blocks come in sequence order, once each, as
// they are accounted, and a block's shards are sent in index order.
//
// Lengths are estimates. A block never seen counts as account sizes it, like the block before it:
//   - Too large if the sender went to smaller blocks inside the gap: two single packets lost
//     right after a 20:25 block count as 90. Nothing shows this.
//   - Too small if the run cut the block before it short and its parity is unknown (all lost, or
//     it came after the block's repair was given up): then its size is only the part seen. The
//     extra that an older block's parity suggests is counted as unsure, not added to the run, as
//     the sender may have changed its block size since. Unsure 0 doesn't make a length exact.
//
// Shards after the last one seen in a block without known parity aren't counted at all. A shard
// that arrives after its block was accounted stays counted as lost here.
type runTracker struct {
	cur, curUnsure int // the current run's shards so far
	known          int // k+m of the last block whose parity told us (0: none, or out of date)
	blind          int // blocks seen since then without parity
	lossRuns
}

// end finishes the current run: at a shard received, and when the decoder's stream ends (a
// sender restart, or an idle session closed).
func (t *runTracker) end() {
	t.record(t.cur)
	t.unsure += uint64(t.curUnsure)
	t.cur, t.curUnsure = 0, 0
}

// reset ends the run and forgets the sender's block size.
func (t *runTracker) reset() {
	t.end()
	t.known, t.blind = 0, 0
}

// block takes an accounted block: n shards charged, got of them seen.
func (t *runTracker) block(b *block, n, got int) {
	switch {
	case b.k > 0:
		t.known, t.blind = b.k+b.m, 0
	case got > 0:
		// One block may have been cut short by a run. Two in a row say the size is out of date.
		if t.blind++; t.blind > 1 {
			t.known = 0
		}
	}
	switch {
	case got == 0:
		t.cur += n
		t.curUnsure += max(t.known-n, 0)
	case got == n:
		t.end()
	default:
		for i := range n {
			if b.has(i) {
				t.end()
			} else {
				t.cur++
			}
		}
	}
}
