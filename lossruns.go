package main

// Loss runs (issue #22): how many consecutive shards the wire loses at a time, in send order.
// Line loss comes in short runs; a receive buffer that overflows loses long ones, which no
// parity setting repairs. Counting only: nothing here changes the reports or the parity.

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
}

// String is the stats line's part: length:runs/shards for each length class seen.
func (r lossRuns) String() string {
	var s strings.Builder
	fmt.Fprintf(&s, " | loss-runs longest %d", r.longest)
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
// Lengths are estimates where the receiver can't know better. A block never seen counts as
// large as the last block of known size (account's own guess can be far too small: the part of a
// block seen before a run). In a block whose parity was all lost, shards after the last one seen
// aren't counted. A shard that arrives after its block was accounted stays counted as lost here.
type runTracker struct {
	cur   int // the current run's shards so far
	known int // k+m of the last block whose parity told us (0: none yet)
	lossRuns
}

func (t *runTracker) end() {
	t.record(t.cur)
	t.cur = 0
}

// block takes an accounted block: n shards charged, got of them seen.
func (t *runTracker) block(b *block, n, got int) {
	if b.k > 0 {
		t.known = b.k + b.m
	}
	switch {
	case got == 0:
		t.cur += max(n, t.known)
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
