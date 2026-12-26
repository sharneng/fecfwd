package main

import (
	"strings"
	"testing"
)

// lossRunsOf runs 150 blocks of 20:10 and returns the runs the decoder counted. drop gets the
// block's number from 0 and the shard's index.
func lossRunsOf(t *testing.T, drop func(blk, idx int) bool) (lossRuns, dcount) {
	t.Helper()
	var first uint32
	started := false
	_, _, d := run(t, 20, 10, 3000, func(int) int { return 100 }, func(seq uint32, idx int) bool {
		if !started {
			first, started = seq, true
		}
		return drop(int(seq-first), idx)
	})
	c := d.counts()
	return c.runs, c
}

func TestLossRuns(t *testing.T) {
	at := func(b, i int) int { return b*30 + i } // send position
	for _, tc := range []struct {
		name     string
		from, to int // positions lost, to excluded
		want     int
	}{
		{"none", 0, 0, 0},
		{"one", at(10, 3), at(10, 4), 1},
		{"across a boundary", at(10, 29), at(11, 1), 2},
		{"tail with a parity seen, a block, a head", at(30, 22), at(32, 5), 8 + 30 + 5},
		{"ten whole blocks", at(40, 0), at(50, 0), 300},
		// All of the first block's parity is lost: its unseen tail (20 shards) isn't counted, but
		// the missing blocks after it still count at full size.
		{"from the data part", at(20, 10), at(24, 5), 3*30 + 5},
	} {
		r, c := lossRunsOf(t, func(b, i int) bool { p := at(b, i); return p >= tc.from && p < tc.to })
		var w lossRuns
		w.record(tc.want)
		if r != w {
			t.Errorf("%s: %v, want %v", tc.name, r, w)
		}
		if c.lost > uint64(tc.to-tc.from) {
			t.Errorf("%s: lost %d of %d", tc.name, c.lost, tc.to-tc.from)
		}
	}
	// Separate losses stay separate runs.
	r, c := lossRunsOf(t, func(b, i int) bool { return b < 50 && i%10 == 4 })
	if r.runs[0] != 150 || r.shards[0] != 150 || r.longest != 1 || c.lost != 150 {
		t.Errorf("every tenth: %v, lost %d", r, c.lost)
	}
}

// A sender restart ends the run: losses before and after it aren't joined.
func TestLossRunsRestart(t *testing.T) {
	var k runTracker
	k.block(&block{k: 20, m: 10}, 30, 0)
	d := &decoder{runs: k, p: &pool{}}
	d.restart()
	if d.runs.cur != 0 || d.runs.known != 0 || d.runs.longest != 30 {
		t.Fatalf("after restart: %+v", d.runs)
	}
}

func TestLossRunsLine(t *testing.T) {
	var a, b lossRuns
	for _, n := range []int{0, 1, 1, 3, 63, 64} {
		a.record(n)
	}
	b.record(5000)
	b.add(a)
	want := " | loss-runs longest 5000 1:2/2 2-3:1/3 32-63:1/63 64-127:1/64 1024+:1/5000"
	if s := b.String(); s != want {
		t.Fatalf("%q, want %q", s, want)
	}
	if s := (lossRuns{}).String(); !strings.HasSuffix(s, "longest 0") {
		t.Fatalf("%q", s)
	}
}
