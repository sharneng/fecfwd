package main

import (
	"net/netip"
	"strings"
	"sync"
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
		name         string
		from, to     int // positions lost, to excluded
		want, unsure int
	}{
		{"none", 0, 0, 0, 0},
		{"one", at(10, 3), at(10, 4), 1, 0},
		{"across a boundary", at(10, 29), at(11, 1), 2, 0},
		{"tail with a parity seen, a block, a head", at(30, 22), at(32, 5), 8 + 30 + 5, 0},
		{"ten whole blocks", at(40, 0), at(50, 0), 300, 0},
		// All of the first block's parity is lost: its unseen tail (20 shards) isn't counted, and
		// the missing blocks after it count as the 10 shards seen of it, the rest as unsure.
		{"from the data part", at(20, 10), at(24, 5), 3*10 + 5, 3 * 20},
	} {
		r, c := lossRunsOf(t, func(b, i int) bool { p := at(b, i); return p >= tc.from && p < tc.to })
		var w lossRuns
		w.record(tc.want)
		w.unsure = uint64(tc.unsure)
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

// The sender changes from 20:25 blocks to single packets without parity. The old size must not
// turn a short loss into a long run; it is only reported as unsure until a second such block.
func TestLossRunsGeometryChange(t *testing.T) {
	for _, tc := range []struct{ singles, unsure int }{{1, 2 * 44}, {2, 0}, {50, 0}} {
		d := newDecoder(&pool{})
		seq := uint32(100)
		for range 3 { // full blocks, all received
			for i := range 20 {
				feed(t, d, data(seq, i, 10))
			}
			for i := range 25 {
				feed(t, d, parity(seq, 20+i, 20, 25, 12))
			}
			seq++
		}
		for range tc.singles {
			feed(t, d, data(seq, 0, 10))
			seq++
		}
		seq += 2 // lost
		for range holdBlocks + 2 {
			feed(t, d, data(seq, 0, 10))
			seq++
		}
		var w lossRuns
		w.record(2)
		w.unsure = uint64(tc.unsure)
		if r := d.counts().runs; r != w {
			t.Errorf("%d single blocks: %v, want %v", tc.singles, r, w)
		}
	}
}

// A sender restart ends the run: losses before and after it aren't joined.
func TestLossRunsRestart(t *testing.T) {
	d := newDecoder(&pool{})
	d.runs.block(&block{k: 20, m: 10}, 30, 0)
	d.restart()
	if d.runs.cur != 0 || d.runs.known != 0 || d.runs.longest != 30 {
		t.Fatalf("after restart: %+v", d.runs)
	}
}

// An idle session's last run is still open when it is reaped: the closed totals must have it.
func TestLossRunsReaped(t *testing.T) {
	s := &session{local: newSock(udp(t)), d: newDecoder(&pool{}), stop: make(chan struct{}), done: make(chan struct{})}
	table := newSessionTable(1, 1, defaultSessionRate, defaultSessionBurst)
	table.add(netip.MustParseAddrPort("192.0.2.1:1001"), s)
	feed(t, s.d, data(1, 0, 10))
	feed(t, s.d, data(holdBlocks+6, 0, 10)) // blocks 2 to 6 are accounted as lost, 7 on not yet
	if s.d.runs.cur != 5 || s.d.counts().runs.longest != 0 {
		t.Fatalf("before: open run %d, %v", s.d.runs.cur, s.d.counts().runs)
	}
	var mu sync.Mutex
	reapIdle(&mu, table, unixNow()+1<<40)
	var w lossRuns
	w.record(5)
	if table.closed.runs != w {
		t.Fatalf("closed totals %v, want %v", table.closed.runs, w)
	}
}

func TestLossRunsLine(t *testing.T) {
	var a, b lossRuns
	for _, n := range []int{0, 1, 1, 3, 63, 64} {
		a.record(n)
	}
	b.record(5000)
	b.unsure = 3
	a.unsure = 4
	b.add(a)
	want := " | loss-runs longest 5000 unsure 7 1:2/2 2-3:1/3 32-63:1/63 64-127:1/64 1024+:1/5000"
	if s := b.String(); s != want {
		t.Fatalf("%q, want %q", s, want)
	}
	if s := (lossRuns{}).String(); !strings.HasSuffix(s, "longest 0 unsure 0") {
		t.Fatalf("%q", s)
	}
}
