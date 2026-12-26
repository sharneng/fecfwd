package main

// -peer-max N (issue #22): leave long loss runs out of the loss this end reports, so they don't
// raise the peer's parity.
//
// A run of consecutive lost shards can be repaired in full only if it splits over two blocks that
// each lose at most as many as they have parity. So a run longer than twice the peer's largest
// parity (its -f k:min:max) always breaks a block, whatever parity the peer picks. When such a run
// is a full queue or receive buffer, the parity it would bring adds to the overload.
//
// The report's three counters leave the run out together: the shards expected, the shards lost,
// and the data unrecovered in the blocks it touches. The wire format and the sender don't change.
// The stats line's counters stay complete.
//
// A run's shards are held back until a received shard ends it. Until then they are in no report.

import (
	"flag"
	"fmt"
)

var fPeerMax = flag.Int("peer-max", 0, "the peer's max parity (its -f k:min:max): leave loss runs longer than twice this, which no parity it can send repairs in full, out of the loss reports (0: report all loss)")

// longRuns is what the reports left out.
type longRuns struct{ runs, shards, data uint64 }

func (a *longRuns) add(b longRuns) {
	a.runs += b.runs
	a.shards += b.shards
	a.data += b.data
}

func (l longRuns) String() string {
	if *fPeerMax == 0 {
		return ""
	}
	return fmt.Sprintf(" | long-runs over %d unreported %d packets %d unrecovered %d", 2**fPeerMax, l.runs, l.shards, l.data)
}

// lossMark says what of an accounted block the reports left out, for shards that arrive later.
type lossMark struct {
	shards [4]uint64 // lost shards in an unreported run
	data   bool      // its unrecovered data
}

func (m *lossMark) has(i int) bool { return m.shards[i>>6]&(1<<(i&63)) != 0 }

// lossReport keeps the report's counters. Blocks come in sequence order, once each, as they are
// accounted.
type lossReport struct {
	limit int        // longer runs are left out (0: off, and nothing here is used)
	marks []lossMark // by ring slot

	expected, lost, unrecovered, late, lateData uint64 // as the decoder's, without the long runs
	out                                         longRuns

	// The open run. It reaches to the last shard accounted.
	open                  bool
	seq                   uint32 // where it starts: its first shard
	idx                   int
	n                     int // its shards in blocks partly seen
	gaps                  int // and its blocks never seen
	shards, data          uint64
	lateShards, lateSaved uint64 // of those, arrived since

	// The size of the last block seen: what a block never seen after it may have had.
	size, known, blind int
}

func newLossReport(peerMax int) lossReport {
	if peerMax <= 0 {
		return lossReport{}
	}
	return lossReport{limit: 2 * peerMax, marks: make([]lossMark, ringSize)}
}

// block takes an accounted block: n shards charged, got of them seen, and unrec data packets
// unrecovered.
func (l *lossReport) block(b *block, n, got, unrec int) {
	if l.limit == 0 {
		return
	}
	l.marks[b.seq%ringSize] = lossMark{}
	size := n // at least: up to the last shard seen
	if b.k > 0 {
		size = b.k + b.m
	}
	cut := false // an unreported run took shards of this block
	switch {
	case got == 0:
		l.start(b.seq, 0)
		l.gaps++
		l.shards += uint64(n)
	case got == n:
		l.end(b, 0, size)
		l.expected += uint64(n)
	default:
		for i := range n {
			if !b.has(i) {
				l.start(b.seq, i)
				l.n++
				l.shards++
				continue
			}
			if l.end(b, i, size) && i > 0 {
				cut = true
			}
			l.expected++
		}
	}
	// A block that a long run cut lost its data to it: the shards lost beside the run count,
	// the data unrecovered doesn't.
	switch {
	case cut:
		l.marks[b.seq%ringSize].data = true
		l.out.data += uint64(unrec)
	case l.open:
		l.data += uint64(unrec)
	default:
		l.unrecovered += uint64(unrec)
	}
	if got == 0 {
		return
	}
	if b.k > 0 {
		l.size, l.known, l.blind = size, size, 0
		return
	}
	// No parity seen. The run may have cut this block short, so it may be as large as the one
	// before. A second such block says the sender has changed its block size.
	if l.blind++; l.blind > 1 {
		l.known = 0
	}
	l.size = max(size, l.known)
}

func (l *lossReport) start(seq uint32, idx int) {
	if !l.open {
		l.open, l.seq, l.idx = true, seq, idx
	}
}

// end closes the open run, if any, at shard i of block b, the first one received after it. It
// returns whether the run was left out. size is b's.
//
// How large the blocks never seen were is a guess, so each counts as the smaller of the blocks
// seen before and after them. It is too much only if the sender went to smaller blocks and back
// within the run.
func (l *lossReport) end(b *block, i, size int) bool {
	if !l.open {
		return false
	}
	if l.n+l.gaps*min(l.size, size) <= l.limit {
		l.count()
		return false
	}
	l.out.runs++
	l.out.shards += l.shards
	l.out.data += l.data
	for s := l.seq; s != b.seq; s++ {
		m := &l.marks[s%ringSize]
		from := 0
		if s == l.seq {
			from = l.idx
		}
		m.mark(from, maxShards)
		m.data = true
	}
	from := 0
	if l.seq == b.seq {
		from = l.idx
	}
	l.marks[b.seq%ringSize].mark(from, i)
	l.clear()
	return true
}

func (m *lossMark) mark(from, to int) {
	for i := from; i < to; i++ {
		m.shards[i>>6] |= 1 << (i & 63)
	}
}

// count closes the open run as ordinary loss.
func (l *lossReport) count() {
	l.expected += l.shards
	l.lost += l.shards
	l.unrecovered += l.data
	l.late += l.lateShards
	l.lateData += l.lateSaved
	l.clear()
}

func (l *lossReport) clear() {
	l.open, l.n, l.gaps, l.shards, l.data, l.lateShards, l.lateSaved = false, 0, 0, 0, 0, 0, 0
}

// restart: a new sender. An open run has no block after it to size it by, so it counts.
func (l *lossReport) restart() {
	l.count()
	l.size, l.known, l.blind = 0, 0, 0
}

// arrived takes a shard that arrived after its block b was accounted and charged it as lost; data
// says that it was also charged as unrecovered. What no report has counted, none takes back.
func (l *lossReport) arrived(b *block, idx int, data bool) {
	if l.limit == 0 {
		return
	}
	m := &l.marks[b.seq%ringSize]
	after := int32(b.seq - l.seq)
	switch {
	case m.has(idx):
	case l.open && (after > 0 || after == 0 && idx >= l.idx):
		l.lateShards++
	default:
		l.late++
	}
	switch {
	case !data || m.data:
	case l.open && after >= 0:
		l.lateSaved++
	default:
		l.lateData++
	}
}
