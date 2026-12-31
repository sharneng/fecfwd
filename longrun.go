package main

// Long loss runs (issues #22, #93): the loss this end reports leaves them out, so that they don't
// raise the peer's parity.
//
// A run of consecutive lost shards can be repaired in full only if it splits over two blocks that
// each lose at most as many as they have parity. So a run longer than twice the peer's largest
// parity (its fec k:min:max) always breaks a block, whatever parity the peer picks. When such a run
// is a full queue or receive buffer, the parity it would bring adds to the overload.
//
// The report's three counters leave the run out together: the shards expected, the shards lost,
// and the data unrecovered because of it. A block it cuts may have lost other shards too. Those
// count, and their unrecovered data does if they alone would have broken the block. The wire
// format and the sender don't change. The stats line's counters stay complete.
//
// The peer's largest parity comes from its own reports (peerlink.go). A run goes by what was known
// when it began. While it isn't known, nothing is left out and nothing held back. The counters are
// one set all the time, so what is reported never jumps when that changes.
//
// A run's shards are held back until a received shard ends it. Until then they are in no report.
//
// The class report (classes.go) leaves out every block that such a run cuts, whole: what was lost
// in the rest of it says little about blocks that nothing cut. The blocks of an open run wait.

import "fmt"

// longRuns is what the reports left out.
type longRuns struct{ runs, shards, data uint64 }

func (a *longRuns) add(b longRuns) {
	a.runs += b.runs
	a.shards += b.shards
	a.data += b.data
}

func (l longRuns) String() string {
	return fmt.Sprintf(" | long-runs unreported %d packets %d unrecovered %d", l.runs, l.shards, l.data)
}

// lossMark says what of an accounted block the reports left out, for shards that arrive later.
type lossMark struct {
	shards [4]uint64 // lost shards in an unreported run
	data   bool      // the unrecovered data of its other shards
}

func (m *lossMark) has(i int) bool { return m.shards[i>>6]&(1<<(i&63)) != 0 }

// lossReport keeps the report's counters. Blocks come in sequence order, once each, as they are
// accounted.
type lossReport struct {
	limit int        // of runs that begin now: longer ones are left out (0: none is)
	marks []lossMark // by ring slot

	expected, lost, unrecovered, late, lateData uint64 // as the decoder's, without the long runs
	out                                         longRuns

	// The open run. It reaches to the last shard accounted. Without a limit it is only a note that
	// a run goes on: its shards are counted at once, and shards, late1, data, short and long stay 0.
	open   bool
	max    int    // the limit it began with
	seq    uint32 // where it starts: its first shard
	idx    int
	n      int // its shards in blocks partly seen
	gaps   int // and its blocks never seen
	shards uint64
	late1  uint64 // of those, arrived since
	data   uint64 // unrecovered data of its blocks
	// What of that data counts, and what arrived since, by how the run ends; and whether the
	// data beside it in its first block does.
	short, long openData

	size int // of the last block seen, as far as it showed
}

type openData struct {
	data, late uint64
	beside     bool
}

func newLossReport(peerMax int) lossReport {
	return lossReport{limit: 2 * peerMax, marks: make([]lossMark, ringSize)}
}

// held says that there is an open run whose shards wait for its end.
func (l *lossReport) held() bool { return l.open && l.max > 0 }

// What became of the run open before a block.
type runEnd byte

const (
	runCounted runEnd = iota // it ended and counts, or none was open
	runLeftOut               // it ended and is left out
	runOpen                  // it goes on
)

// cut says that an unreported run took shards of accounted block b.
func (l *lossReport) cut(b *block) bool {
	return l.marks[b.seq%ringSize].shards != [4]uint64{}
}

// holds says that accounted block b waits for the open run to end.
func (l *lossReport) holds(b *block) bool { return l.held() && int32(b.seq-l.seq) >= 0 }

// block takes an accounted block: n shards charged, got of them seen, and k data packets. It
// returns what became of the run open before it.
func (l *lossReport) block(b *block, n, got, k int) (before runEnd) {
	mark := &l.marks[b.seq%ringSize]
	*mark = lossMark{}
	size := n // at least: up to the last shard seen
	if b.k > 0 {
		size = b.k + b.m
	}
	if got == 0 {
		if !l.open {
			l.start(b.seq, 0)
			l.short.beside = l.max > 0
		}
		if !l.held() {
			l.expected += uint64(n)
			l.lost += uint64(n)
			l.unrecovered += uint64(k)
			return runCounted
		}
		l.gaps++
		l.shards += uint64(n)
		l.data += uint64(k)
		l.short.data += uint64(k)
		return runOpen
	}
	// Lost shards of b, and those of them that are unrecovered data: beside long runs, and in the
	// run open at its end. In cut, the data that long runs took.
	var beside, tail, besideData, tailData, cutData int
	cut := false
	for i := range n {
		lost := i < k && !b.delivered(i)
		if !b.has(i) {
			l.start(b.seq, i)
			tail++
			if lost {
				tailData++
			}
			continue
		}
		if l.open {
			l.n += tail
			l.shards += uint64(tail)
			first := l.seq != b.seq
			if l.end(b, i, size) {
				if first {
					before = runLeftOut
				}
				cut = cut || tail > 0
				cutData += tailData
			} else {
				beside += tail
				besideData += tailData
			}
			tail, tailData = 0, 0
		}
		l.expected++
		if lost {
			besideData++
		}
	}
	l.size = size
	// Would the block have broken without its long runs? Not known without its parity: yes.
	breaks := func(lost int) bool { return !cut || b.k == 0 || lost > b.m }
	all := uint64(besideData + tailData)
	if !l.held() {
		l.expected += uint64(tail) // of a run without a limit
		l.lost += uint64(tail)
		beside += tail
		if !breaks(beside) {
			mark.data = true
			l.out.data += all
			all = 0
		}
		l.unrecovered += all
		l.out.data += uint64(cutData)
		return before
	}
	l.n += tail
	l.shards += uint64(tail)
	l.out.data += uint64(cutData)
	l.data += all
	if l.short.beside = breaks(beside + tail); l.short.beside {
		l.short.data = all
	}
	cut = true // if the run is long
	if l.long.beside = breaks(beside); l.long.beside {
		l.long.data = uint64(besideData)
	}
	return before
}

func (l *lossReport) start(seq uint32, idx int) {
	if !l.open {
		l.open, l.max, l.seq, l.idx = true, l.limit, seq, idx
	}
}

// end closes the open run, if any, at shard i of block b, the first one received after it. It
// returns whether the run was left out. size is b's.
//
// How large the blocks never seen were is a guess, so each counts as the smaller of the blocks
// seen before and after them, and a block without parity only as large as it showed. That is too
// much only if the sender went to smaller blocks and back within the run.
func (l *lossReport) end(b *block, i, size int) bool {
	if l.max == 0 || l.n+l.gaps*min(l.size, size) <= l.max {
		l.count()
		return false
	}
	l.out.runs++
	l.out.shards += l.shards
	for s := l.seq; s != b.seq; s++ {
		from := 0
		if s == l.seq {
			from = l.idx
		}
		l.marks[s%ringSize].mark(from, maxShards)
	}
	from := 0
	if l.seq == b.seq {
		from = l.idx
	}
	l.marks[b.seq%ringSize].mark(from, i)
	l.settle(l.long)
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
	l.late += l.late1
	l.settle(l.short)
}

// settle closes the open run; d is its data that counts.
func (l *lossReport) settle(d openData) {
	if l.open && l.data > 0 {
		l.marks[l.seq%ringSize].data = !d.beside
	}
	l.unrecovered += d.data
	l.lateData += d.late
	l.out.data += l.data - d.data
	l.open, l.n, l.gaps, l.shards, l.late1, l.data = false, 0, 0, 0, 0, 0
	l.short, l.long = openData{}, openData{}
}

// restart: a new sender. An open run has no block after it to size it by, so it counts.
func (l *lossReport) restart() {
	l.count()
	l.size = 0
}

// arrived takes a shard that arrived after its block b was accounted and charged it as lost; data
// says that it was also charged as unrecovered. What no report has counted, none takes back.
func (l *lossReport) arrived(b *block, idx int, data bool) {
	m := &l.marks[b.seq%ringSize]
	after := int32(b.seq - l.seq)
	switch {
	case m.has(idx): // in a run left out
	case !l.held() || after < 0:
		l.late++
		if data && !m.data {
			l.lateData++
		}
	case after > 0 || idx >= l.idx: // in the open run
		l.late1++
		if data && (after > 0 || l.short.beside) {
			l.short.late++
		}
	default: // beside it, in its first block
		l.late++
		if data && l.short.beside {
			l.short.late++
		}
		if data && l.long.beside {
			l.long.late++
		}
	}
}
