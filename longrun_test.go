package main

import (
	"encoding/binary"
	"math"
	"math/rand/v2"
	"slices"
	"strings"
	"testing"
	"time"

	fm "github.com/sharneng/fecfwd/internal/fecmodel"
	tf "github.com/sharneng/fecfwd/internal/tracefmt"
)

// checkLossReport: what the reports carry, what they left out and the open run add up to the
// decoder's own counters.
func checkLossReport(t *testing.T, d *decoder) {
	t.Helper()
	checkClassCount(t, d)
	l := &d.rep
	if l.limit == 0 {
		return
	}
	if e := l.expected + l.out.shards + l.shards; e != d.expected {
		t.Fatalf("expected %d, decoder %d: %d", e, d.expected, l.out)
	}
	if n := l.lost + l.out.shards + l.shards; n != d.lost {
		t.Fatalf("lost %d, decoder %d: %d", n, d.lost, l.out)
	}
	if u := l.unrecovered + l.out.data + l.data; u != d.unrecovered {
		t.Fatalf("unrecovered %d, decoder %d: %d", u, d.unrecovered, l.out)
	}
	if l.late > l.lost || l.lateData > l.unrecovered || l.late1 > l.shards ||
		l.short.late > l.short.data || l.long.late > l.long.data || l.short.data > l.data || l.long.data > l.short.data && l.short.beside ||
		l.late+l.late1 > d.late || l.lateData+max(l.short.late, l.long.late) > d.lateData {
		t.Fatalf("late: %d of %d lost, %d of %d data, open %d of %d, %+v or %+v of %d; decoder %d, %d", l.late, l.lost,
			l.lateData, l.unrecovered, l.late1, l.shards, l.short, l.long, l.data, d.late, d.lateData)
	}
}

// checkClassCount: the class counters never go below zero, nor above what they are a part of, in
// what is reported and in what waits for the open run to end.
func checkClassCount(t *testing.T, d *decoder) {
	t.Helper()
	c := &d.cls
	if c.k == 0 {
		return
	}
	for _, x := range []classTotals{c.n, c.held} {
		if x[fm.FullLost] > x[fm.FullData] || x[fm.ShortFailed] > x[fm.ShortBlocks] || x[fm.UnkFailed] > x[fm.UnkBlocks] ||
			x[fm.UnkLost] > x[fm.UnkData] || x[fm.UnkFailed] > x[fm.UnkLost] || x[fm.FullLost]+x[fm.UnkLost] > d.unrecovered {
			t.Fatalf("class counters %d", x)
		}
	}
	if !d.rep.open && c.held != (classTotals{}) {
		t.Fatalf("held without an open run: %d", c.held)
	}
	for i, v := range c.c {
		if v != uint32(c.n[i]) {
			t.Fatalf("counter %d: %d in reports, %d in stats", i, v, c.n[i])
		}
	}
}

// lossSim sends blocks of any shape to a decoder with -peer-max.
type lossSim struct {
	t   *testing.T
	d   *decoder
	seq uint32
}

func newLossSim(t *testing.T, peerMax int) *lossSim {
	d := newDecoder(&pool{})
	d.rep = newLossReport(peerMax)
	return &lossSim{t, d, 1000}
}

// frames is block seq's shards. The parity is real, so lost data is repaired.
func (s *lossSim) frames(seq uint32, k, m int) (fr [][]byte) {
	p := &pool{}
	emit := func(b []byte) { fr = append(fr, append([]byte(nil), b...)) }
	e := newEncoder(k, m, seq, p, nil)
	for i := range k {
		e.add(p.get(), 10+i, emit)
	}
	e.flush(emit)
	if len(fr) != k+m || fr[0][4] != byte(seq) {
		s.t.Fatalf("%d:%d: %d frames of block %d", k, m, len(fr), fr[0][4])
	}
	return fr
}

func (s *lossSim) send(seq uint32, k, m, i int) { feed(s.t, s.d, s.frames(seq, k, m)[i]) }

// block sends one block of k:m, without the shards lost says.
func (s *lossSim) block(k, m int, lost func(i int) bool) {
	for i, f := range s.frames(s.seq, k, m) {
		if lost == nil || !lost(i) {
			feed(s.t, s.d, f)
		}
	}
	s.seq++
	checkLossReport(s.t, s.d)
}

func (s *lossSim) blocks(n, k, m int) {
	for range n {
		s.block(k, m, nil)
	}
}

// settle has everything so far accounted.
func (s *lossSim) settle(k, m int) { s.blocks(holdBlocks+1, k, m) }

func all(int) bool { return true }

// from and to lose a block's shards from i, and up to i.
func from(i int) func(int) bool { return func(j int) bool { return j >= i } }
func to(i int) func(int) bool   { return func(j int) bool { return j < i } }

func TestLongRuns(t *testing.T) {
	for _, tc := range []struct {
		name    string
		peerMax int
		f       func(s *lossSim)
		runs    longRuns
		lost    uint64 // reported
		unrec   uint64
	}{
		{"at the limit", 10, func(s *lossSim) {
			s.block(20, 10, func(i int) bool { return i >= 5 && i < 25 })
		}, longRuns{}, 20, 15},
		{"one over", 10, func(s *lossSim) {
			s.block(20, 10, func(i int) bool { return i >= 5 && i < 26 })
		}, longRuns{1, 21, 15}, 0, 0},
		{"over two blocks, repaired", 10, func(s *lossSim) {
			s.block(20, 10, from(21)) // 9
			s.block(20, 10, to(10))
		}, longRuns{}, 19, 0},
		{"from the parity part", 25, func(s *lossSim) {
			s.block(20, 25, from(40)) // 5
			s.block(20, 25, all)
			s.block(20, 25, to(3)) // 3, repaired: its data isn't unrecovered
		}, longRuns{1, 53, 20}, 0, 0},
		// Cut in its data part, the block before the gap shows only 10 shards, and that is all the
		// blocks after it count as.
		{"from the data part, short by what shows", 25, func(s *lossSim) {
			s.block(20, 25, from(10))
			s.block(20, 25, all)
			s.block(20, 25, all)
			s.block(20, 25, to(3))
		}, longRuns{}, 23, 20},
		{"from the data part, long by what shows", 25, func(s *lossSim) {
			s.block(20, 25, from(10))
			for range 6 {
				s.block(20, 25, all)
			}
		}, longRuns{1, 60, 60}, 0, 0},
		{"a hole of 1600", 25, func(s *lossSim) {
			for range 36 {
				s.block(20, 25, all)
			}
		}, longRuns{1, 36 * 45, 36 * 20}, 0, 0},
		{"short blocks", 10, func(s *lossSim) {
			s.blocks(2, 1, 2)
			for range 8 {
				s.block(1, 2, all)
			}
			s.blocks(2, 1, 2)
		}, longRuns{1, 24, 8}, 0, 0},
		{"a smaller block after: its size counts", 25, func(s *lossSim) {
			for range 5 { // 15 shards at most, guessed 45 each
				s.block(1, 2, all)
			}
			s.block(1, 2, nil)
		}, longRuns{}, 5 * 45, 5 * 20},
		{"single packets without parity from inside the gap", 25, func(s *lossSim) {
			s.block(1, 0, all)
			s.block(1, 0, all)
			s.blocks(3, 1, 0)
		}, longRuns{}, 2 * 45, 2 * 20},
		// The known limit: smaller blocks and back within the run can't be told from full ones.
		{"smaller and back inside the gap", 25, func(s *lossSim) {
			s.block(1, 0, all)
			s.block(1, 0, all)
		}, longRuns{1, 90, 40}, 0, 0},
		{"a loss beside the run, in a block with one parity shard seen", 25, func(s *lossSim) {
			s.block(20, 25, func(i int) bool { return i == 2 || i == 5 || i >= 21 })
			s.block(20, 25, all)
			s.block(20, 25, to(1))
		}, longRuns{1, 24 + 45 + 1, 2 + 20}, 2, 0},
		{"a loss beside the run, repairable without it", 10, func(s *lossSim) {
			s.block(40, 10, func(i int) bool { return i < 21 || i >= 22 && i < 26 })
		}, longRuns{1, 21, 25}, 4, 0},
		{"a loss beside the run, not repairable", 10, func(s *lossSim) {
			s.block(40, 3, func(i int) bool { return i < 21 || i >= 22 && i < 26 })
		}, longRuns{1, 21, 21}, 4, 4},
		{"the same before a run to the next block", 10, func(s *lossSim) {
			s.block(40, 3, func(i int) bool { return i >= 2 && i < 6 || i >= 41 })
			s.block(20, 10, all)
			s.block(20, 10, to(2))
		}, longRuns{1, 2 + 43 + 2, 40}, 4, 4},
		{"repairable before a run to the next block", 10, func(s *lossSim) {
			s.block(40, 6, func(i int) bool { return i >= 2 && i < 6 || i >= 41 })
			s.block(20, 10, all)
		}, longRuns{1, 5 + 46, 4 + 40}, 4, 0},
		// The sender went to smaller blocks before the gap (PR #80 review).
		{"small block without parity before the gap", 25, func(s *lossSim) {
			s.block(1, 0, nil)
			s.block(1, 0, all)
			s.block(1, 0, all)
		}, longRuns{}, 2, 2},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := newLossSim(t, tc.peerMax)
			k, m := 20, tc.peerMax
			s.blocks(3, k, m)
			tc.f(s)
			s.settle(k, m)
			l := &s.d.rep
			if l.out != tc.runs || l.lost != tc.lost || l.unrecovered != tc.unrec || l.open {
				t.Fatalf("left out %d, reported lost %d unrecovered %d (open %v); want %d, %d, %d",
					l.out, l.lost, l.unrecovered, l.open, tc.runs, tc.lost, tc.unrec)
			}
		})
	}
}

// Without -peer-max, or with only short losses, the report is the decoder's counters.
func TestLongRunsReportUnchanged(t *testing.T) {
	r := rand.New(rand.NewPCG(1, 2))
	on, off := newLossSim(t, 20), newLossSim(t, 0)
	for range 2000 {
		var lost [40]bool
		for i := range lost {
			lost[i] = r.Float64() < 0.15
		}
		for _, s := range []*lossSim{on, off} {
			s.block(20, 20, func(i int) bool { return lost[i] })
		}
	}
	on.settle(20, 20)
	off.settle(20, 20)
	var a, b [reportLen]byte
	on.d.encodeReport(a[:])
	off.d.encodeReport(b[:])
	if a != b || on.d.lost < 10000 || on.d.rep.out.runs != 0 {
		t.Fatalf("reports %x and %x, lost %d, left out %d", a, b, on.d.lost, on.d.rep.out)
	}
}

// Shards that arrive after their block was accounted take back only what a report counted.
func TestLongRunsLate(t *testing.T) {
	s := newLossSim(t, 10)
	s.blocks(3, 20, 10)
	long := s.seq
	s.block(20, 10, all)
	s.block(20, 10, nil)
	s.block(20, 10, from(18)) // 12 lost, two of them data: not repaired, as no parity came
	s.settle(20, 10)
	l := &s.d.rep
	if l.out != (longRuns{1, 30, 20}) {
		t.Fatalf("left out %d", l.out)
	}
	s.send(long, 20, 10, 4)
	s.send(long, 20, 10, 25)
	checkLossReport(t, s.d)
	if s.d.late != 2 || l.late != 0 || l.lateData != 0 {
		t.Fatalf("late in the run left out: decoder %d, report %d, %d", s.d.late, l.late, l.lateData)
	}

	// Beside a run left out, whose block it would have broken too.
	s = newLossSim(t, 10)
	s.blocks(3, 20, 10)
	a := s.seq
	s.block(40, 3, func(i int) bool { return i < 21 || i >= 22 && i < 26 })
	s.settle(20, 10)
	l = &s.d.rep
	s.send(a, 40, 3, 5)
	s.send(a, 40, 3, 23)
	checkLossReport(t, s.d)
	if l.lost != 4 || l.late != 1 || l.unrecovered != 4 || l.lateData != 1 || s.d.lateData != 2 {
		t.Fatalf("beside the run: lost %d late %d unrecovered %d late data %d", l.lost, l.late, l.unrecovered, l.lateData)
	}

	// In a run still open, then counted.
	s = newLossSim(t, 25)
	s.blocks(3, 20, 25)
	a = s.seq
	s.block(20, 25, all)
	s.blocks(holdBlocks-1, 20, 25) // a is accounted next, and the block after it not yet
	s.seq++                        // the block that accounts it is lost too, or comes later
	for i := range 45 {
		s.send(s.seq-1, 20, 25, i)
		if i == 0 {
			if l = &s.d.rep; !l.open || l.shards != 45 {
				t.Fatalf("no open run: %d", l.out)
			}
			var r [reportLen]byte
			s.d.encodeReport(r[:])
			if n := binary.BigEndian.Uint16(r[3:5]); n != 0 {
				t.Fatalf("an open run is in the report: lost %d", n)
			}
			s.send(a, 20, 25, 7)
			s.send(a, 20, 25, 30)
			checkLossReport(t, s.d)
			if l.late1 != 2 || l.short.late != 1 || l.late != 0 {
				t.Fatalf("late in the open run: %d, %d; reported %d", l.late1, l.short.late, l.late)
			}
		}
	}
	s.settle(20, 25)
	if l.lost != 45 || l.late != 2 || l.unrecovered != 20 || l.lateData != 1 {
		t.Fatalf("counted: lost %d late %d unrecovered %d late data %d", l.lost, l.late, l.unrecovered, l.lateData)
	}
}

// Whatever is lost, once all of it has arrived late, the reports' loss is back to zero: every shard
// and data packet a report counted is taken back once, and nothing else is.
func TestLongRunsAllLate(t *testing.T) {
	r := rand.New(rand.NewPCG(3, 4))
	type block struct {
		k, m int
		lost []int
	}
	runs, counted, saved, cut, open := uint64(0), uint64(0), uint64(0), uint64(0), 0
	for range 150 {
		s := newLossSim(t, 3+r.IntN(8))
		sent := map[uint32]block{}
		s.d.cls = newClassCount(20)
		late := func(seq uint32) {
			b := sent[seq]
			for _, i := range b.lost {
				if s.d.rep.open {
					open++
				}
				s.send(seq, b.k, b.m, i)
				checkLossReport(t, s.d)
			}
			delete(sent, seq)
		}
		// One size: a missing block guessed larger than it was has shards that can't arrive.
		k, m := 1+r.IntN(20), 1+r.IntN(7)
		left, first := 0, s.seq
		for n := range 120 {
			b := block{k: k, m: m}
			s.block(b.k, b.m, func(i int) bool {
				if left == 0 && r.IntN(60) == 0 {
					left = 1 + r.IntN(60)
				}
				lost := left > 0 || r.IntN(12) == 0
				left = max(left-1, 0)
				if n < 2 {
					lost = false
				}
				if lost {
					b.lost = append(b.lost, i)
				}
				return lost
			})
			sent[s.seq-1] = b
			if n >= holdBlocks {
				late(s.seq - 1 - holdBlocks)
			}
		}
		for i := range holdBlocks + 2 {
			s.block(k, m, nil)
			if q := first + 120 + uint32(i) - holdBlocks; len(sent[q].lost) > 0 {
				late(q)
			}
		}
		l := &s.d.rep
		if l.open || l.lost != l.late || l.unrecovered != l.lateData {
			t.Fatalf("open %v lost %d late %d unrecovered %d late data %d", l.open, l.lost, l.late, l.unrecovered, l.lateData)
		}
		// So are the class report's failures, and every block is in it once or left out.
		c := &s.d.cls.n
		if c[fm.FullLost]+c[fm.ShortFailed]+c[fm.UnkFailed]+c[fm.UnkLost] != 0 {
			t.Fatalf("class counters after all arrived: %d", c)
		}
		if n := c[fm.FullData]/20 + c[fm.ShortBlocks] + c[fm.UnkBlocks] + c[fm.NClass]; n != 120+2 {
			t.Fatalf("%d blocks accounted, of %d: %d", n, 122, c)
		}
		cut += c[fm.NClass]
		runs += l.out.runs
		counted += l.lost
		saved += l.lateData
	}
	if runs < 100 || cut < runs || counted < 1000 || saved < 1000 || open < 100 {
		t.Fatalf("%d runs left out, %d counted, %d data taken back, %d arrivals with a run open", runs, counted, saved, open)
	}
}

func TestLongRunsRestart(t *testing.T) {
	s := newLossSim(t, 10)
	s.blocks(3, 20, 10)
	for range 5 {
		s.block(20, 10, all)
	}
	s.blocks(holdBlocks-1, 20, 10) // the lost blocks are accounted, up to the last but one
	if !s.d.rep.open {
		t.Fatal("no open run")
	}
	s.seq += 1 << 20 // a new sender
	s.blocks(1, 20, 10)
	l := &s.d.rep
	if l.open || l.size != 0 || l.out.runs != 0 || l.lost != s.d.lost {
		t.Fatalf("after restart: open %v, size %d, left out %d, lost %d of %d", l.open, l.size, l.out, l.lost, s.d.lost)
	}
	s.settle(20, 10)
}

// The sender reads the filtered counters as before: over a wrap, over lost reports, and with
// nothing new in a report (all of its interval's loss left out).
func TestLongRunsFeedback(t *testing.T) {
	s := newLossSim(t, 10)
	s.blocks(3, 20, 10)
	s.settle(20, 10)
	d := s.d
	for _, c := range []*uint64{&d.expected, &d.rep.expected} {
		*c += 1<<16 - 100 - d.rep.expected%(1<<16) // about to wrap
	}
	f := fm.NewFeedback(0)
	now := time.Unix(1000, 0)
	report := func() (de, du int, sample bool) {
		var b [reportLen]byte
		d.encodeReport(b[:])
		now = now.Add(reportEvery)
		return f.Report(binary.BigEndian.Uint16(b[1:3]), binary.BigEndian.Uint16(b[3:5]), binary.BigEndian.Uint16(b[5:7]), now)
	}
	report()
	e0, x0 := d.rep.expected, d.expected
	for range 10 {
		for range 5 {
			s.block(20, 10, all)
		}
		s.block(20, 10, func(i int) bool { return i == 3 })
		s.blocks(5, 20, 10)
	}
	s.settle(20, 10)
	de, du, ok := report()
	if want := int(d.rep.expected - e0); !ok || de != want || du != 0 || f.P != 10/float64(want) || d.expected-x0 != uint64(want+10*150) {
		t.Fatalf("sample %v: expected %d (want %d), unrecovered %d, loss %v", ok, de, want, du, f.P)
	}
	est := f.Est
	if de, _, ok := report(); ok || de != 0 || f.Est != est || !f.Valid() {
		t.Fatalf("an unchanged report: %v %d, estimate %v -> %v", ok, de, est, f.Est)
	}
}

// parityLoop runs the parity controller against the decoder: secs seconds at 100 full blocks a
// second, random line loss p, and every tenth of a second a hole of `hole` shards. It returns the
// parity per second.
func parityLoop(t *testing.T, peerMax, start int, p float64, hole, secs int) (ms []int) {
	t.Helper()
	r := rand.New(rand.NewPCG(7, 9))
	s := newLossSim(t, peerMax)
	a := newAdapt(20, 0, 25, 0.01)
	a.cur.Store(int32(start))
	if start == a.max {
		a.fb.Est, a.floor = 0.5, a.max
	}
	now := time.Unix(1000, 0)
	a.last.Store(now.UnixNano())
	left := 0
	for range secs {
		for tick := range 10 {
			for blk := range 10 {
				if blk == 3 && tick%5 == 0 {
					left = hole
				}
				s.block(20, a.target(now), func(int) bool {
					if left > 0 {
						left--
						return true
					}
					return r.Float64() < p
				})
			}
			now = now.Add(reportEvery)
			var b [reportLen]byte
			s.d.encodeReport(b[:])
			a.report(b[:], now)
		}
		ms = append(ms, a.target(now))
	}
	return ms
}

func TestLongRunsController(t *testing.T) {
	last := func(ms []int) int { return ms[len(ms)-1] }
	// Holes of 200 shards twice a second on a line that loses 2 %.
	clean := last(parityLoop(t, 0, 0, 0.02, 0, 60))
	without := last(parityLoop(t, 0, 0, 0.02, 200, 60))
	with := last(parityLoop(t, 25, 0, 0.02, 200, 60))
	t.Logf("2 percent loss: m %d; with holes %d, with -peer-max %d", clean, without, with)
	if without != 25 || with > clean+3 {
		t.Errorf("holes: m %d without -peer-max, %d with, %d without holes", without, with, clean)
	}
	// From max parity it comes down although the holes go on.
	down := parityLoop(t, 25, 25, 0.02, 200, 400)
	t.Logf("from 25: %v", down[len(down)-1])
	if last(down) > clean+3 {
		t.Errorf("from max: m ends at %d", last(down))
	}
	// Line loss raises parity as without -peer-max, high loss included.
	for _, p := range []float64{0.05, 0.2, 0.45} {
		if a, b := last(parityLoop(t, 0, 0, p, 0, 20)), last(parityLoop(t, 25, 0, p, 0, 20)); a != b || a == 0 {
			t.Errorf("loss %v: m %d without, %d with -peer-max", p, a, b)
		}
	}
	// So do holes that more parity repairs.
	if a, b := last(parityLoop(t, 0, 2, 0, 20, 60)), last(parityLoop(t, 25, 2, 0, 20, 60)); a != b || a <= 2 {
		t.Errorf("holes of 20: m %d without, %d with -peer-max", a, b)
	}
}

func TestLongRunsLine(t *testing.T) {
	if s := (longRuns{1, 2, 3}).String(); s != "" {
		t.Fatalf("off: %q", s)
	}
	defer func(n int) { *fPeerMax = n }(*fPeerMax)
	*fPeerMax = 25
	if s := (longRuns{2, 300, 120}).String(); s != " | long-runs over 50 unreported 2 packets 300 unrecovered 120" {
		t.Fatalf("%q", s)
	}
	defer func(n int) { *fReportClasses = n }(*fReportClasses)
	*fReportClasses = 20
	if s := (classTotals{1, 2, 3, 4, 5, 6, 7, 8, 9}).String(); !strings.HasSuffix(s, " unknown-blocks n 5 failed 6 data 7 unrec 8 left-out-blocks n 9") {
		t.Fatalf("%q", s)
	}
	if d := newDecoder(&pool{}); d.rep.limit != 50 || !strings.Contains(d.counts().long.String(), "unreported 0") {
		t.Fatalf("limit %d", d.rep.limit)
	}
}

// The receiver's trace says that its reports leave loss out; the sender's says nothing.
func TestLongRunsTraceHeader(t *testing.T) {
	defer func(n int) { *fPeerMax = n }(*fPeerMax)
	*fPeerMax = 25
	tr := startTracer(t, 4)
	for _, kind := range []string{"tx", "rx"} {
		tr.newStream("client", kind, "l", "r", 0).rec(&tf.Record{Kind: tf.KEvent, Idx: tf.EvOpen}, 0)
	}
	tr.stop()
	want := map[string]int{"tx": 0, "rx": 25}
	for _, p := range files(t, tr.dir) {
		f, err := tf.ReadFile(p)
		if err != nil {
			t.Fatal(err)
		}
		if f.Header.PeerMax != want[f.Header.Stream] {
			t.Errorf("%s: peer_max %d", f.Header.Stream, f.Header.PeerMax)
		}
		delete(want, f.Header.Stream)
	}
	if len(want) != 0 {
		t.Errorf("no files for %v", want)
	}
}

// The class report leaves out every block that a left-out run cuts, whole, and nothing else.
func TestLongRunsClasses(t *testing.T) {
	for _, tc := range []struct {
		name string
		f    func(s *lossSim)
		// Full blocks and data lost in them, short blocks and those failed, unknown likewise with
		// their data; without the full, whole blocks around. Then the blocks left out.
		want [fm.NClass]int
		out  uint64
	}{
		{"short run, full block", func(s *lossSim) { s.block(20, 10, func(i int) bool { return i >= 5 && i < 25 }) },
			[fm.NClass]int{20, 15}, 0},
		{"long run, full block", func(s *lossSim) { s.block(20, 10, func(i int) bool { return i >= 5 && i < 26 }) },
			[fm.NClass]int{}, 1},
		{"long run over three", func(s *lossSim) {
			s.block(20, 10, from(29))
			s.block(20, 10, all)
			s.block(20, 10, to(1))
		}, [fm.NClass]int{}, 3},
		{"short run over three", func(s *lossSim) {
			s.block(5, 10, from(14))
			s.block(5, 10, all) // sized like the one before
			s.block(5, 10, to(1))
		}, [fm.NClass]int{0, 0, 2, 0, 1, 1, 5, 5}, 0},
		// Other losses would have broken it too, but how a cut block fares says little: out.
		{"beside a long run", func(s *lossSim) {
			s.block(40, 3, func(i int) bool { return i < 21 || i >= 22 && i < 26 })
		}, [fm.NClass]int{}, 1},
		// The first run is left out, the second one counts, but reaches into the cut block.
		{"a long and a short run in a block", func(s *lossSim) {
			s.block(20, 10, func(i int) bool { return i < 21 || i >= 28 })
			s.block(20, 10, to(12))
		}, [fm.NClass]int{20, 12}, 1},
		{"a short and a long run in a block", func(s *lossSim) {
			s.block(15, 10, from(23))
			s.block(20, 10, func(i int) bool { return i < 2 || i >= 5 && i < 28 })
		}, [fm.NClass]int{0, 0, 1, 0}, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := newLossSim(t, 10)
			s.d.cls = newClassCount(20)
			s.blocks(3, 20, 10)
			s.settle(20, 10)
			from := s.seq
			tc.f(s)
			n := int(s.seq - from)
			s.settle(20, 10)
			got := s.d.cls.n
			whole := (int(s.seq-from) - n) + 4 // full blocks around, less the last holdBlocks
			want := classTotals{fm.NClass: tc.out}
			for i, v := range tc.want {
				want[i] = uint64(v)
			}
			want[fm.FullData] += uint64(20 * whole)
			if got != want {
				t.Fatalf("counters %d, want %d", got, want)
			}
		})
	}
}

// Late packets of a run still open: they count if it does, and not if it is left out.
func TestLongRunsClassesOpen(t *testing.T) {
	for _, long := range []bool{false, true} {
		s := newLossSim(t, 25)
		s.d.cls = newClassCount(20)
		s.blocks(3, 20, 25)
		a := s.seq
		n := 1
		if long {
			n = 2
		}
		for range n {
			s.block(20, 25, all)
		}
		s.blocks(holdBlocks-1, 20, 25)
		s.seq++
		s.send(s.seq-1, 20, 25, 0)
		before := s.d.cls.n
		if c := s.d.cls.held; !s.d.rep.open || c[fm.NClass] != uint64(n) || before[fm.UnkBlocks] != 0 {
			t.Fatalf("long %v: held %d, reported %d", long, c, before)
		}
		s.send(a, 20, 25, 7)
		checkLossReport(t, s.d)
		if s.d.cls.held[fm.UnkLost] != uint64(20*n-1) || s.d.cls.n != before {
			t.Fatalf("long %v: held %d after one arrived", long, s.d.cls.held)
		}
		for i := 1; i < 45; i++ {
			s.send(s.seq-1, 20, 25, i)
		}
		s.settle(20, 25)
		c := s.d.cls.n
		want := []uint64{1, 1, 20, 19, 0}
		if long {
			want = []uint64{0, 0, 0, 0, 2}
		}
		if got := c[fm.UnkBlocks:]; !slices.Equal(got, want) {
			t.Fatalf("long %v: %v, want %v", long, got, want)
		}
		s.send(a, 20, 25, 8) // after it ended
		if d := c[fm.UnkLost] - s.d.cls.n[fm.UnkLost]; d != uint64(2-n) {
			t.Fatalf("long %v: %d taken back", long, d)
		}
	}
}

func TestLongRunsClassesRestart(t *testing.T) {
	s := newLossSim(t, 10)
	s.d.cls = newClassCount(20)
	s.blocks(3, 20, 10)
	for range 5 {
		s.block(20, 10, all)
	}
	s.blocks(holdBlocks-1, 20, 10)
	if s.d.cls.held[fm.UnkBlocks] == 0 {
		t.Fatal("nothing held")
	}
	s.seq += 1 << 20
	s.blocks(1, 20, 10)
	if c := s.d.cls; c.held != (classTotals{}) || c.n[fm.UnkBlocks] == 0 || c.n[fm.NClass] != 0 {
		t.Fatalf("after restart: held %d, counted %d", c.held, c.n)
	}
}

// With -peer-max both corrections of -steer ignore an overflow: the parity is that of the line
// without it, and the blocks that no run cut meet their goals.
func TestSteerClassesLongRuns(t *testing.T) {
	if testing.Short() {
		t.Skip("slow")
	}
	run := func(every, lo, hi, peerMax int) classResult {
		l := classLoop{size: bulkSizes, gap: func() time.Duration { return 5 * time.Millisecond }, ch: randomLoss(0.1),
			steer: true, cls: 20, peerMax: peerMax, warm: time.Minute, dur: 5 * time.Minute}
		nr := 0
		if every > 0 {
			l.ch, l.inRun = longRunsOn(l.ch, every, lo, hi, &nr)
		}
		r := l.run(t, 0.02, 0.02)
		t.Logf("runs %d-%d, %d, -peer-max %2d: outside runs full lost %.2f%%, short failed %.2f%% | all lost %.2f%%, parity %.0f%%, full m %.1f, Z %.1f, x%.2f (at most %.2f)",
			lo, hi, nr, peerMax, 100*r.fullLost, 100*r.shortFailed, 100*r.lost, 100*r.parity, r.fullM, r.z, math.Exp(r.zs), math.Exp(r.zsMax))
		return r
	}
	clean, without := run(0, 0, 0, 0), run(5000, 150, 500, 0)
	if without.parity < 1.5*clean.parity {
		t.Errorf("without -peer-max the runs don't raise parity: %.0f%%, %.0f%%", 100*without.parity, 100*clean.parity)
	}
	long := run(20000, 600, 1500, 25)
	if math.Abs(long.parity-clean.parity) > 0.08*clean.parity {
		t.Errorf("parity %.1f%% with long runs and -peer-max, %.1f%% without runs", 100*long.parity, 100*clean.parity)
	}
	for _, x := range []float64{long.fullLost, long.shortFailed} {
		if x < 0.75*0.02 || x > 1.25*0.02 {
			t.Errorf("outside the long runs: %.2f%%, goal 2%%", 100*x)
		}
	}
	// Of the shorter ones, some begin or end in a small block, or one that showed little, and are
	// judged too short to leave out (lossReport.end). They still raise parity a little.
	mid := run(5000, 150, 500, 25)
	if mid.parity > 1.3*clean.parity {
		t.Errorf("parity %.1f%% with shorter runs and -peer-max, %.1f%% without runs", 100*mid.parity, 100*clean.parity)
	}
	for _, x := range []float64{mid.fullLost, mid.shortFailed} {
		if x > 1.25*0.02 {
			t.Errorf("outside the shorter runs: %.2f%%, goal 2%%", 100*x)
		}
	}
}

// longRunsOn adds a run of lo to hi lost packets, about every so many, as an overflow does, and
// counts them in n. The second function tells whether the last packet was in one.
func longRunsOn(ch channel, every, lo, hi int, n *int) (channel, func() bool) {
	left, in := 0, false
	return func(o float64) bool {
		if left == 0 && rand.IntN(every) == 0 {
			left = lo + rand.IntN(hi-lo)
			*n++
		}
		if in = left > 0; in {
			left--
			return true
		}
		return ch(o)
	}, func() bool { return in }
}
