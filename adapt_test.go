package main

import (
	"encoding/binary"
	"fmt"
	"math"
	"math/rand/v2"
	"testing"
	"time"
)

func TestParseFEC(t *testing.T) {
	for _, c := range []struct {
		f         string
		k, lo, hi int
		ok        bool
	}{
		{"20:10", 20, 10, 10, true},
		{"20:0", 20, 0, 0, true},
		{"20:5:10", 20, 5, 10, true},
		{"20:0:2", 20, 0, 2, true},
		{"20:10:5", 0, 0, 0, false},
		{"20", 0, 0, 0, false},
		{"20:1:2:3", 0, 0, 0, false},
		{"0:1", 0, 0, 0, false},
		{"1:1", 0, 0, 0, false},
		{"1:1:2", 0, 0, 0, false},
		{"2:0:1", 2, 0, 1, true},
		{"250:0:10", 0, 0, 0, false},
		{"20:-1:2", 0, 0, 0, false},
	} {
		k, lo, hi, err := parseFEC(c.f)
		if (err == nil) != c.ok || (c.ok && (k != c.k || lo != c.lo || hi != c.hi)) {
			t.Errorf("%s: got %d:%d:%d err %v", c.f, k, lo, hi, err)
		}
	}
}

// The decoder accounts each block once it is holdBlocks behind: shards expected, lost,
// and data lost but not rebuilt.
func TestLossAccounting(t *testing.T) {
	// 20:10, only data dropped, at most 10 per block: all rebuilt, lost counted exactly.
	drops := map[uint32]int{}
	sent, got, d := run(t, 20, 10, 20000, randSize, func(blk uint32, idx int) bool {
		if idx < 20 && drops[blk] < 10 && rand.Float64() < 0.1 {
			drops[blk]++
			return true
		}
		return false
	})
	if len(got) != len(sent) {
		t.Fatalf("delivered %d of %d", len(got), len(sent))
	}
	// Blocks 7..7+999; the last holdBlocks aren't accounted yet.
	var want uint64
	for b := uint32(7); b < 7+1000-holdBlocks; b++ {
		want += uint64(drops[b])
	}
	if d.expected != 30*(1000-holdBlocks) || d.lost != want || d.unrecovered != 0 || d.late != 0 {
		t.Fatalf("expected %d lost %d (want %d) unrecovered %d late %d", d.expected, d.lost, want, d.unrecovered, d.late)
	}

	// 20:2 at 20 % loss: some blocks can't be rebuilt; unrecovered = data not delivered
	// (for blocks with a parity packet left; otherwise the size is guessed).
	sent, got, d = run(t, 20, 2, 20000, randSize, func(blk uint32, idx int) bool { return idx < 20 && rand.Float64() < 0.2 })
	missing := uint64(len(sent) - len(got))
	t.Logf("20:2 at 20%% data loss: lost %d of %d, unrecovered %d, not delivered %d", d.lost, d.expected, d.unrecovered, missing)
	if d.unrecovered > missing || d.unrecovered < missing*8/10 {
		t.Fatalf("unrecovered %d, not delivered %d", d.unrecovered, missing)
	}

	// k:0 (one-packet blocks): a lost packet is a gap in the block sequence.
	dropped := 0
	_, _, d = run(t, 20, 0, 20000, randSize, func(blk uint32, idx int) bool {
		// not the first block (the decoder starts at the first one it sees), nor the unaccounted tail
		if blk == 7 || blk >= 7+20000-holdBlocks || rand.Float64() >= 0.05 {
			return false
		}
		dropped++
		return true
	})
	if d.expected != 20000-holdBlocks || d.lost != uint64(dropped) || d.unrecovered != uint64(dropped) {
		t.Fatalf("k:0: expected %d lost %d unrecovered %d, dropped %d", d.expected, d.lost, d.unrecovered, dropped)
	}
}

// Packets later than holdBlocks are first counted lost, then late; within it, not at all.
// A sender restart (new random sequence) is not a loss.
func TestLossLateAndRestart(t *testing.T) {
	feed := func(d *decoder, wire [][]byte) {
		for _, w := range wire {
			b := d.p.get()
			copy(b, w)
			if !d.packet(b, len(w), func([]byte) {}) {
				d.p.put(b)
			}
			d.p.release()
		}
	}
	gen := func(seq uint32, count int) [][]byte {
		ep := &pool{}
		e := newEncoder(20, 0, seq, ep, nil)
		var wire [][]byte
		for i := 0; i < count; i++ {
			b := ep.get()
			n := copy(b[hdrLen:], fmt.Sprintf("pkt-%06d", i))
			e.add(b, n, func(b []byte) { wire = append(wire, append([]byte(nil), b...)) })
			ep.release()
		}
		return wire
	}
	for _, late := range []int{30, 400} {
		wire := gen(7, 5000)
		var order [][]byte
		held := map[int][]byte{}
		for i, w := range wire {
			if i%100 == 50 && i < 4000 {
				held[i+late] = w
			} else {
				order = append(order, w)
			}
			if h, ok := held[i]; ok {
				order = append(order, h)
			}
		}
		d := newDecoder(&pool{})
		feed(d, order)
		wantLate := uint64(0)
		if late > holdBlocks {
			wantLate = 40
		}
		if d.lost != wantLate || d.late != wantLate || d.lateData != wantLate || d.stale != 0 {
			t.Fatalf("late %d: lost %d late %d lateData %d stale %d", late, d.lost, d.late, d.lateData, d.stale)
		}
	}
	d := newDecoder(&pool{})
	feed(d, gen(7, 1000))
	checkRetained := func() {
		t.Helper()
		if d.held() != holdBlocks || d.bufferCount != holdBlocks {
			t.Fatalf("stream retained %d buffers (counted %d), want %d", d.held(), d.bufferCount, holdBlocks)
		}
	}
	checkRetained()
	feed(d, gen(7+1<<30, 1000)) // restart, far ahead
	checkRetained()
	feed(d, gen(5, 1000)) // restart, far behind
	checkRetained()
	if d.lost != 0 || d.expected != 3*(1000-holdBlocks) {
		t.Fatalf("restarts: expected %d lost %d", d.expected, d.lost)
	}
}

// Reports pass obfuscation, and a decoder of a version before adaptive FEC (which sees a
// 7-byte packet without obfs; with obfs its unwrap rejected anything under 8) only counts it bad.
func TestReportWire(t *testing.T) {
	d := newDecoder(&pool{})
	d.rep.expected, d.rep.lost, d.rep.unrecovered = 70000, 1234, 56
	b := make([]byte, bufSize)
	n := d.encodeReport(b)
	if !isReport(b, n) || binary.BigEndian.Uint16(b[1:3]) != 70000-65536 {
		t.Fatal("report encoding")
	}
	o := newObfs("test key")
	w := o.wrap(make([]byte, bufSize+obfsOvh+1), b[:n])
	buf := make([]byte, bufSize+obfsOvh+1)
	copy(buf, w)
	if m := o.unwrap(buf, len(w)); m != n || !isReport(buf, m) {
		t.Fatalf("obfuscated report: unwrap gave %d", m)
	}
	old := newDecoder(&pool{})
	if old.packet(b, n, func([]byte) { t.Fatal("delivered") }) || old.bad != 1 || old.started {
		t.Fatal("a decoder must reject a report as bad, without state")
	}
}

func TestResidualModel(t *testing.T) {
	// 20:1 at 2 % random loss leaves ~0.3-0.8 % (measured: 0.3-0.7 %); 20:10 handles far more than 15 %.
	if r := residual(20, 1, 0.02); r < 0.003 || r > 0.01 {
		t.Fatalf("residual(20,1,2%%) = %.4f", r)
	}
	a := newAdapt(20, 0, 10, defaultTarget)
	for m := 1; m <= 10; m++ {
		if a.pmax[m] <= a.pmax[m-1] {
			t.Fatal("pmax not increasing")
		}
	}
	t.Logf("20:m handles random loss up to (at %.1f%% residual): %.2f", 100*defaultTarget, a.pmax)
}

type clock struct{ t time.Time }

func (c *clock) now() time.Time       { return c.t }
func (c *clock) step(d time.Duration) { c.t = c.t.Add(d) }
func reportOf(e, l, u int) []byte     { return encodeTestReport(uint64(e), uint64(l), uint64(u)) }
func encodeTestReport(e, l, u uint64) []byte {
	d := &decoder{rep: lossReport{expected: e, lost: l, unrecovered: u}}
	b := make([]byte, reportLen)
	d.encodeReport(b)
	return b
}

// The controller: max until reports come, down slowly when clean, up fast on loss, max again
// when reports stop; always within [min, max].
func TestAdaptController(t *testing.T) {
	c := &clock{time.Unix(1e9, 0)}
	a := newAdapt(20, 0, 10, defaultTarget)
	if a.target(c.now()) != 10 {
		t.Fatal("no reports: want max")
	}
	e, l := 0, 0
	feed := func(dur time.Duration, pps int, loss float64) {
		for end := c.t.Add(dur); c.t.Before(end); c.step(reportEvery) {
			n := pps / 10
			e += n
			for i := 0; i < n; i++ {
				if rand.Float64() < loss {
					l++
				}
			}
			a.report(reportOf(e, l, 0), c.now())
			if m := a.target(c.now()); m < a.min || m > a.max {
				t.Fatalf("m %d outside [%d, %d]", m, a.min, a.max)
			}
		}
	}
	feed(500*time.Millisecond, 5000, 0)
	if m := a.target(c.now()); m < 5 {
		t.Fatalf("0.5 s after start, clean: m %d, should still be coming down", m)
	}
	feed(60*time.Second, 5000, 0)
	if m := a.target(c.now()); m != 0 {
		t.Fatalf("60 s clean: m %d, want min", m)
	}
	feed(time.Second, 5000, 0.05)
	up := a.target(c.now())
	if up < a.pick(0.05) {
		t.Fatalf("1 s at 5 %% loss: m %d, want >= %d", up, a.pick(0.05))
	}
	feed(time.Second, 5000, 0)
	if m := a.target(c.now()); m < up-1 {
		t.Fatalf("1 s clean after loss: m %d came down too fast from %d", m, up)
	}
	c.step(reportsLost + time.Millisecond)
	if a.target(c.now()) != 10 {
		t.Fatal("reports stopped: want max")
	}
	// Wrapped or garbage counters resync, they don't move m.
	before := a.cur.Load()
	a.report(reportOf(e+40000, l+30000, 0), c.now())
	a.report(reportOf(e+40100, l+30000, 0), c.now())
	if a.cur.Load() != before {
		t.Fatalf("resync moved m %d -> %d", before, a.cur.Load())
	}
}

// channel decides whether the next wire packet is lost, given the parity overhead in use.
type channel func(overhead float64) bool

func randomLoss(p float64) channel { return func(float64) bool { return rand.Float64() < p } }

// gilbert: bursty loss (Gilbert-Elliott): bad periods of 1/leave packets on average,
// entered at enter per packet, losing 60 %; 0.5 % loss otherwise.
func gilbert(enter, leave float64) func() channel {
	return func() channel {
		bad := false
		return func(float64) bool {
			if bad {
				bad = rand.Float64() >= leave
			} else {
				bad = rand.Float64() < enter
			}
			if bad {
				return rand.Float64() < 0.6
			}
			return rand.Float64() < 0.005
		}
	}
}

// congested: loss grows with the parity sent, as on a path near its capacity.
func congested() channel {
	return func(overhead float64) bool { return rand.Float64() < 0.02+0.3*overhead }
}

// closedLoop runs encoder -> channel -> decoder -> reports -> controller for warm + dur of
// simulated time at pps, and returns the residual loss and the average m over dur.
func closedLoop(t *testing.T, k, lo, hi int, ch channel, pps int, warm, dur time.Duration) (residual, avgM float64) {
	return closedLoopWith(t, k, lo, hi, ch, pps, warm, dur, loopOpts{})
}

// loopOpts are closedLoopWith's extras: at most short packets per block (each block's limit drawn
// from 1 to short; 0: full blocks) with short-min minpar, reports delayed, and lost more often.
type loopOpts struct {
	short, minpar int
	delay         time.Duration
	reportLoss    float64
}

func closedLoopWith(t *testing.T, k, lo, hi int, ch channel, pps int, warm, dur time.Duration, o loopOpts) (residual, avgM float64) {
	c := &clock{time.Unix(1e9, 0)}
	ep, dp := &pool{}, &pool{}
	a := adaptFor(k, lo, hi)
	e := newEncoder(k, hi, 7, ep, a)
	e.now = c.now
	e.minpar = o.minpar
	type report struct {
		at time.Time
		b  []byte
	}
	var reports []report
	left := 0 // packets until the open block's timeout
	d := newDecoder(dp)
	var delivered, sent, parity, data int
	var wire [][]byte
	emit := func(b []byte) {
		if b[0] == tParity {
			parity++
		} else {
			data++
		}
		wire = append(wire, append([]byte(nil), b...))
	}
	gap := time.Second / time.Duration(pps)
	lastRep := c.now()
	rb := make([]byte, reportLen)
	start := time.Unix(1e9, 0).Add(warm)
	var s0, d0, p0, a0 int
	for c.t.Before(start.Add(dur)) {
		if c.t.Equal(start) {
			s0, d0, p0, a0 = sent, delivered, parity, data
		}
		b := ep.get()
		n := copy(b[hdrLen:], fmt.Sprintf("pkt-%08d-padding-to-a-hundred-bytes-------------------------------------------------", sent))
		sent++
		if o.short > 0 && left == 0 {
			left = 1 + rand.IntN(o.short)
		}
		e.add(b, n, emit)
		if left--; o.short > 0 && left == 0 {
			e.flush(emit)
		}
		ep.release()
		over := 0.0
		if data > 0 {
			over = float64(parity) / float64(data)
		}
		for _, w := range wire {
			if ch(over) {
				continue
			}
			x := dp.get()
			copy(x, w)
			if !d.packet(x, len(w), func([]byte) { delivered++ }) {
				dp.put(x)
			}
			dp.release()
		}
		wire = wire[:0]
		c.step(gap)
		if c.t.Sub(lastRep) >= reportEvery && a != nil {
			d.encodeReport(rb)
			if !ch(over) && (o.reportLoss == 0 || rand.Float64() >= o.reportLoss) { // the report path is as lossy
				reports = append(reports, report{c.t.Add(o.delay), append([]byte(nil), rb...)})
			}
			lastRep = c.t
		}
		for len(reports) > 0 && !reports[0].at.After(c.t) {
			a.takeShare(c.now())
			a.report(reports[0].b, c.now())
			reports = reports[1:]
		}
	}
	// Leave out the tail: the last blocks may still be open.
	return max(0, 1-float64(delivered-d0)/float64(sent-s0)), float64(parity-p0) * float64(k) / float64(data-a0)
}

// Closed loop over random, bursty and congestion-like loss: adaptive k:min:max against the
// fixed k:max it replaces. It should cost much less parity when the path is clean and keep
// residual loss in the same range when it isn't.
func TestAdaptClosedLoop(t *testing.T) {
	if testing.Short() {
		t.Skip("slow")
	}
	cases := []struct {
		name string
		ch   func() channel
		// limits on the adaptive run
		maxResidual, maxAvgM float64
	}{
		{"clean", func() channel { return randomLoss(0) }, 0, 0.5},
		{"random 1%", func() channel { return randomLoss(0.01) }, 0.002, 5},
		{"random 5%", func() channel { return randomLoss(0.05) }, 0.003, 8},
		{"random 15%", func() channel { return randomLoss(0.15) }, 0.01, 10},
		// ~2 % in bursts of 2 packets
		{"bursty 2/2", gilbert(0.016, 0.5), 0.003, 8},
		// ~1.7 % in bursts of 5: some bursts beat even 20:10, so it should sit near max
		{"bursty 2/5", gilbert(0.004, 0.2), 0.003, 10},
		{"congested", congested, 0.01, 10},
	}
	for _, c := range cases {
		for _, lim := range [][2]int{{0, 10}, {5, 10}} {
			r, m := closedLoop(t, 20, lim[0], lim[1], c.ch(), 5000, time.Minute, time.Minute)
			fr, fm := closedLoop(t, 20, 10, 10, c.ch(), 5000, 0, time.Minute)
			t.Logf("%-11s 20:%d:%d residual %.3f%% avg m %.1f | fixed 20:10 residual %.3f%% m %.1f", c.name, lim[0], lim[1], 100*r, m, 100*fr, fm)
			if r > c.maxResidual+0.0005 || m > max(c.maxAvgM, float64(lim[0])) {
				t.Errorf("%s 20:%d:%d: residual %.3f%% avg m %.1f, want <= %.2f%%, <= %.1f", c.name, lim[0], lim[1], 100*r, m, 100*c.maxResidual, c.maxAvgM)
			}
			if m < float64(lim[0])-0.01 || m > float64(lim[1])+0.01 {
				t.Errorf("%s: avg m %.2f outside the limits", c.name, m)
			}
		}
	}
}

// target: a stricter target picks more parity for the same loss, never beyond max.
func TestTargetOption(t *testing.T) {
	loose, strict := newAdapt(20, 0, 10, 0.001), newAdapt(20, 0, 10, 0.0001)
	for _, p := range []float64{0.01, 0.03, 0.05, 0.08} {
		l, s := loose.pick(p), strict.pick(p)
		t.Logf("loss %.0f%%: m %d at 0.1%%, %d at 0.01%%", 100*p, l, s)
		if s < l || s > 10 {
			t.Fatalf("loss %.2f: strict m %d, loose m %d", p, s, l)
		}
	}
	if strict.pick(0.05) == loose.pick(0.05) {
		t.Fatal("stricter target changed nothing at 5 % loss")
	}
}

// A packet late for a block that was never accounted (before the decoder's first block) is
// not "late": subtracting it would wrap the report's net counters (PR #2 review).
func TestLateBeforeFirstBlock(t *testing.T) {
	ep := &pool{}
	e := newEncoder(20, 0, 7, ep, nil)
	var wire [][]byte
	for i := 0; i < 101; i++ {
		b := ep.get()
		n := copy(b[hdrLen:], fmt.Sprintf("pkt-%06d", i))
		e.add(b, n, func(b []byte) { wire = append(wire, append([]byte(nil), b...)) })
		ep.release()
	}
	d := newDecoder(&pool{})
	for _, w := range append(wire[1:], wire[0]) { // blocks 8..107, then 7
		b := d.p.get()
		copy(b, w)
		if !d.packet(b, len(w), func([]byte) {}) {
			d.p.put(b)
		}
		d.p.release()
	}
	rb := make([]byte, reportLen)
	d.encodeReport(rb)
	if d.lost != 0 || d.late != 0 || d.lateData != 0 || binary.BigEndian.Uint16(rb[3:5]) != 0 || binary.BigEndian.Uint16(rb[5:7]) != 0 {
		t.Fatalf("lost %d late %d lateData %d, report % x", d.lost, d.late, d.lateData, rb)
	}
}

// An adaptive encoder with k = 1 (refused by fec, but the encoder must still be right) sends
// the parity the controller asks for: max before any report (PR #2 review).
func TestAdaptiveK1Parity(t *testing.T) {
	ep := &pool{}
	e := newEncoder(1, 1, 7, ep, newAdapt(1, 1, 2, defaultTarget))
	par := 0
	for i := 0; i < 10; i++ {
		b := ep.get()
		n := copy(b[hdrLen:], "x")
		e.add(b, n, func(b []byte) {
			if b[0] == tParity {
				par++
			}
		})
		ep.release()
	}
	if par != 20 {
		t.Fatalf("parity packets %d, want 20 (m = max = 2 per one-packet block)", par)
	}
}

// A shard the accounting didn't charge (here the parity of a block accounted before its
// parity arrived, so sized from its data) must not count as late: it only adds to expected
// (PR #2 review, second round).
func TestLateUnchargedParity(t *testing.T) {
	ep := &pool{}
	e := newEncoder(20, 1, 7, ep, nil)
	var wire [][]byte
	for i := 0; i < 20*100; i++ {
		b := ep.get()
		n := copy(b[hdrLen:], fmt.Sprintf("pkt-%06d", i))
		e.add(b, n, func(b []byte) { wire = append(wire, append([]byte(nil), b...)) })
		ep.release()
	}
	d := newDecoder(&pool{})
	feed := func(w []byte) {
		b := d.p.get()
		copy(b, w)
		if !d.packet(b, len(w), func([]byte) {}) {
			d.p.put(b)
		}
		d.p.release()
	}
	var held []byte
	for _, w := range wire {
		if w[0] == tParity && binary.BigEndian.Uint32(w[1:5]) == 7 {
			held = w // the first block's only parity packet
			continue
		}
		feed(w)
	}
	before := d.expected
	feed(held) // block 7 was accounted 99 - 64 blocks ago
	rb := make([]byte, reportLen)
	d.encodeReport(rb)
	if d.lost != 0 || d.late != 0 || d.expected != before+1 || binary.BigEndian.Uint16(rb[3:5]) != 0 {
		t.Fatalf("lost %d late %d expected %d (was %d), report % x", d.lost, d.late, d.expected, before, rb)
	}
}

// Issue #6: the decay is per time, not per report. Counters that grow by 30 each second with no
// loss, reported once a second or every 100 ms (repeating the counters in between), give the
// same estimate and m; extra reports used to stretch the 10 s decay to ~100 s.
func TestAdaptDecayIndependentOfReportRate(t *testing.T) {
	run := func(every time.Duration) (*adapt, float64) {
		a := newAdapt(20, 0, 10, defaultTarget)
		c := &clock{t: time.Unix(1000, 0)}
		start := c.t
		for c.t.Sub(start) <= 60*time.Second {
			e := 30 * int(c.t.Sub(start)/time.Second) // accounted once a second, per block
			a.report(reportOf(e, 0, 0), c.now())
			c.step(every)
		}
		return a, a.fb.Est
	}
	slow, estSlow := run(time.Second)
	fast, estFast := run(100 * time.Millisecond)
	if math.Abs(estSlow-estFast) > 1e-12 || slow.cur.Load() != fast.cur.Load() {
		t.Fatalf("1 s reports: est %.9f m %d; 100 ms reports: est %.9f m %d",
			estSlow, slow.cur.Load(), estFast, fast.cur.Load())
	}
	// 60 s at a 10 s time constant from pmax[5] (the start, halfway between 0 and 10): e^-6 of
	// it, well under what m=1 needs.
	if want := newAdapt(20, 0, 10, defaultTarget).pmax[5] * math.Exp(-6); math.Abs(estSlow-want) > 1e-9 || slow.cur.Load() != 0 {
		t.Fatalf("est %.9f (want %.9f) m %d (want 0)", estSlow, want, slow.cur.Load())
	}
}

// Reports with unchanged counters keep the peer alive (no fallback to max), and the next
// useful sample decays over the whole time since the previous one.
func TestAdaptHeartbeatReports(t *testing.T) {
	a := newAdapt(20, 0, 10, defaultTarget)
	c := &clock{t: time.Unix(1000, 0)}
	a.report(reportOf(0, 0, 0), c.now())
	for i := 0; i < 30; i++ { // 3 s of heartbeats: more than reportsLost
		c.step(100 * time.Millisecond)
		a.report(reportOf(0, 0, 0), c.now())
		if m := a.target(c.now()); m != int(a.cur.Load()) {
			t.Fatalf("heartbeats at %d: target %d, want the chosen m", i, m)
		}
	}
	before := a.fb.Est
	a.report(reportOf(100, 0, 0), c.now())
	if want := before * math.Exp(-0.3); math.Abs(a.fb.Est-want) > 1e-12 {
		t.Fatalf("after 3 s: est %.9f, want %.9f (decay over the whole 3 s)", a.fb.Est, want)
	}
}

// The controller sends max until the first report, then starts halfway between min and max
// (rounded up), and reaches max within about half a second of 15 % loss.
func TestAdaptStartMid(t *testing.T) {
	for _, tc := range []struct{ min, max, mid int }{{0, 10, 5}, {5, 10, 8}, {0, 2, 1}, {3, 3, 3}} {
		a := newAdapt(20, tc.min, tc.max, defaultTarget)
		c := &clock{t: time.Unix(1000, 0)}
		if m := a.target(c.now()); m != tc.max {
			t.Fatalf("%d:%d before any report: m %d, want max %d", tc.min, tc.max, m, tc.max)
		}
		e, l := 0, 0
		a.report(reportOf(e, l, 0), c.now())
		if m := a.target(c.now()); m != tc.mid {
			t.Fatalf("%d:%d after the first report: m %d, want %d", tc.min, tc.max, m, tc.mid)
		}
		for i := 0; i < 5; i++ { // 0.5 s at 5,000 shards/s, 15 % lost
			c.step(reportEvery)
			e += 500
			l += 75
			a.report(reportOf(e, l, 0), c.now())
		}
		if m := a.target(c.now()); m != tc.max {
			t.Fatalf("%d:%d after 0.5 s at 15 %% loss: m %d, want max %d", tc.min, tc.max, m, tc.max)
		}
	}
}
