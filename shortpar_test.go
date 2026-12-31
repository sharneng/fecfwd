package main

import (
	"fmt"
	"math"
	"math/rand/v2"
	"sync"
	"testing"
	"time"

	fm "github.com/sharneng/fecfwd/internal/fecmodel"
	"github.com/sharneng/fecfwd/internal/tracejoin"
)

// Short-block parity bound, short-target (issue #31).

// The failed-block model counts blocks, not data: at 16.7% loss, 4 data + 5 parity loses about
// 0.078% of data but fails 0.115% of blocks, so a 0.1% failed-block goal needs 6.
func TestShortFailedModel(t *testing.T) {
	const p = 0.167
	if r := residual(4, 5, p); math.Abs(r-0.00078) > 0.00002 {
		t.Errorf("residual(4, 5) = %.5f%%, want about 0.078%%", 100*r)
	}
	if f := failed(4, 5, p); math.Abs(f-0.00115) > 0.00002 {
		t.Errorf("failed(4, 5) = %.5f%%, want about 0.115%%", 100*f)
	}
	if f := failed(4, 20, 0.9); math.Abs(f-0.7857) > 0.0001 {
		t.Errorf("failed(4, 20) at 90%% = %.4f, want 0.7857", f)
	}
	// One data packet fails only when all three packets are lost.
	if f := failed(1, 2, p); math.Abs(f-p*p*p) > 1e-12 {
		t.Errorf("failed(1, 2) = %g, want p³ = %g", f, p*p*p)
	}
	a := newAdapt(20, 0, 20, defaultTarget)
	a.setShortEps(0.001)
	want := map[int]int{1: 3, 2: 4, 3: 5, 4: 6, 18: 12, 19: 12}
	for k, m := range want {
		if got := a.shortMin(k, p); got != m {
			t.Errorf("mε(%d) at 16.7%% = %d, want %d", k, got, m)
		}
	}
	// It binds beyond k = 4: at the full-block t the 0.1% target picks, proportional parity is
	// below mε for every k up to 18 (issue #31, third review).
	tf := a.pick(p)
	if tf != 12 {
		t.Fatalf("full-block t at 16.7%% = %d, want 12", tf)
	}
	for k := 1; k <= 18; k++ {
		if prop := (tf*k + 19) / 20; prop >= a.shortMin(k, p) {
			t.Errorf("k %d: proportional %d not below mε %d", k, prop, a.shortMin(k, p))
		}
	}
	// Exactly the smallest m that meets the goal, else max.
	for k := 1; k < 20; k++ {
		for _, q := range []float64{0.001, 0.05, 0.167, 0.35, 0.55, 0.9} {
			m := a.shortMin(k, q)
			if m < a.max && failed(k, m, q) > 0.001*(1+1e-9) {
				t.Fatalf("k %d p %v: mε %d fails %g", k, q, m, failed(k, m, q))
			}
			if m > 0 && failed(k, m-1, q) <= 0.001*(1-1e-9) {
				t.Fatalf("k %d p %v: mε %d not the smallest", k, q, m)
			}
		}
	}
}

// shortRig is an adaptive 20:0:20 encoder with short-min 2 on a test clock.
type shortRig struct {
	c  *clock
	a  *adapt
	e  *encoder
	p  *pool
	ev int // report counters
	lv int
}

func newShortRig(eps float64) *shortRig {
	r := &shortRig{c: &clock{time.Unix(1e9, 0)}, p: &pool{}}
	r.a = newAdapt(20, 0, 20, defaultTarget)
	r.a.setShortEps(eps)
	r.e = newEncoder(20, 0, 7, r.p, r.a)
	r.e.minpar = 2
	r.e.now = r.c.now
	return r
}

// report sends a report of n more shards expected, lost at rate p (rounded), at the clock's time.
func (r *shortRig) report(n int, p float64) {
	r.ev += n
	r.lv += int(math.Round(float64(n) * p))
	r.a.report(reportOf(r.ev, r.lv, 0), r.c.now())
}

// block sends k data packets, waiting hold between opening and closing (the timeout), and
// returns the parity count of the block.
func (r *shortRig) block(k int, hold time.Duration, between func()) int {
	par := 0
	emit := func(b []byte) {
		if b[0] == tParity {
			par++
		}
	}
	for i := 0; i < k; i++ {
		b := r.p.get()
		n := copy(b[hdrLen:], "x")
		r.e.add(b, n, emit)
		if i == 0 {
			r.c.step(hold)
			if between != nil {
				between()
			}
		}
	}
	r.e.flush(emit)
	r.p.release()
	return par
}

// settle feeds valid reports at loss p until the estimate is close to it.
func (r *shortRig) settle(p float64) {
	r.report(1000, 0) // baseline
	for i := 0; i < 60; i++ {
		r.c.step(reportEvery)
		r.report(1000, p)
	}
}

// With short-target off the encoder gives exactly parityCount; with it on, never less, and never
// more where the bound doesn't apply: t = 0 (no parity), full blocks.
func TestShortBoundEquivalence(t *testing.T) {
	for _, eps := range []float64{0, 0.001} {
		r := newShortRig(eps)
		r.settle(0.167)
		tg := r.a.target(r.c.now())
		for k := 1; k <= 20; k++ {
			got := r.block(k, time.Millisecond, nil)
			base := parityCount(tg, k, 20, 2, 20)
			switch {
			case eps == 0 && got != base:
				t.Errorf("off, k %d: m %d, want parityCount %d", k, got, base)
			case eps > 0 && k == 20 && got != base:
				t.Errorf("on, full block: m %d, want %d", got, base)
			case eps > 0 && k < 20 && got != max(base, r.a.shortMin(k, r.a.fb.Est)):
				t.Errorf("on, k %d: m %d, want max(%d, mε %d)", k, got, base, r.a.shortMin(k, r.a.fb.Est))
			}
		}
	}
	// t = 0: a clean path brings the target to min 0; no parity, bound or not.
	r := newShortRig(0.001)
	r.settle(0)
	for i := 0; i < 1000 && r.a.target(r.c.now()) > 0; i++ {
		r.c.step(reportEvery)
		r.report(1000, 0)
	}
	if tg := r.a.target(r.c.now()); tg != 0 {
		t.Fatalf("clean: target %d, want 0", tg)
	}
	if got := r.block(1, time.Millisecond, nil); got != 0 {
		t.Fatalf("t = 0 with short-target: %d parity, want 0", got)
	}
}

// An explicit short-min still applies when mε is smaller.
func TestShortBoundKeepsMinPar(t *testing.T) {
	r := newShortRig(0.001)
	r.e.minpar = 4
	r.settle(0.0005)
	if me := r.a.shortMin(1, r.a.fb.Est); me >= 4 {
		t.Fatalf("mε(1) %d at low loss, want below the floor 4", me)
	}
	if got := r.block(1, time.Millisecond, nil); got != 4 {
		t.Fatalf("k 1: m %d, want short-min 4", got)
	}
}

// Best effort: a goal that no m up to max meets gives max, though parityCount gives 4.
func TestShortBoundCap(t *testing.T) {
	r := newShortRig(0.001)
	r.settle(0.9)
	if tg := r.a.target(r.c.now()); tg != 20 || parityCount(tg, 4, 20, 2, 20) != 4 {
		t.Fatalf("at 90%%: target %d, want max 20 with parityCount 4", tg)
	}
	if got := r.block(4, time.Millisecond, nil); got != 20 {
		t.Fatalf("k 4 at 90%%: m %d, want max 20", got)
	}
}

// When the estimate counts as available, case by case.
func TestShortBoundAvailability(t *testing.T) {
	const p = 0.167
	r := newShortRig(0.001)
	base := func(k int) int { return parityCount(r.a.target(r.e.opened), k, 20, 2, 20) }

	// Startup: no report yet. t = max (no reports), no bound.
	if got := r.block(1, time.Millisecond, nil); got != base(1) || got != 2 {
		t.Fatalf("startup: m %d, want %d", got, base(1))
	}
	// The first report is a baseline only: still no bound.
	r.report(1000, 0)
	if r.a.short.Load() != nil {
		t.Fatal("baseline report published a bound")
	}
	if got := r.block(1, time.Millisecond, nil); got != base(1) {
		t.Fatalf("after baseline: m %d, want %d", got, base(1))
	}
	// Valid deltas: the bound applies.
	for i := 0; i < 60; i++ {
		r.c.step(reportEvery)
		r.report(1000, p)
	}
	me := r.a.shortMin(1, r.a.fb.Est)
	if got := r.block(1, time.Millisecond, nil); got != me || me <= base(1) {
		t.Fatalf("valid estimate: m %d, want mε %d above %d", got, me, base(1))
	}

	// Expiry at close, no report in between: opened just before reportsLost, closed just after.
	// t is the current target (fresh by the open time), not max; the bound is off.
	r.c.step(reportsLost - time.Millisecond)
	cur := int(r.a.cur.Load())
	if cur == r.a.max {
		t.Fatalf("cur already max (%d): the case can't tell t = cur from t = max", cur)
	}
	got := r.block(3, 2*time.Millisecond, nil)
	if want := parityCount(cur, 3, 20, 2, 20); got != want {
		t.Fatalf("expiry at close: m %d, want parityCount(cur %d) = %d", got, cur, want)
	}
	// A block opened after reportsLost: t = max, proportional, no bound.
	got = r.block(3, time.Millisecond, nil)
	if want := parityCount(20, 3, 20, 2, 20); got != want || r.a.shortMin(3, r.a.fb.Est) <= want {
		t.Fatalf("in the gap: m %d, want t = max proportional %d (below mε %d)", got, want, r.a.shortMin(3, r.a.fb.Est))
	}

	// The first report after the gap is a baseline only: no bound, t back to cur.
	r.c.step(time.Second)
	r.report(1000, 0)
	if got := r.block(1, time.Millisecond, nil); got != base(1) || got >= me {
		t.Fatalf("baseline after gap: m %d, want %d without the bound", got, base(1))
	}
	// Recovery: the next valid delta brings the bound back.
	r.c.step(reportEvery)
	r.report(1000, p)
	if got, me := r.block(1, time.Millisecond, nil), r.a.shortMin(1, r.a.fb.Est); got != max(base(1), me) || got <= base(1) {
		t.Fatalf("recovery: m %d, want mε %d", got, me)
	}
	// Reports carrying no new shards keep a valid bound current past reportsLost.
	for i := 0; i < 30; i++ {
		r.c.step(reportEvery)
		r.a.report(reportOf(r.ev, r.lv, 0), r.c.now())
	}
	if got := r.block(1, time.Millisecond, nil); got <= base(1) {
		t.Fatalf("heartbeat reports: m %d, bound lost", got)
	}
}

// Compatibility: t is the target read at close (target(e.opened)), so a report between a block's
// open and its close changes its count, with or without short-target.
func TestShortIntervening(t *testing.T) {
	for _, eps := range []float64{0, 0.001} {
		r := newShortRig(eps)
		r.settle(0.02)
		before := int(r.a.cur.Load())
		got := r.block(19, time.Millisecond, func() {
			for i := 0; i < 20; i++ {
				r.c.step(reportEvery / 50)
				r.report(1000, 0.3)
			}
		})
		after := int(r.a.cur.Load())
		if after <= before {
			t.Fatalf("eps %v: loss step didn't raise cur (%d -> %d)", eps, before, after)
		}
		want := parityCount(after, 19, 20, 2, 20)
		if eps > 0 {
			want = max(want, r.a.shortMin(19, r.a.fb.Est))
		}
		if got != want {
			t.Fatalf("eps %v: m %d, want %d from the target at close (%d, was %d at open)", eps, got, want, after, before)
		}
	}
}

// The bound is published by the decode goroutine and read by the encode goroutine (go test -race).
func TestShortBoundConcurrent(t *testing.T) {
	a := newAdapt(20, 0, 20, defaultTarget)
	a.setShortEps(0.001)
	start := time.Unix(1e9, 0)
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		e, l := 0, 0
		for i := 0; i < 2000; i++ {
			e += 1000
			l += 100 + i%100
			a.report(reportOf(e, l, 0), start.Add(time.Duration(i)*reportEvery))
		}
	}()
	p := &pool{}
	enc := newEncoder(20, 0, 7, p, a)
	enc.minpar = 2
	n := 0
	enc.now = func() time.Time { n++; return start.Add(time.Duration(n) * time.Millisecond) }
	for i := 0; i < 20000; i++ {
		b := p.get()
		enc.add(b, copy(b[hdrLen:], "x"), func([]byte) {})
		if i%3 == 0 {
			enc.flush(func([]byte) {})
		}
		p.release()
	}
	wg.Wait()
}

// fectrace's replay (tracejoin.LiveEstimate) sees the same estimate, and the same freshness,
// as the sender's bound: same reports, same close times, gaps and wraps included.
func TestShortReplayMatchesSender(t *testing.T) {
	rng := rand.New(rand.NewPCG(1, 31))
	a := newAdapt(20, 0, 20, defaultTarget)
	a.setShortEps(0.001)
	// Reports: mostly every 50-150 ms, some after gaps past reportsLost, some with nothing new,
	// some with implausible jumps (resync).
	r := &tracejoin.Result{}
	at, e, l := time.Unix(1e9, 0), 0, 0
	var times []time.Time
	for i := 0; i < 3000; i++ {
		switch x := rng.IntN(100); {
		case x < 2:
			at = at.Add(reportsLost + time.Duration(rng.IntN(3000))*time.Millisecond)
		case x < 4:
			e += 40000
		}
		at = at.Add(time.Duration(50+rng.IntN(100)) * time.Millisecond)
		n := rng.IntN(3) * 500
		e += n
		l += int(float64(n) * 0.25 * rng.Float64())
		times = append(times, at)
		r.ReportLog = append(r.ReportLog, tracejoin.ReportRx{At: at.UnixMicro(), E: uint16(e), L: uint16(l)})
	}
	// After each report, a block closes before the next one, and the sender's bound is noted.
	var closes []int64
	var want [][]int
	for i, rp := range r.ReportLog {
		a.report(reportOf(int(rp.E), int(rp.L), 0), times[i])
		if i+1 == len(times) {
			break
		}
		c := times[i].Add(time.Duration(rng.Int64N(int64(times[i+1].Sub(times[i])))))
		closes = append(closes, c.UnixMicro())
		var row []int
		for k := 1; k < 20; k++ {
			row = append(row, a.shortBound(k, c))
		}
		want = append(want, row)
	}
	est, fresh := tracejoin.LiveEstimate(r, closes, a.pmax[(a.min+a.max+1)/2])
	tbl := fm.NewShortTable(20, 20, 0.001)
	nFresh := 0
	for i := range closes {
		if fresh[i] {
			nFresh++
		}
		for k := 1; k < 20; k++ {
			got := 0
			if fresh[i] {
				got = tbl.Min(k, est[i])
			}
			if got != want[i][k-1] {
				t.Fatalf("close %d k %d: replay bound %d (fresh %v est %v), sender %d", i, k, got, fresh[i], est[i], want[i][k-1])
			}
		}
	}
	if nFresh < 1000 || nFresh == len(closes) {
		t.Fatalf("%d of %d closes fresh: the sequence doesn't exercise both", nFresh, len(closes))
	}
}

// The replay starts its estimator where the sender does.
func TestShortReplayStart(t *testing.T) {
	for _, f := range [][3]int{{20, 0, 20}, {20, 2, 9}, {10, 1, 4}} {
		e, err := tracejoin.StartEstimate(fmt.Sprintf("%d:%d:%d", f[0], f[1], f[2]), "0.1")
		if want := newAdapt(f[0], f[1], f[2], 0.001).fb.Est; err != nil || e != want {
			t.Fatalf("%v: replay starts at %v (%v), sender at %v", f, e, err, want)
		}
	}
}

// Server sessions share the table built once in main: a new session builds nothing (it is
// created on the receive loop, so building there would stall every session).
func TestShortTableShared(t *testing.T) {
	defer func(tb fm.ShortTable) { shortTbl = tb }(shortTbl)
	t.Cleanup(setConf(func(s *settings) { s.shortEps = 0.1 }))
	shortTbl = fm.NewShortTable(20, 20, 0.001)
	a, b := adaptFor(20, 0, 20), adaptFor(20, 0, 20)
	if a.eps != 0.001 || &a.pfail[1][0] != &shortTbl[1][0] || &b.pfail[1][0] != &shortTbl[1][0] {
		t.Fatal("sessions don't share the startup table")
	}
	if n := testing.AllocsPerRun(10, func() { adaptFor(20, 0, 20) }); n > 20 {
		t.Fatalf("adaptFor allocates %v times: building a table?", n)
	}
}
