package pace

import (
	"math"
	"testing"
)

const (
	ms  = int64(1e6)
	pkt = 1400
)

type sent struct {
	at   int64
	size int
	wait int64
}

// sim runs a pacer the way the encode loop does: it wakes at each arrival and at Next, and
// releases what is due. arrivals are packet times, ns, sorted; stalls make wakes between
// [from, to) happen at to instead (a descheduled process).
func sim(p *Pacer, arrivals []int64, stalls [][2]int64) []sent {
	var out []sent
	var queued []int64
	i := 0
	now := int64(0)
	for i < len(arrivals) || p.Len() > 0 {
		next := int64(math.MaxInt64)
		if i < len(arrivals) {
			next = arrivals[i]
		}
		if at, ok := p.Next(now); ok && at < next {
			next = max(at, now)
		}
		for _, s := range stalls {
			if next >= s[0] && next < s[1] {
				next = s[1]
			}
		}
		now = next
		for i < len(arrivals) && arrivals[i] <= now {
			p.Push(pkt, now) // the loop reads it now, even if it arrived during a stall
			queued = append(queued, now)
			i++
		}
		k := p.Release(now)
		for j := 0; j < k; j++ {
			out = append(out, sent{now, pkt, now - queued[j]})
		}
		queued = queued[k:]
	}
	return out
}

// steady returns n packets at rate bytes/s from t0.
func steady(t0 int64, rate float64, n int) []int64 {
	var a []int64
	for j := 0; j < n; j++ {
		a = append(a, t0+int64(float64(j)*pkt/rate*1e9))
	}
	return a
}

// clump returns n packets within d from t0.
func clump(t0, d int64, n int) []int64 {
	var a []int64
	for j := 0; j < n; j++ {
		a = append(a, t0+d*int64(j)/int64(n))
	}
	return a
}

func merge(a, b []int64) []int64 {
	out := make([]int64, 0, len(a)+len(b))
	i, j := 0, 0
	for i < len(a) || j < len(b) {
		if j == len(b) || i < len(a) && a[i] <= b[j] {
			out = append(out, a[i])
			i++
		} else {
			out = append(out, b[j])
			j++
		}
	}
	return out
}

// maxWindow is the most bytes sent in any window of w ns (sliding, not binned).
func maxWindow(s []sent, w int64) int {
	best, sum, lo := 0, 0, 0
	for hi := range s {
		sum += s[hi].size
		for s[hi].at-s[lo].at >= w {
			sum -= s[lo].size
			lo++
		}
		best = max(best, sum)
	}
	return best
}

func cfg() Config {
	return Config{Rate: 500e6 / 8, Burst: 16 << 10, MaxAge: 100 * ms, MaxBytes: 8 << 20}
}

func mbps(bytes int, w int64) float64 { return float64(bytes) * 8 / (float64(w) / 1e9) / 1e6 }

// A steady input below the ceiling passes at once: no queue to speak of, no escape.
func TestSteadyBelowCeiling(t *testing.T) {
	p := New(cfg())
	out := sim(p, steady(0, 300e6/8, 20000), nil)
	if len(out) != 20000 || p.S.Escapes != 0 || p.S.MaxAge > ms/10 {
		t.Fatalf("sent %d, escapes %d, max wait %.3f ms", len(out), p.S.Escapes, float64(p.S.MaxAge)/1e6)
	}
}

// Normal mode: a clump at ~3 Gbit/s on top of a steady stream leaves at the ceiling. No sliding
// 10 ms window exceeds the ceiling plus the burst credit and one packet, and no packet escapes.
func TestClumpAtCeiling(t *testing.T) {
	c := cfg()
	p := New(c)
	base := steady(0, 150e6/8, 13392)            // 1 s at 150 Mbit/s
	in := merge(base, clump(500*ms, 2*ms, 1500)) // 2.1 MB within 2 ms
	out := sim(p, in, nil)
	if len(out) != len(in) || p.S.Escapes != 0 {
		t.Fatalf("sent %d of %d, escapes %d", len(out), len(in), p.S.Escapes)
	}
	w := maxWindow(out, 10*ms)
	if lim := int(c.Rate*0.010+c.Burst) + pkt; w > lim {
		t.Errorf("max 10 ms window %d bytes (%.0f Mbit/s), over %d", w, mbps(w, 10*ms), lim)
	}
	t.Logf("10 ms max: arrived %.0f, sent %.0f Mbit/s; max wait %.1f ms",
		mbps(maxWindowTimes(in, 10*ms), 10*ms), mbps(w, 10*ms), float64(p.S.MaxAge)/1e6)
}

func maxWindowTimes(a []int64, w int64) int {
	s := make([]sent, len(a))
	for i, t := range a {
		s[i] = sent{at: t, size: pkt}
	}
	return maxWindow(s, w)
}

// Escape mode, by age: input above the ceiling for long enough queues past MaxAge. Every packet
// still leaves (nothing dropped), none waits past MaxAge, the excess is counted, and normal mode
// keeps to the ceiling: escapes take no credit.
func TestEscapeByAge(t *testing.T) {
	c := cfg()
	c.MaxAge = 20 * ms
	p := New(c)
	in := steady(0, 800e6/8, 30000) // ~420 ms at 800 Mbit/s against 500
	out := sim(p, in, nil)
	if len(out) != len(in) {
		t.Fatalf("sent %d of %d", len(out), len(in))
	}
	if p.S.Escapes == 0 || p.S.AgeEscapes != p.S.Escapes || p.S.ExcessPkts == 0 || p.S.ExcessBytes != p.S.ExcessPkts*pkt {
		t.Fatalf("escapes %d (age %d), excess %d pkts %d bytes", p.S.Escapes, p.S.AgeEscapes, p.S.ExcessPkts, p.S.ExcessBytes)
	}
	if p.S.MaxAge > c.MaxAge {
		t.Errorf("max wait %.2f ms, over the bound", float64(p.S.MaxAge)/1e6)
	}
	// Normal-mode bytes over the run match the ceiling (escapes ride on top).
	span := out[len(out)-1].at - out[0].at
	normal := int(p.S.OutBytes - p.S.ExcessBytes)
	if lim := int(c.Rate*float64(span)/1e9+c.Burst) + pkt; normal > lim {
		t.Errorf("normal mode sent %d bytes in %.1f ms, over the ceiling's %d", normal, float64(span)/1e6, lim)
	}
}

// Escape mode, by size: a queue over MaxBytes sends its excess at once.
func TestEscapeBySize(t *testing.T) {
	c := cfg()
	c.MaxBytes = 100 * pkt
	p := New(c)
	for j := 0; j < 500; j++ {
		p.Push(pkt, 0)
	}
	k := p.Release(0)
	if p.Bytes() > c.MaxBytes || p.S.Escapes != 1 || p.S.AgeEscapes != 0 {
		t.Fatalf("queue %d bytes, escapes %d (age %d)", p.Bytes(), p.S.Escapes, p.S.AgeEscapes)
	}
	if int(p.S.ExcessPkts) != 500-100-(k-int(p.S.ExcessPkts)) {
		t.Fatalf("released %d, excess %d", k, p.S.ExcessPkts)
	}
}

// After idle the credit is back to Burst, no more: a new clump starts at the ceiling.
func TestIdleThenClump(t *testing.T) {
	c := cfg()
	p := New(c)
	in := merge(clump(0, ms, 500), clump(2000*ms, ms, 500))
	out := sim(p, in, nil)
	var second []sent
	for _, x := range out {
		if x.at >= 2000*ms {
			second = append(second, x)
		}
	}
	if w := maxWindow(second, 10*ms); w > int(c.Rate*0.010+c.Burst)+pkt {
		t.Errorf("after idle: max 10 ms window %.0f Mbit/s", mbps(w, 10*ms))
	}
}

// A stall (the process descheduled 145 ms) while a backlog is queued leaves its head older than
// MaxAge: on waking the overdue packets escape, and all is sent; the bound is a target, and
// nothing is dropped. (Packets that arrive during the stall wait in the socket, unseen: their
// age starts when the loop reads them.)
func TestStallThenCatchUp(t *testing.T) {
	c := cfg()
	p := New(c)
	in := merge(clump(0, ms, 3000), steady(2*ms, 300e6/8, 20000)) // 4.2 MB backlog: ~67 ms at the ceiling
	out := sim(p, in, [][2]int64{{5 * ms, 150 * ms}})
	if len(out) != len(in) {
		t.Fatalf("sent %d of %d", len(out), len(in))
	}
	if p.S.MaxAge < 145*ms || p.S.AgeEscapes == 0 {
		t.Errorf("max wait %.1f ms, age escapes %d: the stall should show", float64(p.S.MaxAge)/1e6, p.S.AgeEscapes)
	}
}

// Next is when the credit is back (at least minStep ahead), never past the age bound.
func TestNext(t *testing.T) {
	c := cfg()
	p := New(c)
	if _, ok := p.Next(0); ok {
		t.Fatal("empty queue has a next")
	}
	for j := 0; j < 200; j++ {
		p.Push(pkt, 0)
	}
	p.Release(0)
	at, ok := p.Next(0)
	if !ok || at < minStep || at > c.MaxAge {
		t.Fatalf("next %d, %v", at, ok)
	}
	if k := p.Release(at); k == 0 {
		t.Fatal("nothing due at Next")
	}
	want := int64(math.Ceil(-p.tokens / c.Rate * 1e9))
	if at2, _ := p.Next(at); at2 != at+max(want, minStep) {
		t.Fatalf("next %d, want %d", at2, at+max(want, minStep))
	}
}

func TestCharge(t *testing.T) {
	if Charge(1000, 0) != 1028 || Charge(1000, 18) != 1046 {
		t.Fatal(Charge(1000, 0), Charge(1000, 18))
	}
}

// Release reasons (issue #44): every released packet is on credit, an age escape (its own age at
// least MaxAge) or a size escape; the counts add up, and ReplayDetail's flags agree with them.
func TestReleaseReasons(t *testing.T) {
	c := Config{Rate: 1e6, Burst: 2 * pkt, MaxAge: 10 * ms, MaxBytes: 20 * pkt}
	var at []int64
	var size []int
	for i := 0; i < 400; i++ { // bursts of 40 every 30 ms: over MaxBytes and over MaxAge
		at = append(at, int64(i/40)*30*ms)
		size = append(size, pkt)
	}
	rel, esc, p := ReplayDetail(c, at, size)
	s := p.S
	if s.Funded+s.AgePkts+s.SizePkts != s.Out || s.Out != 400 {
		t.Fatalf("funded %d age %d size %d, out %d", s.Funded, s.AgePkts, s.SizePkts, s.Out)
	}
	if s.AgePkts == 0 || s.SizePkts == 0 || s.Funded == 0 {
		t.Fatalf("fixture misses a reason: %+v", s)
	}
	if s.ExcessPkts != s.AgePkts+s.SizePkts {
		t.Fatalf("excess %d, escaped %d", s.ExcessPkts, s.AgePkts+s.SizePkts)
	}
	var na, ns, nf uint64
	for i := range rel {
		switch {
		case !esc[i]:
			nf++
		case rel[i]-at[i] >= c.MaxAge:
			na++
		default:
			ns++
		}
	}
	if nf != s.Funded || na != s.AgePkts || ns != s.SizePkts {
		t.Fatalf("flags: credit %d age %d size %d, stats %d %d %d", nf, na, ns, s.Funded, s.AgePkts, s.SizePkts)
	}
	r2, _ := Replay(c, at, size)
	for i := range r2 {
		if r2[i] != rel[i] {
			t.Fatalf("Replay and ReplayDetail differ at %d", i)
		}
	}
}

// Backlog time and credit clipped while backlogged (issue #44).
func TestBacklogAndClipped(t *testing.T) {
	c := Config{Rate: 1e9 / 8, Burst: 16 << 10, MaxAge: 100 * ms, MaxBytes: 8 << 20} // 125 bytes/µs
	// Idle for a second, then one push just before Release: nothing is lost to the cap.
	p := newDetail(c)
	p.Release(0)
	p.Push(pkt, 1000*ms)
	p.Release(1000 * ms)
	if p.S.Clipped != 0 || p.S.Backlog != 0 {
		t.Fatalf("idle then push: clipped %v, backlog %d", p.S.Clipped, p.S.Backlog)
	}
	// A backlogged gap: the burst is spent (tokens below zero) and the loop stalls for 1 ms while
	// packets wait: 125 000 bytes accrue, of which the cap keeps only up to Burst.
	p = newDetail(c)
	for i := 0; i < 40; i++ {
		p.Push(pkt, 0)
	}
	p.Release(0) // spends the burst: tokens below zero
	tok := p.tokens
	if tok >= 0 || p.Len() == 0 {
		t.Fatalf("fixture: tokens %v, queue %d", tok, p.Len())
	}
	p.Release(1 * ms)
	want := math.Max(0, tok+125_000-c.Burst)
	if math.Abs(p.S.Clipped-want) > 1e-6 {
		t.Fatalf("clipped %v, want %v", p.S.Clipped, want)
	}
	// Partly idle: credit capped while empty is no loss, from the push on it is.
	p = newDetail(c)
	p.Release(0)
	p.Push(pkt, 5*ms) // empty for 5 ms (credit already full), backlogged after
	p.Release(6 * ms)
	if want := 125_000.0; math.Abs(p.S.Clipped-want) > 1e-6 {
		t.Fatalf("partly idle: clipped %v, want %v", p.S.Clipped, want)
	}
	// Backlog: from the push that filled the empty queue to the Release that emptied it.
	if p.S.Backlog != 1*ms || p.BacklogAt(7*ms) != 1*ms {
		t.Fatalf("backlog %d, at 7 ms %d", p.S.Backlog, p.BacklogAt(7*ms))
	}
	p.Push(pkt, 8*ms)
	if p.BacklogAt(9*ms) != 2*ms {
		t.Fatalf("open backlog at 9 ms %d", p.BacklogAt(9*ms))
	}
}

// The clipped split without the lastT shortcut: a push between refills splits [lastT, now].
func TestClippedSplit(t *testing.T) {
	c := Config{Rate: 1e9 / 8, Burst: 16 << 10, MaxAge: 100 * ms, MaxBytes: 8 << 20}
	p := newDetail(c)
	p.Push(20000, 0)
	p.Release(0) // tokens 16384 - 20000 = -3616, queue empty
	p.Push(pkt, 1*ms)
	p.Release(2 * ms)
	// [0, 1 ms) empty: -3616 + 125000 capped to 16384. [1 ms, 2 ms) backlogged: +125000, all over.
	if want := 125_000.0; math.Abs(p.S.Clipped-want) > 1e-6 {
		t.Fatalf("clipped %v, want %v", p.S.Clipped, want)
	}
}

func newDetail(c Config) *Pacer {
	p := New(c)
	p.Detail = true
	return p
}

// Without Detail the pacer counts none of the #44 observations, and paces the same.
func TestDetailOff(t *testing.T) {
	c := Config{Rate: 1e6, Burst: 3000, MaxAge: 5e6, MaxBytes: 6000}
	var at []int64
	var size []int
	for i := 0; i < 400; i++ {
		at = append(at, int64(i/8)*1e6) // clumps of 8 every ms, above the rate
		size = append(size, 1000)
	}
	rel, p := Replay(c, at, size)
	relD, esc, pd := ReplayDetail(c, at, size)
	if len(rel) != len(relD) {
		t.Fatalf("released %d without Detail, %d with", len(rel), len(relD))
	}
	for i := range rel {
		if rel[i] != relD[i] {
			t.Fatalf("packet %d released at %d without Detail, %d with", i, rel[i], relD[i])
		}
	}
	z := p.S
	if z.Funded|z.FundedBytes|z.AgePkts|z.SizePkts != 0 || z.Backlog != 0 || z.Clipped != 0 || p.BacklogAt(at[len(at)-1]) != 0 {
		t.Errorf("Detail off counted %+v", z)
	}
	if pd.S.AgePkts+pd.S.SizePkts == 0 || pd.S.Clipped != 0 && pd.S.Backlog == 0 || pd.S.Funded == 0 {
		t.Errorf("fixture exercises too little: %+v", pd.S)
	}
	if esc == nil || p.S.Out != pd.S.Out || p.S.ExcessPkts != pd.S.ExcessPkts {
		t.Errorf("escaped %v; out %d/%d excess %d/%d", esc == nil, p.S.Out, pd.S.Out, p.S.ExcessPkts, pd.S.ExcessPkts)
	}
}
