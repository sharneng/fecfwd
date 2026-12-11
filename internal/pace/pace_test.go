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
	return Config{MaxAge: 30 * ms, MaxBytes: 8 << 20, Floor: 100e6 / 8, X: 2, Burst: 64 << 10}
}

// A steady input below the floor passes at once: no queue, no wait, no escape.
func TestSteadyPassesThrough(t *testing.T) {
	p := New(cfg())
	out := sim(p, steady(0, 50e6/8, 5000), nil)
	if len(out) != 5000 || p.S.Escapes != 0 || p.S.MaxAge > 0 {
		t.Fatalf("sent %d, escapes %d, max wait %v", len(out), p.S.Escapes, p.S.MaxAge)
	}
}

// lateWait is the longest wait of packets sent from t on.
func lateWait(out []sent, t int64) int64 {
	var w int64
	for _, s := range out {
		if s.at >= t {
			w = max(w, s.wait)
		}
	}
	return w
}

// Above the floor too. At the start the input average lags, and the queue term holds waits to
// about MaxAge/2; once the average has risen the budget is X times the input and nothing waits.
// 300 Mbit/s for a second.
func TestSteadyAboveFloor(t *testing.T) {
	c := cfg()
	p := New(c)
	out := sim(p, steady(0, 300e6/8, 26785), nil)
	if p.S.Escapes != 0 || p.S.MaxAge > c.MaxAge/2+ms {
		t.Fatalf("escapes %d, max wait %.1f ms", p.S.Escapes, float64(p.S.MaxAge)/1e6)
	}
	if w := lateWait(out, 300*ms); w > ms/2 {
		t.Errorf("wait after 300 ms: %.2f ms", float64(w)/1e6)
	}
	if len(out) != int(p.S.In) {
		t.Fatalf("sent %d of %d", len(out), p.S.In)
	}
}

// Normal mode: a clump on top of a steady stream leaves within the budget, with no escape. The
// most bytes in any sliding 10 ms window stay within the budget rate plus the burst credit.
func TestClumpSpread(t *testing.T) {
	c := cfg()
	p := New(c)
	base := steady(0, 150e6/8, 13392) // 1 s at 150 Mbit/s
	// At 500 ms, 300 packets (420 kB) within 1 ms: 3.4 Gbit/s.
	in := merge(base, clump(500*ms, 1*ms, 300))
	out := sim(p, in, nil)
	if p.S.Escapes != 0 {
		t.Fatalf("escapes %d", p.S.Escapes)
	}
	// Budget then: 2 × ~(150 Mbit/s + the clump's share) ≈ 360+ Mbit/s; bound it loosely by
	// 2 × the clump-inclusive input rate plus credit, and check it is far below the clump's.
	w := maxWindow(out, 10*ms)
	if lim := int(2*(150e6/8+420e3/0.1)*0.010 + c.Burst + pkt); w > lim {
		t.Errorf("max 10 ms window %d bytes, over %d", w, lim)
	}
	if in := maxWindowTimes(in, 10*ms); w >= in {
		t.Errorf("not smoothed: max 10 ms window %d bytes sent, %d arrived", w, in)
	}
	if p.S.MaxAge > c.MaxAge {
		t.Errorf("max wait %.1f ms over the target", float64(p.S.MaxAge)/1e6)
	}
	t.Logf("10 ms max: arrived %d, sent %d bytes; max wait %.1f ms", maxWindowTimes(in, 10*ms), w, float64(p.S.MaxAge)/1e6)
}

func maxWindowTimes(a []int64, w int64) int {
	s := make([]sent, len(a))
	for i, t := range a {
		s[i] = sent{at: t, size: pkt}
	}
	return maxWindow(s, w)
}

// Escape mode, by age: a clump too big to send within MaxAge at the budget escapes. Every packet
// still leaves (nothing dropped), none waits past MaxAge, and the excess is counted.
func TestEscapeByAge(t *testing.T) {
	c := cfg()
	c.MaxAge = 5 * ms
	p := New(c)
	out := sim(p, clump(0, 1*ms, 2000), nil) // 2.8 MB at once, after idle: budget is the floor
	if len(out) != 2000 {
		t.Fatalf("sent %d of 2000", len(out))
	}
	if p.S.Escapes == 0 || p.S.AgeEscapes != p.S.Escapes || p.S.ExcessPkts == 0 || p.S.ExcessBytes != p.S.ExcessPkts*pkt {
		t.Fatalf("escapes %d (age %d), excess %d pkts %d bytes", p.S.Escapes, p.S.AgeEscapes, p.S.ExcessPkts, p.S.ExcessBytes)
	}
	if p.S.MaxAge > c.MaxAge {
		t.Errorf("max wait %.2f ms, over the target", float64(p.S.MaxAge)/1e6)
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

// After idle the input rate has decayed, so a new chunk starts at the floor plus the credit,
// not behind a near-idle estimate; the estimate then catches up.
func TestIdleThenChunk(t *testing.T) {
	c := cfg()
	p := New(c)
	in := merge(steady(0, 200e6/8, 2000), steady(2000*ms, 200e6/8, 20000)) // 2 s idle between
	out := sim(p, in, nil)
	if p.S.Escapes != 0 || p.S.MaxAge > c.MaxAge/2+ms {
		t.Fatalf("escapes %d, max wait %.1f ms", p.S.Escapes, float64(p.S.MaxAge)/1e6)
	}
	if w := lateWait(out, 2300*ms); w > ms/2 {
		t.Errorf("wait 300 ms into the new chunk: %.2f ms", float64(w)/1e6)
	}
}

// A stall (the process descheduled 50 ms) leaves the head older than MaxAge: on waking it
// escapes, and all is sent; the target is not a guarantee, and nothing is dropped.
func TestStallThenCatchUp(t *testing.T) {
	c := cfg()
	c.MaxAge = 20 * ms
	p := New(c)
	in := steady(0, 300e6/8, 30000)
	out := sim(p, in, [][2]int64{{100 * ms, 150 * ms}})
	if len(out) != len(in) {
		t.Fatalf("sent %d of %d", len(out), len(in))
	}
	if p.S.MaxAge < 50*ms {
		t.Errorf("max wait %.1f ms: the stall should show", float64(p.S.MaxAge)/1e6)
	}
}

// Next never lies past the age target, and is now while there is credit.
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
	if !ok || at <= 0 || at > c.MaxAge {
		t.Fatalf("next %d, %v", at, ok)
	}
	// At that time something is released.
	if k := p.Release(at); k == 0 {
		t.Fatal("nothing due at Next")
	}
}
