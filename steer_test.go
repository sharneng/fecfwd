package main

import (
	"math/rand/v2"
	"testing"
	"time"
)

// uneven: mean loss p in runs of 1.35 packets, at 0.62·p most of the time and at 45 % for
// stretches of 220 packets (~40 ms at 5,000/s), as measured paths lose more unevenly than at random.
func uneven(p float64) channel {
	const hi, n, run = 0.45, 220, 1.35
	calm := 0.62 * p
	f := (p - calm) / (hi - calm)
	i, q, lost := 0, calm, false
	return func(float64) bool {
		if i++; i%n == 1 {
			q = calm
			if rand.Float64() < f {
				q = hi
			}
		}
		if lost {
			lost = rand.Float64() >= 1/run
		} else {
			lost = rand.Float64() < q/run/(1-q)
		}
		return lost
	}
}

// -steer (issue #82), encoder to controller and back: the data lost after repair averages the
// target for random and uneven loss, where -target alone leaves far less of it at more parity.
func TestSteerClosedLoop(t *testing.T) {
	if testing.Short() {
		t.Skip("slow")
	}
	defer func(s bool, g float64) { *fSteer, *fTarget = s, g }(*fSteer, *fTarget)
	for _, c := range []struct {
		name string
		ch   func() channel
		goal float64 // %
		pps  int
		o    loopOpts
	}{
		{"random 3%", func() channel { return randomLoss(0.03) }, 1, 5000, loopOpts{}},
		{"random 8.5%", func() channel { return randomLoss(0.085) }, 0.1, 5000, loopOpts{}},
		{"random 8.5%", func() channel { return randomLoss(0.085) }, 1, 5000, loopOpts{}},
		{"random 8.5%", func() channel { return randomLoss(0.085) }, 2, 5000, loopOpts{}},
		{"uneven 4%", func() channel { return uneven(0.04) }, 1, 5000, loopOpts{}},
		{"uneven 9%", func() channel { return uneven(0.09) }, 1, 5000, loopOpts{}},
		{"uneven 9%", func() channel { return uneven(0.09) }, 2, 5000, loopOpts{}},
		// PR #83 review: short blocks with a parity floor, reports 200 ms old; and a high rate with
		// most reports lost, so one covers thousands of packets.
		{"short blocks", func() channel { return randomLoss(0.2) }, 1, 5000, loopOpts{short: 3, minpar: 2, delay: 200 * time.Millisecond}},
		{"few reports", func() channel { return uneven(0.09) }, 2, 20000, loopOpts{delay: 200 * time.Millisecond, reportLoss: 0.7}},
	} {
		*fTarget = c.goal
		warm, dur := time.Minute, 4*time.Minute
		if c.pps > 5000 {
			dur = time.Minute
		}
		if c.goal < 1 { // 20 packets lost at 0.1 % take 4 s
			warm, dur = 3*time.Minute, 5*time.Minute
		}
		*fSteer = false
		r0, m0 := closedLoopWith(t, 20, 0, 25, c.ch(), c.pps, warm, dur, c.o)
		*fSteer = true
		r, m := closedLoopWith(t, 20, 0, 25, c.ch(), c.pps, warm, dur, c.o)
		t.Logf("%-12s target %.1f%%: steered %.3f%% lost, avg m %.1f | not steered %.3f%%, %.1f", c.name, c.goal, 100*r, m, 100*r0, m0)
		if q := 100 * r / c.goal; q < 0.75 || q > 1.25 {
			t.Errorf("%s: %.3f%% lost after repair, want %.1f%% ±25%%", c.name, 100*r, c.goal)
		}
		if m >= m0 {
			t.Errorf("%s: avg m %.1f, not steered %.1f", c.name, m, m0)
		}
	}
}

// When loss goes from 2 to 15 %, m gets to what the model asks for as soon as without -steer, though
// it starts lower. Both controllers see the same losses, packet by packet. A clean path goes to min.
func TestSteerStep(t *testing.T) {
	const goal, k, runs, stepAt = 0.01, 20, 100, 300_000
	run := func(seed uint64, steer bool) (pre int, after, lost float64) {
		rng := rand.New(rand.NewPCG(seed, 82))
		a := newAdapt(k, 0, 25, goal)
		if steer {
			a.setSteer()
		}
		now := time.Unix(1e9, 0)
		var e, l, u, d, u0, d0 int
		for tick := 1; ; tick++ {
			for sent := 0; sent < 500; {
				n, x, xd := k+int(a.cur.Load()), 0, 0
				for j := 0; j < n; j++ {
					p := 0.02
					if e+j >= stepAt {
						p = 0.15
					}
					if rng.Float64() < p {
						x++
						if j < k {
							xd++
						}
					}
				}
				if e < stepAt {
					pre, u0, d0 = int(a.cur.Load()), u, d
				}
				e, l, d, sent = e+n, l+x, d+k, sent+n
				if x > n-k {
					u += xd
				}
			}
			now = now.Add(reportEvery)
			a.report(reportOf(e, l, u), now)
			since := float64(e-stepAt) / 5000 // s
			if after == 0 && e > stepAt && int(a.cur.Load()) >= a.pick(0.15) {
				after = since
			}
			if after > 0 && since >= 2 {
				return pre, after, float64(u-u0) / float64(d-d0)
			}
		}
	}
	var pre, after, lost [2]float64
	for i := uint64(0); i < runs; i++ {
		for j, steer := range []bool{false, true} {
			p, s, l := run(i, steer)
			pre[j] += float64(p) / runs
			after[j] += s / runs
			lost[j] += l / runs
		}
	}
	t.Logf("2 -> 15 %%: steered from m %.1f in %.2f s, %.2f%% lost in the first 2 s; not steered from %.1f in %.2f s, %.2f%%",
		pre[1], after[1], 100*lost[1], pre[0], after[0], 100*lost[0])
	if after[1] > after[0]+0.05 { // half a report
		t.Errorf("steered %.2f s, not steered %.2f s", after[1], after[0])
	}

	a := newAdapt(k, 0, 25, goal)
	a.setSteer()
	for i := 0; i <= 600; i++ {
		a.report(reportOf(500*i, 0, 0), time.Unix(1e9, 0).Add(time.Duration(i)*reportEvery))
	}
	if m := a.cur.Load(); m != 0 {
		t.Errorf("a minute without loss: m %d", m)
	}
}

// Short blocks carry more parity than the target says: 100 blocks of one data packet and two
// parity (-minpar 2) at target 4 are 300 shards. Two data packets lost of those 100 are twice a
// 1 % target, so the correction goes up; at 20:4 they would pass for two of 250 (PR #83 review).
func TestSteerShortBlockShare(t *testing.T) {
	p := &pool{}
	a := newAdapt(20, 0, 25, 0.01)
	a.setSteer()
	now := time.Unix(1e9, 0)
	a.takeShare(now)
	a.report(reportOf(0, 0, 0), now)
	a.cur.Store(4)
	e := newEncoder(20, 25, 7, p, a)
	e.now, e.minpar = func() time.Time { return now }, 2
	shards := 0
	for i := 0; i < 100; i++ {
		e.add(p.get(), 100, func([]byte) { shards++ })
		e.flush(func([]byte) { shards++ })
		p.release()
	}
	if shards != 300 {
		t.Fatalf("%d shards, want 300", shards)
	}
	now = now.Add(reportEvery)
	a.takeShare(now)
	a.report(reportOf(300, 2, 2), now)
	if a.steer.Z <= 0 {
		t.Errorf("2 of 100 data packets lost at a 1 %% target: correction %v, want above 0", a.steer.Z)
	}
}
