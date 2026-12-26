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
	}{
		{"random 3%", func() channel { return randomLoss(0.03) }, 1},
		{"random 8.5%", func() channel { return randomLoss(0.085) }, 0.1},
		{"random 8.5%", func() channel { return randomLoss(0.085) }, 1},
		{"random 8.5%", func() channel { return randomLoss(0.085) }, 2},
		{"uneven 4%", func() channel { return uneven(0.04) }, 1},
		{"uneven 9%", func() channel { return uneven(0.09) }, 1},
		{"uneven 9%", func() channel { return uneven(0.09) }, 2},
	} {
		*fTarget = c.goal
		warm, dur := time.Minute, 4*time.Minute
		if c.goal < 1 { // 20 packets lost at 0.1 % take 4 s
			warm, dur = 3*time.Minute, 5*time.Minute
		}
		*fSteer = false
		r0, m0 := closedLoop(t, 20, 0, 25, c.ch(), 5000, warm, dur)
		*fSteer = true
		r, m := closedLoop(t, 20, 0, 25, c.ch(), 5000, warm, dur)
		t.Logf("%-11s target %.1f%%: steered %.3f%% lost, avg m %.1f | not steered %.3f%%, %.1f", c.name, c.goal, 100*r, m, 100*r0, m0)
		if q := 100 * r / c.goal; q < 0.75 || q > 1.25 {
			t.Errorf("%s: %.3f%% lost after repair, want %.1f%% ±25%%", c.name, 100*r, c.goal)
		}
		if m >= m0 {
			t.Errorf("%s: avg m %.1f, not steered %.1f", c.name, m, m0)
		}
	}
}

// A clean path goes to min. When loss goes from 2 to 15 %, m starts lower with -steer (it sent only
// what 2 % needed), so it gets to what the model asks for later than without; the data lost
// over the first 2 s must stay near the target all the same.
func TestSteerStep(t *testing.T) {
	const goal, k = 0.01, 20
	reach := func(steer bool) (pre, after, lost float64) {
		const runs = 200
		for r := 0; r < runs; r++ {
			a := newAdapt(k, 0, 25, goal)
			if steer {
				a.setSteer()
			}
			now := time.Unix(1e9, 0)
			var e, l, u, d int
			feed := func(p float64) {
				now = now.Add(reportEvery)
				for i := 0; i < 500; {
					n, x, xd := k+int(a.cur.Load()), 0, 0
					for j := 0; j < n; j++ {
						if rand.Float64() < p {
							x++
							if j < k {
								xd++
							}
						}
					}
					e, l, i, d = e+n, l+x, i+n, d+k
					if x > n-k {
						u += xd
					}
				}
				a.report(reportOf(e, l, u), now)
			}
			for i := 0; i < 600; i++ {
				feed(0.02)
			}
			pre += float64(a.cur.Load()) / runs
			u0, d0, n := u, d, 0
			for i := 1; i <= 100; i++ {
				feed(0.15)
				if n == 0 && int(a.cur.Load()) >= a.pick(0.15) {
					n = i
				}
				if i == 20 {
					lost += float64(u-u0) / float64(d-d0) / runs
				}
			}
			if n == 0 {
				n = 100
			}
			after += float64(n) * reportEvery.Seconds() / runs
		}
		return
	}
	p0, t0, l0 := reach(false)
	p1, t1, l1 := reach(true)
	t.Logf("2 -> 15 %%: steered from m %.1f in %.2f s, %.2f%% lost in the first 2 s; not steered from %.1f in %.2f s, %.2f%%", p1, t1, 100*l1, p0, t0, 100*l0)
	if t1 > 1.5 || l1 > 2.5*goal {
		t.Errorf("steered: %.2f s, %.2f%% lost in the first 2 s", t1, 100*l1)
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
