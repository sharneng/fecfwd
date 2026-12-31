package main

import (
	"encoding/binary"
	"math/rand"
	"testing"
	"time"

	fm "github.com/sharneng/fecfwd/internal/fecmodel"
	"github.com/sharneng/fecfwd/internal/tracejoin"
)

// fectrace's controller replay (internal/tracejoin, issue #33) must decide as adapt does on the
// same reports: m, the estimate, the stale-report target and the short-target bound.
func TestCtlReplayMatchesAdapt(t *testing.T) {
	for _, tc := range []struct {
		fec       [3]int
		minpar    int
		eps, loss float64
		seed      int64
		steer     bool
		cls       bool
	}{
		{[3]int{20, 0, 20}, 2, 0, 0.17, 1, false, false},
		{[3]int{20, 0, 20}, 2, 0.001, 0.17, 2, false, false},
		{[3]int{20, 0, 40}, 2, 0.001, 0.05, 3, false, false},
		{[3]int{20, 2, 30}, 3, 0, 0.3, 4, false, false},
		{[3]int{10, 0, 10}, 2, 0.002, 0.12, 5, false, false},
		{[3]int{20, 0, 25}, 2, 0.001, 0.12, 6, true, false},
		{[3]int{20, 2, 30}, 3, 0, 0.3, 7, true, false},
		{[3]int{20, 0, 25}, 2, 0.02, 0.15, 8, true, true},
		{[3]int{20, 2, 30}, 3, 0.001, 0.05, 9, true, true},
	} {
		rng := rand.New(rand.NewSource(tc.seed))
		bk, lo, hi := tc.fec[0], tc.fec[1], tc.fec[2]
		a := newAdapt(bk, lo, hi, defaultTarget)
		cr := fm.ClassReport{K: bk, Gen: 1}
		split := 0
		a.setShortEps(tc.eps)
		if tc.steer {
			a.setSteer()
		}
		cfg := tracejoin.CtlConfig{BK: bk, Min: lo, Max: hi, MinPar: tc.minpar, Target: defaultTarget, Eps: tc.eps, Steer: tc.steer}
		c := tracejoin.NewCtl(cfg)
		var e, l, u uint16
		now := time.Unix(1_800_000_000, 0)
		b := make([]byte, reportLen)
		for i := 0; i < 20000; i++ {
			step := 100 * time.Millisecond
			switch r := rng.Intn(1000); {
			case r < 3:
				step = 3 * time.Second // a report gap: the next is a baseline
			case r < 30:
				step = time.Duration(rng.Intn(2000)) * time.Millisecond
			}
			now = now.Add(step)
			loss := tc.loss
			if i%3000 > 2800 {
				loss = 0.5 // an episode
			}
			n := rng.Intn(400)
			if rng.Intn(10) == 0 {
				n = 0
			}
			lost := 0
			for j := 0; j < n; j++ {
				if rng.Float64() < loss {
					lost++
				}
			}
			e += uint16(n)
			l += uint16(lost)
			if loss > tc.loss || rng.Intn(500) == 0 {
				u += uint16(rng.Intn(1 + lost/4)) // bursts: the floor rises, then decays
			}
			b[0] = tReport
			binary.BigEndian.PutUint16(b[1:3], e)
			binary.BigEndian.PutUint16(b[3:5], l)
			binary.BigEndian.PutUint16(b[5:7], u)
			a.countSent(rng.Intn(300), rng.Intn(300))
			share := a.takeShare(now)
			rp := tracejoin.ReportRx{At: now.UnixMicro(), E: e, L: l, U: u, Share: share}
			for tc.cls && i%2000 < 1800 && rng.Intn(10) > 0 { // now and then none for a while
				cr.Seq++
				if rng.Intn(2000) == 0 {
					cr = fm.ClassReport{K: bk, Gen: cr.Gen + 1}
				}
				for j := 0; j < fm.NClass; j += 2 {
					n := rng.Intn(300)
					cr.C[j] += uint32(n)
					cr.C[j+1] += uint32(rng.Intn(1 + n/20))
				}
				a.countMix(fm.SentBlock{K: 1 + rng.Intn(bk), M: rng.Intn(9), Full: rng.Intn(3) == 0, Alone: rng.Intn(50) == 0, Floor: rng.Intn(9), Max: 1 + rng.Intn(8)}, now)
				cb := make([]byte, reportCLen)
				putClassReport(cb, &cr)
				x := a.sentMix()
				a.classReport(cb, now, nil, 0)
				rp.Classes = append(rp.Classes, tracejoin.ClassRx{At: rp.At, R: cr, Mix: x})
				split++
				if rng.Intn(3) > 0 {
					break
				}
			}
			a.report(b, now)
			c.Report(rp)
			if got, want := c.Cur, int(a.cur.Load()); got != want {
				t.Fatalf("%v report %d: m %d, adapt %d", tc.fec, i, got, want)
			}
			if c.Est() != a.fb.Est {
				t.Fatalf("%v report %d: est %v, adapt %v", tc.fec, i, c.Est(), a.fb.Est)
			}
			later := now.Add(time.Duration(rng.Intn(3000)) * time.Millisecond)
			open := now.Add(-time.Duration(rng.Intn(3000)) * time.Millisecond)
			if got, want := c.Target(open.UnixMicro()), a.target(open); got != want {
				t.Fatalf("%v report %d: target %d, adapt %d", tc.fec, i, got, want)
			}
			if got, want := c.ShortAlone(later.UnixMicro()), a.shortAlone(later); got != want {
				t.Fatalf("%v report %d: short blocks alone %v, adapt %v", tc.fec, i, got, want)
			}
			for k := 1; k < bk; k++ {
				if got, want := c.ShortBound(k, later.UnixMicro()), a.shortBound(k, later); got != want {
					t.Fatalf("%v report %d k %d: bound %d, adapt %d", tc.fec, i, k, got, want)
				}
				if got, want := tracejoin.ParityCount(hi/2, k, bk, tc.minpar, hi), parityCount(hi/2, k, bk, tc.minpar, hi); got != want {
					t.Fatalf("parityCount %d, %d", got, want)
				}
			}
		}
	}
}
