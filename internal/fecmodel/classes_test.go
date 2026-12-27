package fecmodel

import (
	"math"
	"testing"
	"time"
)

func TestClasses(t *testing.T) {
	now := time.Unix(1e9, 0)
	half := Mix{Full: 32768, Short: 65535}
	var c Classes
	take := func(want ClassSample, ok bool) {
		t.Helper()
		got, o := c.Take(now)
		if o != ok || math.Abs(got.FullData-want.FullData) > 0.01 || math.Abs(got.FullLost-want.FullLost) > 0.01 ||
			math.Abs(got.ShortBlocks-want.ShortBlocks) > 0.01 || math.Abs(got.ShortFailed-want.ShortFailed) > 0.01 {
			t.Fatalf("took %+v %v, want %+v %v", got, o, want, ok)
		}
	}
	rep := func(gen, seq uint32, v ...uint32) { // counters just below their wrap, plus v
		r := ClassReport{K: 20, Gen: gen, Seq: seq}
		for i := range r.C {
			r.C[i] = math.MaxUint32 - 5
			if i < len(v) {
				r.C[i] += v[i]
			}
		}
		c.Report(r, 20, half, now)
	}
	take(ClassSample{}, false)
	rep(1, math.MaxUint32) // the baseline
	take(ClassSample{}, true)
	rep(1, 0, 100, 10, 50, 5) // seq and counters wrap
	rep(1, math.MaxUint32, 90, 9, 45, 4)
	rep(1, 0, 100, 10, 50, 5) // reordered, duplicate
	take(ClassSample{FullData: 100, FullLost: 10, ShortBlocks: 50, ShortFailed: 5}, true)
	rep(1, 1, 100, 8, 50, 4) // late packets take back losses
	take(ClassSample{FullData: 0, FullLost: -2, ShortBlocks: 0, ShortFailed: -1}, true)
	rep(1, 3, 100, 8, 50, 4, 10, 4, 40, 20) // blocks of unknown size, by the mix
	take(ClassSample{FullData: 20, FullLost: 10, ShortBlocks: 10, ShortFailed: 4}, true)
	// A new receiver takes over with its second report, which is the baseline: what is pending from
	// the old one is dropped, and the old one can't return.
	rep(1, 4, 200, 28, 60, 5, 10, 4, 40, 20) // pending
	rep(2, 1, 7, 7, 7, 7)
	rep(2, 2, 17, 7, 7, 7)
	take(ClassSample{}, true)
	rep(1, 5, 300, 50, 90, 9, 10, 4, 40, 20)
	rep(1, 6, 300, 50, 90, 9, 10, 4, 40, 20)
	rep(2, 3, 37, 8, 8, 7)
	take(ClassSample{FullData: 20, FullLost: 1, ShortBlocks: 1}, true)
	rep(3, 9, 1, 1, 1, 1) // a stray one doesn't end the present
	rep(2, 4, 47, 8, 8, 7)
	take(ClassSample{FullData: 10}, true)
	rep(2, 5, 57, 8, 8, 7) // pending, then a gap: a baseline
	now = now.Add(ReportsLost + 1)
	rep(2, 6, 1027, 900, 800, 700)
	take(ClassSample{}, true)
	rep(2, 7, 1028, 900, 800, 700)
	take(ClassSample{FullData: 1}, true)
	now = now.Add(ReportsLost + 1)
	if _, ok := c.Take(now); ok {
		t.Fatal("fresh after ReportsLost")
	}
	rep(2, 8, 1028, 900, 800, 700)
	// Data sent as single packets without parity lately: a block of unknown size is one of them,
	// data for the one goal and a block for the other.
	r := ClassReport{K: 20, Gen: 2, Seq: 9, C: c.c}
	r.C[UnkBlocks] += 10
	r.C[UnkFailed]++
	r.C[UnkData] += 10
	r.C[UnkLost]++
	c.Report(r, 20, Mix{Full: 30000, Short: 65535, NoPar: 2000}, now)
	take(ClassSample{FullData: 10, FullLost: 1, ShortBlocks: 10, ShortFailed: 1}, true)
	// A restart the transport saw: no candidate needed, and the old one is out.
	c.Restart()
	rep(2, 10, 9, 9, 9, 9)
	if _, ok := c.Take(now); ok {
		t.Fatal("the process before the restart counts")
	}
	rep(4, 1)
	rep(4, 2, 5)
	take(ClassSample{FullData: 5}, true)
}

func TestMixCount(t *testing.T) {
	var c MixCount
	now := time.Unix(1e9, 0)
	var x Mix
	n := 0
	for i := 0; i < 3000; i++ {
		now = now.Add(5 * time.Millisecond)
		b := SentBlock{K: 10, M: 5, Floor: 5, Max: 8}
		switch {
		case i%2 == 1:
			b = SentBlock{K: 20, M: 5, Full: true, Max: 8}
		case i%10 == 0:
			b = SentBlock{K: 1, Alone: true, Max: 8}
		case i%10 == 2:
			b.M = 8 // above its floor, at max
		}
		if y, ok := c.Add(b, now); ok {
			x, n = y, n+1
		}
	}
	if n < 145 || n > 155 { // every 100 ms
		t.Errorf("%d updates in 15 s", n)
	}
	// Per 10 blocks: 5 full (100 packets), 4 short (40, one at max), one single without parity.
	for _, v := range [][2]float64{{float64(x.Full) / 65535, 100. / 140}, {float64(x.Short) / 65535, 4. / 9}, {float64(x.NoPar) / 65535, 1. / 141},
		{float64(x.Up) / 255, 4. / 5}, {float64(x.Down) / 255, 1. / 5}} {
		if math.Abs(v[0]-v[1]) > 0.02 {
			t.Errorf("mix %+v: %.3f, want %.3f", x, v[0], v[1])
		}
	}
}

func TestShortSteer(t *testing.T) {
	s := ShortSteer{Goal: 0.02}
	next := func(blocks, failed float64, up, down bool) {
		s.Next(ClassSample{ShortBlocks: blocks, ShortFailed: failed, Up: up, Down: down})
	}
	next(1000, 20, true, true)  // at the goal
	next(1000, 30, false, true) // all at max
	next(1000, 10, true, false) // none above the floor
	if math.Abs(s.Z) > 1e-9 {
		t.Errorf("Z moved: %v", s.Z)
	}
	next(1000, 30, true, false)
	if math.Abs(s.Z-0.1) > 1e-9 || s.Loss(0.1) <= 0.1 || s.Loss(0.98) > 0.99 {
		t.Errorf("10 blocks beyond the goal: Z %v, loss %v", s.Z, s.Loss(0.1))
	}
	next(1e6, 0, false, true)
	if s.Z != -shortMax {
		t.Errorf("Z %v beyond its limit", s.Z)
	}
}
