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
	take(ClassSample{100, 10, 50, 5}, true)
	rep(1, 1, 100, 8, 50, 4) // late packets take back losses
	take(ClassSample{0, -2, 0, -1}, true)
	rep(1, 3, 100, 8, 50, 4, 10, 4, 40, 20) // blocks of unknown size, by the mix
	take(ClassSample{20, 10, 10, 4}, true)
	rep(2, 1, 7, 7, 7, 7) // a new receiver: a baseline
	take(ClassSample{}, true)
	rep(2, 2, 27, 8, 8, 7)
	now = now.Add(ReportsLost + 1)
	if _, ok := c.Take(now); ok {
		t.Fatal("fresh after ReportsLost")
	}
	rep(2, 3, 1027, 900, 800, 700) // after a gap: a baseline
	take(ClassSample{}, true)
	// With data sent without parity lately, a block of unknown size is that data.
	r := ClassReport{K: 20, Gen: 2, Seq: 4}
	for i := range r.C {
		r.C[i] = c.c[i]
	}
	r.C[UnkBlocks] += 10
	r.C[UnkFailed]++
	r.C[UnkData] += 10
	r.C[UnkLost]++
	c.Report(r, 20, Mix{Full: 30000, Short: 65535, NoPar: 2000}, now)
	take(ClassSample{10, 1, 0, 0}, true)
}

func TestMixCount(t *testing.T) {
	var c MixCount
	now := time.Unix(1e9, 0)
	var x Mix
	n := 0
	for i := 0; i < 3000; i++ {
		now = now.Add(5 * time.Millisecond)
		m := 5
		if i%10 == 0 {
			m = 0
		}
		k := 10
		if i%2 == 1 {
			k = 20
		}
		if y, ok := c.Add(k, m, k == 20, now); ok {
			x, n = y, n+1
		}
	}
	if n < 145 || n > 155 { // every 100 ms
		t.Errorf("%d updates in 15 s", n)
	}
	// Per 10 blocks: 5 full (100 packets), 4 short (40), one of 10 without parity.
	for _, v := range [][2]float64{{float64(x.Full), 100. / 140}, {float64(x.Short), 4. / 9}, {float64(x.NoPar), 10. / 150}} {
		if math.Abs(v[0]/65535-v[1]) > 0.02 {
			t.Errorf("mix %+v: %.3f, want %.3f", x, v[0]/65535, v[1])
		}
	}
}

func TestShortSteer(t *testing.T) {
	s := ShortSteer{Goal: 0.02}
	s.Next(1000, 20, 8, 5, 25)
	if math.Abs(s.Z) > 1e-9 {
		t.Errorf("at the goal: Z %v", s.Z)
	}
	s.Next(1000, 30, 25, 5, 25) // at max
	s.Next(1000, 10, 5, 5, 25)  // at the floor
	if math.Abs(s.Z) > 1e-9 {
		t.Errorf("Z moved at a limit: %v", s.Z)
	}
	s.Next(1000, 30, 5, 5, 25)
	if math.Abs(s.Z-0.1) > 1e-9 || s.Loss(0.1) <= 0.1 || s.Loss(0.98) > 0.99 {
		t.Errorf("10 blocks beyond the goal: Z %v, loss %v", s.Z, s.Loss(0.1))
	}
	s.Next(1e6, 0, 8, 5, 25)
	if s.Z != -shortMax {
		t.Errorf("Z %v beyond its limit", s.Z)
	}
}
