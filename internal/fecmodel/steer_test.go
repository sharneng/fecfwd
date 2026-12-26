package fecmodel

import (
	"math"
	"testing"
	"time"
)

func TestSteer(t *testing.T) {
	s := &Steer{Goal: 0.01, Min: 0, Max: 25}
	now := time.Unix(1e9, 0)
	next := func(model int, data, unrec float64) int {
		now = now.Add(100 * time.Millisecond)
		return s.Next(model, data, unrec, now)
	}
	z := func(what string, want float64) {
		t.Helper()
		if math.Abs(s.Z-want) > 1e-9 {
			t.Fatalf("%s: Z %v, want %v", what, s.Z, want)
		}
	}
	next(6, 0, 0)
	z("no data", 0)
	next(6, 1000, 10)
	z("at the goal", 0)
	next(6, 2000, 40)
	z("twice the goal", steerGain)
	next(6, 2000, 0)
	z("nothing lost", 0)
	// Loss below the goal brings m to min, and Z no lower.
	for i := 0; i < 200; i++ {
		next(6, 2000, 0)
	}
	if m := next(6, 0, 0); m != 0 {
		t.Fatalf("long below the goal: m %d", m)
	}
	z("long below the goal", -6)
	// Loss has just risen: m is the model's at once. Once it has lasted, the correction counts.
	if m := next(14, 0, 0); m != 14 {
		t.Fatalf("model up by 8: m %d", m)
	}
	now = now.Add(time.Minute)
	if m := next(14, 0, 0); m != 8 {
		t.Fatalf("a minute later: m %d", m)
	}
	// A loss peak's high model doesn't cut Z.
	s.Z = 5
	if m := next(25, 0, 0); m != 25 {
		t.Fatalf("peak: m %d", m)
	}
	if m := next(6, 0, 0); m != 11 {
		t.Fatalf("after the peak: m %d", m)
	}
}

// However the counters are divided into reports, the correction is the same: loss that averages
// the goal leaves it as it was (PR #83 review).
func TestSteerUnbiased(t *testing.T) {
	for _, c := range [][][2]float64{
		{{10000, 0}, {10000, 400}},
		{{10000, 400}, {10000, 0}},
		{{20000, 400}},
		{{100, 0}, {100, 100}, {19800, 300}},
	} {
		s := &Steer{Goal: 0.02, Min: 0, Max: 25}
		now := time.Unix(1e9, 0)
		m := 0
		for _, r := range c {
			now = now.Add(100 * time.Millisecond)
			m = s.Next(8, r[0], r[1], now)
		}
		if m != 8 || math.Abs(s.Z) > 1e-9 {
			t.Errorf("%v: m %d, Z %v", c, m, s.Z)
		}
	}
}

func TestShare(t *testing.T) {
	var s Share
	now := time.Unix(1e9, 0)
	if q := s.Next(0, 0, now); q != 0 {
		t.Fatalf("nothing sent: %d", q)
	}
	if d := Data(240, 0, 20, 4); d != 200 {
		t.Fatalf("unknown share: %v data", d)
	}
	// Blocks of one data and two parity: a third is data, whatever the target (PR #83 review).
	if d := Data(300, s.Next(100, 300, now), 20, 4); math.Abs(d-100) > 0.01 {
		t.Fatalf("1:2 blocks: %v data of 300 shards", d)
	}
	now = now.Add(time.Hour)
	if d := Data(300, s.Next(100, 300, now), 20, 4); math.Abs(d-100) > 0.01 {
		t.Fatalf("after an idle hour: %v data", d)
	}
	// Later traffic takes over.
	if d := Data(120, s.Next(1100, 1500, now.Add(10*time.Second)), 20, 4); math.Abs(d-100) > 0.5 {
		t.Fatalf("20:4 blocks after: %v data of 120 shards", d)
	}
}
