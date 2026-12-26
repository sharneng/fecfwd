package fecmodel

import (
	"math"
	"testing"
)

func TestSteer(t *testing.T) {
	s := &Steer{Goal: 0.01, Min: 0, Max: 25}
	// No data: no change. Data lost at the goal: no change (but rounding).
	if m := s.Next(6, 6, 0, 0); m != 6 || s.Z != 0 {
		t.Fatalf("no data: m %d Z %v", m, s.Z)
	}
	if m := s.Next(6, 6, 1000, 10); m != 6 || math.Abs(s.Z) > 1e-12 {
		t.Fatalf("at the goal: m %d Z %v", m, s.Z)
	}
	// Twice the goal over steerLost/Goal data raises by the gain; nothing lost lowers by it.
	s.Next(6, 6, 2000, 40)
	if math.Abs(s.Z-steerGain) > 1e-12 {
		t.Fatalf("twice the goal: Z %v", s.Z)
	}
	s.Next(6, 6, 2000, 0)
	if math.Abs(s.Z) > 1e-12 {
		t.Fatalf("nothing lost: Z %v", s.Z)
	}
	// One report raises it by at most one packet.
	if m := s.Next(6, 6, 2000, 1500); m != 7 || math.Abs(s.Z-steerStep) > 1e-12 {
		t.Fatalf("a long run: m %d Z %v", m, s.Z)
	}
	// Loss below the goal brings m to min, and Z no lower: the next higher model raises m at once.
	for i := 0; i < 200; i++ {
		s.Next(6, 6, 2000, 0)
	}
	if m := s.Next(6, 0, 0, 0); m != 0 || s.Z != -6 {
		t.Fatalf("long below the goal: m %d Z %v", m, s.Z)
	}
	if m := s.Next(14, 0, 0, 0); m != 8 {
		t.Fatalf("model up by 8: m %d", m)
	}
	// At max nothing is saved up; a loss peak's high model doesn't cut Z.
	s.Z = 5
	s.Next(24, 25, 2000, 500)
	if s.Z != 5 {
		t.Fatalf("at max: Z %v", s.Z)
	}
	if m := s.Next(25, 25, 0, 0); m != 25 || s.Z != 5 {
		t.Fatalf("peak: m %d Z %v", m, s.Z)
	}
	if m := s.Next(6, 25, 0, 0); m != 11 {
		t.Fatalf("after the peak: m %d", m)
	}
}
