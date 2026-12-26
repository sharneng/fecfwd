package fecmodel

import (
	"math"
	"time"
)

const (
	steerLost = 20  // the correction's unit of evidence: the data that loses this many packets at the goal
	steerGain = 0.2 // parity packets per unit of evidence, for data lost at 0 or at twice the goal
	// The model's m this far above its recent average (over steerAvg) says loss has just risen:
	// a correction below 0, found at the lower loss, doesn't hold it back.
	steerRise = 3
	steerAvg  = 5 * time.Second
	shareTau  = 2 * time.Second
)

// Steer corrects the loss model's parity by the result (issue #82): it sums the data lost after
// repair above (or below) the goal, so the parity settles where that loss averages the goal,
// whatever the losses' pattern. It moves between whole m as the sum does, which gives average
// parities between them. Used by fecfwd's controller and by fectrace's replay of it.
//
// The sum is linear in the counters, so it doesn't matter how reports divide them, or whether
// some are lost: any limit on one report's step, up or down, would shift the average. A report
// with no data leaves the correction as it is.
type Steer struct {
	Goal     float64 // share of data lost after repair
	Min, Max int     // m's limits
	Z        float64 // the correction, in parity packets per full block

	avg  float64 // the model's m, averaged over steerAvg
	last time.Time
}

// Next takes one report's sample, received at now: data packets accounted and lost after repair
// since the last one. It returns the new m, given model, the m the loss model picks now.
func (s *Steer) Next(model int, data, unrec float64, now time.Time) int {
	s.Z += steerGain * (unrec - s.Goal*data) / steerLost
	// Not below what brings this model's m to min; not above what brings min to max. A high model
	// m must not cut Z to fit under max: it follows loss peaks, and Z would be too low after each.
	s.Z = max(float64(s.Min-model), min(float64(s.Max-s.Min), s.Z))
	if s.last.IsZero() {
		s.avg = float64(model)
	} else {
		s.avg += -math.Expm1(-float64(now.Sub(s.last))/float64(steerAvg)) * (float64(model) - s.avg)
	}
	s.last = now
	z := s.Z
	if float64(model) >= s.avg+steerRise {
		z = max(z, 0)
	}
	return max(s.Min, min(s.Max, int(math.Floor(float64(model)+z+0.5))))
}

// Share is the data packets' share of the shards sent lately (over about shareTau), which turns a
// report's shards into data packets. The parity target doesn't give it: short blocks get more
// parity per data packet, and reports still account blocks sent at an earlier m.
type Share struct {
	data, shards   float64
	data0, shards0 uint64
	last           time.Time
	q              uint16
}

// Next takes the cumulative counts of data packets and shards sent by now and returns the share,
// in units of 1/65535 as a trace records it. It is 0 until something was sent, and holds while
// nothing is.
func (s *Share) Next(data, shards uint64, now time.Time) uint16 {
	if shards == s.shards0 {
		return s.q
	}
	w := 1.0
	if !s.last.IsZero() {
		w = math.Exp(-float64(now.Sub(s.last)) / float64(shareTau))
	}
	s.data = s.data*w + float64(data-s.data0)
	s.shards = s.shards*w + float64(shards-s.shards0)
	s.data0, s.shards0, s.last = data, shards, now
	s.q = uint16(max(1, math.Round(65535*s.data/s.shards)))
	return s.q
}

// Data is how many of de expected shards were data, at share q; with none known, at k:cur blocks.
func Data(de int, q uint16, k, cur int) float64 {
	if q == 0 {
		return float64(de) * float64(k) / float64(k+cur)
	}
	return float64(de) * float64(q) / 65535
}
