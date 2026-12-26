package fecmodel

import "math"

const (
	steerLost = 20  // the correction's unit of evidence: the data that loses this many packets at the goal
	steerGain = 0.2 // parity packets per unit of evidence, for data lost at 0 or at twice the goal
	steerStep = 1.0 // the most one report raises the correction
)

// Steer corrects the loss model's parity by the result (issue #82): it sums the data lost after
// repair above (or below) the goal, so the parity settles where that loss averages the goal,
// whatever the losses' pattern. It moves between whole m as the sum does, which gives average
// parities between them. Used by fecfwd's controller and by fectrace's replay of it.
//
// Every report counts by its data: one with none leaves the correction as it is. One report's
// rise is limited, so a single long loss run, which parity can't repair, doesn't set it.
type Steer struct {
	Goal     float64 // share of data lost after repair
	Min, Max int     // m's limits
	Z        float64 // the correction, in parity packets per full block
}

// Next takes one report: data packets accounted and lost after repair since the last one, sent at
// parity cur. It returns the new m, given model, the m the loss model picks now.
func (s *Steer) Next(model, cur int, data, unrec float64) int {
	d := min(steerStep, steerGain*(unrec-s.Goal*data)/steerLost)
	if d < 0 || cur < s.Max { // at max more parity can't be had: don't save it up
		s.Z += d
	}
	// Not below what brings this model's m to min, so a new loss raises m at once; not above
	// what brings min to max. A high model m must not cut Z: it follows loss peaks, and Z would
	// be too low after each.
	s.Z = max(float64(s.Min-model), min(float64(s.Max-s.Min), s.Z))
	return max(s.Min, min(s.Max, int(math.Floor(float64(model)+s.Z+0.5))))
}
