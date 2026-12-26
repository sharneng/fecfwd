package fecmodel

import (
	"math"
	"time"
)

// Class counters of a class report (issue #82), cumulative, mod 2^32: what the receiver accounted
// in full blocks, in short ones, and in blocks whose size it couldn't tell because none of their
// parity arrived. -target counts data lost, -shorteps blocks failed, so each class has its own.
const (
	FullData    = iota // data packets in full blocks
	FullLost           // ... lost after repair
	ShortBlocks        // short blocks
	ShortFailed        // ... with data lost after repair
	UnkBlocks          // blocks of unknown size, those lost whole included
	UnkFailed          // ... with data lost after repair
	UnkData            // their data packets, as far as the receiver can tell
	UnkLost            // ... lost after repair
	NClass
)

// ClassReport is one class report. K is the size of a full block the receiver classified by. Gen
// changes when its counters start over, Seq counts its reports.
type ClassReport struct {
	K        int
	Gen, Seq uint32
	C        [NClass]uint32
}

// Mix is what the sender sent lately (over about shareTau), as shares in 1/65535: it knows every
// block's size, and says how blocks the receiver couldn't tell divide.
type Mix struct {
	Full  uint16 // full blocks' share of the data sent with parity
	Short uint16 // short blocks' share of the blocks sent with parity
	NoPar uint16 // the share of all data sent without parity
}

// noParMin: with this share of the data sent without parity, blocks of unknown size are taken to
// be that data. They look alike, and with parity few blocks lose all of it.
const noParMin = 65535 / 100

// MixCount keeps the Mix, from the blocks sent.
type MixCount struct {
	fullData, data, short, blocks, noPar float64
	last                                 time.Time
}

const mixEvery = 100 * time.Millisecond

// Add counts a block of k data and m parity packets. It returns the Mix when it is due (every
// mixEvery), else ok false.
func (c *MixCount) Add(k, m int, full bool, now time.Time) (x Mix, ok bool) {
	switch {
	case m == 0:
		c.noPar += float64(k)
	case full:
		c.fullData += float64(k)
		fallthrough
	default:
		c.data += float64(k)
		c.blocks++
		if !full {
			c.short++
		}
	}
	dt := now.Sub(c.last)
	if !c.last.IsZero() && dt < mixEvery {
		return Mix{}, false
	}
	share := func(a, b float64) uint16 {
		if b == 0 {
			return 0
		}
		return uint16(math.Round(65535 * a / b))
	}
	x = Mix{share(c.fullData, c.data), share(c.short, c.blocks), share(c.noPar, c.noPar+c.data)}
	if !c.last.IsZero() {
		w := math.Exp(-float64(dt) / float64(shareTau))
		for _, p := range []*float64{&c.fullData, &c.data, &c.short, &c.blocks, &c.noPar} {
			*p *= w
		}
	}
	c.last = now
	return x, true
}

// Classes is the sender's view of one receiver's class reports: what they added since it was last
// taken, with blocks of unknown size divided by the Mix. Not safe for concurrent use.
type Classes struct {
	have     bool
	gen, seq uint32
	c        [NClass]uint32
	last     time.Time

	add ClassSample
}

// ClassSample is what class reports accounted: data in full blocks and short blocks, and of each
// how many were lost or failed.
type ClassSample struct{ FullData, FullLost, ShortBlocks, ShortFailed float64 }

// Report takes a class report received at now by a sender whose full blocks have k data packets.
// The first one, one of another Gen, and one after ReportsLost without any only set a baseline.
func (c *Classes) Report(r ClassReport, k int, x Mix, now time.Time) {
	if r.K != k {
		return // classified for another block size
	}
	if c.have && r.Gen == c.gen && int32(r.Seq-c.seq) <= 0 {
		return // reordered or duplicate
	}
	base := !c.have || r.Gen != c.gen || now.Sub(c.last) > ReportsLost
	// Lost and failed may go down: a late packet takes back what its block was charged.
	var d [NClass]float64
	for i := range d {
		d[i] = float64(int32(r.C[i] - c.c[i]))
	}
	c.have, c.gen, c.seq, c.c, c.last = true, r.Gen, r.Seq, r.C, now
	if base || d[FullData] < 0 || d[ShortBlocks] < 0 || d[UnkBlocks] < 0 || d[UnkData] < 0 {
		return
	}
	full, short := float64(x.Full)/65535, float64(x.Short)/65535
	if x.NoPar >= noParMin {
		full, short = 1, 0
	}
	c.add.FullData += d[FullData] + full*d[UnkData]
	c.add.FullLost += d[FullLost] + full*d[UnkLost]
	c.add.ShortBlocks += d[ShortBlocks] + short*d[UnkBlocks]
	c.add.ShortFailed += d[ShortFailed] + short*d[UnkFailed]
}

// Take returns what was added since the last call. ok is false without a class report lately: the
// peer doesn't send them, or they are lost.
func (c *Classes) Take(now time.Time) (s ClassSample, ok bool) {
	s, c.add = c.add, ClassSample{}
	return s, c.have && now.Sub(c.last) <= ReportsLost
}

// ShortSteer corrects the short blocks' parity by the result, as Steer does the full blocks': it
// scales the loss the -shorteps table is read at, so that all block sizes move together, until
// Goal of the short blocks fail.
type ShortSteer struct {
	Goal float64 // share of short blocks failed
	Z    float64 // the loss is scaled by e^Z
}

const (
	shortGain = 0.01  // Z per block failed beyond the goal
	shortMax  = 1.609 // the scale stays within 1/5 to 5
)

// Loss is the loss to read the table at, for loss estimate est.
func (s *ShortSteer) Loss(est float64) float64 { return min(est*math.Exp(s.Z), 0.99) }

// Next takes the short blocks accounted and failed since the last call. m is the bound for the
// largest short block at Loss of the present estimate, floor the parity that block gets without
// one. Z doesn't rise with m at max, nor fall with m at the floor: neither would change what is
// sent, only delay the way back.
func (s *ShortSteer) Next(blocks, failed float64, m, floor, max int) {
	d := shortGain * (failed - s.Goal*blocks)
	if d > 0 && m >= max || d < 0 && m <= floor {
		return
	}
	s.Z = math.Max(-shortMax, math.Min(shortMax, s.Z+d))
}
