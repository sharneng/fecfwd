package fecmodel

import (
	"math"
	"time"
)

// Class counters of a class report (issue #82), cumulative, mod 2^32: what the receiver accounted
// in full blocks, in short ones, and in blocks whose size it couldn't tell because none of their
// parity arrived. target counts data lost, short-target blocks failed, so each class has its own.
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
	NoPar uint16 // the share of all data sent as single packets without parity
	// Of the short blocks and those single packets, in 1/255: how many a larger correction could
	// give more parity (they have less than max), and how many a smaller one less (they have more
	// than they get without the short-target bound).
	Up, Down uint8
}

const (
	// With noParMin of the data sent as single packets without parity, blocks of unknown size are
	// taken to be those. They look alike, and with parity few blocks lose all of it.
	noParMin = 65535 / 100
	// moveMin is the share of short blocks that a correction must reach to be worth moving.
	moveMin = 255 / 20
)

// SentBlock is a block as the sender closed it.
type SentBlock struct {
	K, M  int
	Full  bool
	Alone bool // a single packet, because the block opened with no parity to give
	Floor int  // short blocks: the parity without the short-target bound
	Max   int
}

// MixCount keeps the Mix, from the blocks sent.
type MixCount struct {
	fullData, data, short, blocks float64
	noPar, alone, up, down        float64
	last                          time.Time
}

const mixEvery = 100 * time.Millisecond

// Add counts a closed block. It returns the Mix when it is due (every
// mixEvery), else ok false.
func (c *MixCount) Add(b SentBlock, now time.Time) (x Mix, ok bool) {
	if b.Alone {
		c.noPar += float64(b.K)
		c.alone++
	} else {
		c.data += float64(b.K)
		c.blocks++
	}
	if b.Full {
		c.fullData += float64(b.K)
	} else {
		if !b.Alone {
			c.short++
		}
		if b.M < b.Max {
			c.up++
		}
		if b.M > b.Floor {
			c.down++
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
	part := func(a float64) uint8 { return uint8(math.Round(255 * a / max(1e-9, c.short+c.alone))) }
	x = Mix{share(c.fullData, c.data), share(c.short, c.blocks), share(c.noPar, c.noPar+c.data), part(c.up), part(c.down)}
	if !c.last.IsZero() {
		w := math.Exp(-float64(dt) / float64(shareTau))
		for _, p := range []*float64{&c.fullData, &c.data, &c.short, &c.blocks, &c.noPar, &c.alone, &c.up, &c.down} {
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

	// Another generation takes over with its second report in order, so that a stray packet can't
	// end the present one; those it replaced can't return.
	cand, candSeq uint32
	haveCand      bool
	retired       [4]uint32
	nRetired      int

	add ClassSample
}

// ClassSample is what class reports accounted: data in full blocks and short blocks, and of each
// how many were lost or failed. Up and Down say whether short blocks sent lately could get more or
// less parity from their correction (Mix.Up, Mix.Down).
type ClassSample struct {
	FullData, FullLost, ShortBlocks, ShortFailed float64
	Up, Down                                     bool
}

// Report takes a class report received at now by a sender whose full blocks have k data packets.
// The first one, one that takes over from another Gen, and one after ReportsLost without any only
// set a baseline, and drop what was added before and not taken.
func (c *Classes) Report(r ClassReport, k int, x Mix, now time.Time) {
	if r.K != k {
		return // classified for another block size
	}
	if c.have && r.Gen == c.gen && int32(r.Seq-c.seq) <= 0 {
		return // reordered or duplicate
	}
	base := !c.have || now.Sub(c.last) > ReportsLost
	if c.isRetired(r.Gen) {
		return
	}
	if c.have && r.Gen != c.gen {
		if !c.haveCand || r.Gen != c.cand || int32(r.Seq-c.candSeq) <= 0 {
			if !c.haveCand || r.Gen != c.cand {
				c.cand, c.candSeq, c.haveCand = r.Gen, r.Seq, true
			}
			return
		}
		c.retire()
		base = true
	}
	// Lost and failed may go down: a late packet takes back what its block was charged.
	var d [NClass]float64
	for i := range d {
		d[i] = float64(int32(r.C[i] - c.c[i]))
	}
	c.have, c.gen, c.seq, c.c, c.last = true, r.Gen, r.Seq, r.C, now
	c.add.Up, c.add.Down = x.Up >= moveMin, x.Down >= moveMin
	if base {
		c.add = ClassSample{Up: c.add.Up, Down: c.add.Down}
		return
	}
	if d[FullData] < 0 || d[ShortBlocks] < 0 || d[UnkBlocks] < 0 || d[UnkData] < 0 {
		return
	}
	full, short := float64(x.Full)/65535, float64(x.Short)/65535
	if x.NoPar >= noParMin {
		// Such a packet is data for target, and a short block, of one packet, for short-target.
		full, short = 1, 1
	}
	c.add.FullData += d[FullData] + full*d[UnkData]
	c.add.FullLost += d[FullLost] + full*d[UnkLost]
	c.add.ShortBlocks += d[ShortBlocks] + short*d[UnkBlocks]
	c.add.ShortFailed += d[ShortFailed] + short*d[UnkFailed]
}

// Take returns what was added since the last call. ok is false without a class report lately: the
// peer doesn't send them, or they are lost.
func (c *Classes) Take(now time.Time) (s ClassSample, ok bool) {
	s, c.add = c.add, ClassSample{Up: c.add.Up, Down: c.add.Down}
	return s, c.Fresh(now)
}

// Fresh says whether a class report came within ReportsLost of now, and Last when the last did.
func (c *Classes) Fresh(now time.Time) bool { return c.have && now.Sub(c.last) <= ReportsLost }
func (c *Classes) Last() time.Time          { return c.last }

func (c *Classes) isRetired(gen uint32) bool {
	for _, g := range c.retired[:min(c.nRetired, len(c.retired))] {
		if g == gen {
			return true
		}
	}
	return false
}

func (c *Classes) retire() {
	if c.have {
		c.retired[c.nRetired%len(c.retired)] = c.gen
		c.nRetired++
	}
	c.have, c.haveCand, c.add = false, false, ClassSample{}
}

// Restart is for a new process at the peer: the next report sets a baseline, and the reports of
// the one before don't count any more.
func (c *Classes) Restart() { c.retire() }

// ShortSteer corrects the short blocks' parity by the result, as Steer does the full blocks': it
// scales the loss the short-target table is read at, so that all block sizes move together, until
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

// Next takes the short blocks accounted and failed since the last call (c). Z doesn't rise with
// nearly all of them at max, nor fall with nearly none above what they get without the bound:
// neither would change what is sent, only delay the way back.
func (s *ShortSteer) Next(c ClassSample) {
	d := shortGain * (c.ShortFailed - s.Goal*c.ShortBlocks)
	if d > 0 && !c.Up || d < 0 && !c.Down {
		return
	}
	s.Z = math.Max(-shortMax, math.Min(shortMax, s.Z+d))
}
