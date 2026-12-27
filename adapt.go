package main

// Adaptive FEC (-f k:min:max). The receiver of a direction measures its wire loss (decoder
// accounting, fec.go) and sends it back in report packets; the sender picks the parity per
// block within [min, max] from them. See https://github.com/sharneng/fecfwd/issues/1.
//
// Report packet (tReportT, a longer form with the sender's target: reportmeta.go), 7 bytes: deliberately shorter than the 8-byte header, so versions before
// adaptive FEC drop it without touching their decoder (with -k their unwrap rejects it as
// too short; without -k packet() counts it as bad).
//
//	[0]   tReport
//	[1:3] shards expected, cumulative, mod 2^16
//	[3:5] shards lost (net of late arrivals), cumulative, mod 2^16
//	[5:7] data packets lost and not rebuilt, cumulative, mod 2^16

import (
	"encoding/binary"
	"sync/atomic"
	"time"

	fm "github.com/sharneng/fecfwd/internal/fecmodel"
	tf "github.com/sharneng/fecfwd/internal/tracefmt"
)

const (
	tReport     = 0xA7
	reportLen   = 7
	reportEvery = 100 * time.Millisecond
	// The default target (-target, in %): at most this share of data lost after repair.
	defaultTarget = 0.001
	floorDecay    = 10 * time.Second
	// Unrecovered loss is judged over windows of floorWindow data packets (10 lost at the
	// target), or sooner once floorEvidence are lost.
	floorWindow   = 10000
	floorEvidence = 20
	reportsLost   = fm.ReportsLost // no report for this long: send max
)

// The loss model (internal/fecmodel, shared with fectrace's replays).
var (
	residual = fm.Residual
	failed   = fm.Failed
)

// encodeReport writes a report of the decoder's counters into b and returns its length. With
// -peer-max they leave out the long loss runs (longrun.go).
func (d *decoder) encodeReport(b []byte) int {
	e, l, u := d.expected, d.lost-d.late, d.unrecovered-d.lateData
	if r := &d.rep; r.limit > 0 {
		e, l, u = r.expected, r.lost-r.late, r.unrecovered-r.lateData
	}
	b[0] = tReport
	binary.BigEndian.PutUint16(b[1:3], uint16(e))
	binary.BigEndian.PutUint16(b[3:5], uint16(l))
	binary.BigEndian.PutUint16(b[5:7], uint16(u))
	return reportLen
}

// Totals over all adaptive encoders, per data packet, for the stats line.
var actr struct{ pkts, msum, atMin, atMax atomic.Uint64 }

// adapt chooses m for one sender. report() runs on the decode goroutine, target() and
// count() on the encode goroutine.
type adapt struct {
	k, min, max int
	goal        float64   // the one target: at most this share of data lost after repair
	pmax        []float64 // pmax[m]: the highest random loss at which k:m meets target

	cur atomic.Int32 // chosen m
	// With -steer, for its data share: data packets and all shards sent in closed blocks, mod 2^32
	// each. The encode goroutine counts and publishes both as one value (data<<32 | shards), so a
	// reader never sees one without the other.
	sent                 atomic.Uint64
	sentData, sentShards uint32 // encode goroutine only

	mix      atomic.Uint64 // fm.Mix, packed: what was sent lately
	mixCount fm.MixCount   // encode goroutine only

	last atomic.Int64 // unix nanoseconds of the last report: the peer is there

	// -shorteps (issue #31): a lower bound on the parity of short blocks, sized for a
	// failed-block goal at the loss estimate. eps 0: off.
	eps   float64
	pfail fm.ShortTable              // the highest random loss at which k:m fails at most eps of blocks
	short atomic.Pointer[shortTable] // the bound per short block size; nil: no valid estimate
	tr    *stream                    // -trace: adapt records when m changes (nil: off)

	// decode goroutine only
	fb     *fm.Feedback // the report counters and the loss estimate
	steer  *fm.Steer    // -steer: corrects the model's m by the result, instead of floor (nil: off)
	share  fm.Share
	shareQ uint16 // the data share the next report is judged at (takeShare); 0: unknown
	// With class reports (classes.go), -steer corrects full blocks and short ones separately.
	classes    fm.Classes
	shortSteer fm.ShortSteer
	floor      int
	floorAt    time.Time
	uAcc, dAcc float64 // unrecovered and data packets in the current window
}

// newAdapt: m in [min, max] for blocks of k, aiming at target (share of data lost after
// repair). m is picked from the measured loss with a random-loss model, no margin; measured
// unrecovered loss above target (bursts) raises a floor. With setSteer, the measured unrecovered
// loss corrects m both ways instead.
func newAdapt(k, min, max int, target float64) *adapt {
	a := &adapt{k: k, min: min, max: max, goal: target, pmax: make([]float64, max+1), floor: min}
	for m := 0; m <= max; m++ {
		a.pmax[m] = maxLoss(k, m, target)
	}
	// Start halfway between min and max (rounded up), as if the loss were what that m is sized
	// for: from there m rises within a few reports if the path needs more, or decays as before.
	// Until the first report arrives, target() still sends max (the peer may be an old version).
	mid := (min + max + 1) / 2
	a.cur.Store(int32(mid))
	a.fb = fm.NewFeedback(a.pmax[mid])
	return a
}

// setSteer turns on -steer. Call before the adapt is in use.
func (a *adapt) setSteer() {
	a.steer = &fm.Steer{Goal: a.goal, Min: a.min, Max: a.max}
	a.shortSteer.Goal = a.eps
}

func maxLoss(k, m int, target float64) float64 {
	return fm.MaxLoss(func(p float64) float64 { return fm.Residual(k, m, p) }, target)
}

// shortTable is the parity lower bound mε(k) for each short block size k (1 … k-1) at one loss
// estimate, and when a report last confirmed that estimate. It is published whole, so the
// encoder reads the bound and its age together.
type shortTable struct {
	at int64 // unix nanoseconds of the report that produced or confirmed it
	m  [maxShards]uint8
	// own: short blocks have a correction of their own, so the bound applies to them even when the
	// target, which is the full blocks', is 0. It is when the last class report came (unix
	// nanoseconds; 0: no), and lasts as long as that is fresh, whatever other reports come.
	own   int64
	plain [maxShards]uint8 // with own: the bound without that correction, for when it goes stale
}

// bound is the bound for a short block of k data packets closed at now; 0: none, or stale.
func (s *shortTable) bound(k int, now time.Time) int {
	if s == nil || now.UnixNano()-s.at > int64(reportsLost) {
		return 0
	}
	if s.own != 0 && !s.fresh(now) {
		return int(s.plain[k])
	}
	return int(s.m[k])
}

// fresh says whether the short blocks' own correction holds at now.
func (s *shortTable) fresh(now time.Time) bool {
	return s.own != 0 && now.UnixNano()-s.own <= int64(reportsLost)
}

// alone says whether short blocks get parity at now although the target is 0: only with their own
// correction, and if the largest one (last, k-1) needs any.
func (s *shortTable) alone(last int, now time.Time) bool {
	return s != nil && s.fresh(now) && s.bound(last, now) > 0
}

// setShortEps turns on the short-block bound (-shorteps) with failed-block goal eps (0: off),
// building its table. Call before the adapt is in use.
func (a *adapt) setShortEps(eps float64) {
	var t fm.ShortTable
	if eps > 0 {
		t = fm.NewShortTable(a.k, a.max, eps)
	}
	a.useShortTable(eps, t)
}

// useShortTable turns on the short-block bound with goal eps and its table t, built for this
// adapt's k and max (fm.NewShortTable). The table is read-only: sessions share one.
func (a *adapt) useShortTable(eps float64, t fm.ShortTable) {
	a.eps, a.pfail = 0, nil
	if eps > 0 {
		a.eps, a.pfail = eps, t
	}
	a.shortSteer.Goal = a.eps
}

// shortMin is mε(k): the fewest parity packets for a block of k data packets to fail at most eps
// of the time at loss p, or max if none do (best effort).
func (a *adapt) shortMin(k int, p float64) int { return a.pfail.Min(k, p) }

// shortBound is the lower bound for a short block of k data packets closed at now: mε(k) at the
// latest valid estimate, or 0 if there is none or no report confirmed it within reportsLost.
func (a *adapt) shortBound(k int, now time.Time) int {
	if k < 1 || k >= a.k {
		return 0
	}
	return a.short.Load().bound(k, now)
}

// shortAlone is shortTable.alone for the table in force.
func (a *adapt) shortAlone(now time.Time) bool { return a.short.Load().alone(a.k-1, now) }

// publishShort publishes the bound for every short block size at loss p, as of now.
func (a *adapt) publishShort(p float64, own bool, now time.Time) {
	s := &shortTable{at: now.UnixNano()}
	if own {
		s.own = a.classes.Last().UnixNano()
	}
	for k := 1; k < a.k; k++ {
		s.m[k] = uint8(a.shortMin(k, p))
		if own {
			s.plain[k] = uint8(a.shortMin(k, a.fb.Est))
		}
	}
	a.short.Store(s)
}

// confirmShort marks the published bound as still current at now: a report arrived, and the
// estimate it was computed from still stands. No-op without a bound.
func (a *adapt) confirmShort(now time.Time) {
	if s := a.short.Load(); s != nil {
		if s.own != 0 && !a.classes.Fresh(now) {
			a.publishShort(a.fb.Est, false, now) // the class reports stopped: without their correction
			return
		}
		c := *s
		c.at = now.UnixNano()
		if s.own != 0 {
			c.own = a.classes.Last().UnixNano()
		}
		a.short.Store(&c)
	}
}

// pick returns the smallest m in [min, max] that handles loss p.
func (a *adapt) pick(p float64) int {
	for m := a.min; m < a.max; m++ {
		if a.pmax[m] >= p {
			return m
		}
	}
	return a.max
}

// target is the m for a block opened or closed at now: max if reports stopped.
func (a *adapt) target(now time.Time) int {
	if now.UnixNano()-a.last.Load() > int64(reportsLost) {
		return a.max
	}
	return int(a.cur.Load())
}

// count records the m used for n data packets, for the stats line.
func (a *adapt) count(m, n int) {
	actr.pkts.Add(uint64(n))
	actr.msum.Add(uint64(m * n))
	if m == a.min {
		actr.atMin.Add(uint64(n))
	}
	if m == a.max {
		actr.atMax.Add(uint64(n))
	}
}

// restartPeer forgets the previous process's cumulative report baseline while
// preserving the loss estimate and the floor (or -steer's correction) for this path. Decode goroutine only.
func (a *adapt) restartPeer() {
	a.fb = fm.NewFeedback(a.fb.Est)
	a.last.Store(0)
	a.short.Store(nil)
	a.uAcc, a.dAcc = 0, 0
	a.classes.Restart()
}

// takeShare brings the data share up to now, for the next report, and returns it for the trace's
// record of that report. 0 without -steer. Decode goroutine only.
func (a *adapt) takeShare(now time.Time) uint16 {
	if a == nil || a.steer == nil {
		return 0
	}
	v := a.sent.Load()
	a.shareQ = a.share.Next(uint32(v>>32), uint32(v), now)
	return a.shareQ
}

// countSent adds a closed block of k data and m parity packets to the data share's counts. Encode
// goroutine only.
func (a *adapt) countSent(k, m int) {
	if a.steer == nil {
		return
	}
	a.sentData += uint32(k)
	a.sentShards += uint32(k + m)
	a.sent.Store(uint64(a.sentData)<<32 | uint64(a.sentShards))
}

// report takes a report packet from the peer's decoder.
func (a *adapt) report(b []byte, now time.Time) {
	e, l, u := binary.BigEndian.Uint16(b[1:3]), binary.BigEndian.Uint16(b[3:5]), binary.BigEndian.Uint16(b[5:7])
	a.last.Store(now.UnixNano())
	de, du, sample := a.fb.Report(e, l, u, now)
	if a.eps > 0 && !a.fb.Valid() {
		// A baseline (first report, or after a gap) carries no loss sample: no short-block
		// bound until the next valid delta.
		a.short.Store(nil)
	}
	if !sample {
		if a.eps > 0 {
			// The peer is there and the estimate still stands.
			a.confirmShort(now)
		}
		return
	}
	cur := int(a.cur.Load())
	var m int
	p := a.fb.Est // what the short blocks' bound is for
	s, own := a.classes.Take(now)
	own = own && a.steer != nil && a.eps > 0
	if own {
		m = a.steer.Next(a.pick(a.fb.Est), s.FullData, s.FullLost, now)
		a.shortSteer.Next(s)
		p = a.shortSteer.Loss(p)
	} else if a.steer != nil {
		m = a.steer.Next(a.pick(a.fb.Est), fm.Data(de, a.shareQ, a.k, cur), float64(du), now)
	} else {
		// The data share of the shards, roughly.
		a.judgeFloor(cur, float64(de)*float64(a.k)/float64(a.k+cur), float64(du), now)
		m = max(a.pick(a.fb.Est), a.floor)
	}
	if a.steer != nil {
		steerZ.full.Store(int64(1000 * a.steer.Z))
		steerZ.short.Store(int64(1000 * a.shortSteer.Z))
	}
	a.cur.Store(int32(m))
	if a.eps > 0 {
		a.publishShort(p, own, now)
	}
	if a.tr != nil && m != cur {
		a.tr.rec(&tf.Record{Kind: tf.KAdapt, H0: byte(cur), H1: byte(m)}, trc.now())
	}
}

// judgeFloor adds a report's data packets, accounted and unrecovered, to the current window, and
// moves the burst floor when the window is judged. Without -steer only.
func (a *adapt) judgeFloor(cur int, data, unrec float64, now time.Time) {
	a.dAcc += data
	a.uAcc += unrec
	if a.uAcc > a.goal*a.dAcc && (a.dAcc >= floorWindow || a.uAcc >= floorEvidence) {
		// Lost more than the model expected (bursts): one more parity packet for a while.
		a.floor = min(max(a.floor, cur+1), a.max)
		a.floorAt = now
		a.uAcc, a.dAcc = 0, 0
	} else if a.dAcc >= floorWindow {
		a.uAcc, a.dAcc = 0, 0
		if a.floor > a.min && now.Sub(a.floorAt) >= floorDecay {
			a.floor--
			a.floorAt = now
		}
	}
}
