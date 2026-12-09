package main

// Adaptive FEC (-f k:min:max). The receiver of a direction measures its wire loss (decoder
// accounting, fec.go) and sends it back in report packets; the sender picks the parity per
// block within [min, max] from them. See https://github.com/sharneng/fecfwd/issues/1.
//
// Report packet, 7 bytes: deliberately shorter than the 8-byte header, so versions before
// adaptive FEC drop it without touching their decoder (with -k their unwrap rejects it as
// too short; without -k packet() counts it as bad).
//
//	[0]   tReport
//	[1:3] shards expected, cumulative, mod 2^16
//	[3:5] shards lost (net of late arrivals), cumulative, mod 2^16
//	[5:7] data packets lost and not rebuilt, cumulative, mod 2^16

import (
	"encoding/binary"
	"math"
	"sync/atomic"
	"time"

	tf "github.com/sharneng/fecfwd/internal/tracefmt"
)

const (
	tReport     = 0xA7
	reportLen   = 7
	reportEvery = 100 * time.Millisecond
	// The default target (-target, in %): at most this share of data lost after repair.
	defaultTarget = 0.001
	// The loss estimate rises fast (averaging over about upPkts packets) and falls slowly
	// (time constant downTau, while reports carry packets).
	upPkts     = 200
	downTau    = 10 * time.Second
	floorDecay = 10 * time.Second
	// Unrecovered loss is judged over windows of floorWindow data packets (10 lost at the
	// target), or sooner once floorEvidence are lost.
	floorWindow   = 10000
	floorEvidence = 20
	reportsLost   = 2 * time.Second // no report for this long: send max
)

// encodeReport writes a report of the decoder's counters into b and returns its length.
func (d *decoder) encodeReport(b []byte) int {
	b[0] = tReport
	binary.BigEndian.PutUint16(b[1:3], uint16(d.expected))
	binary.BigEndian.PutUint16(b[3:5], uint16(d.lost-d.late))
	binary.BigEndian.PutUint16(b[5:7], uint16(d.unrecovered-d.lateData))
	return reportLen
}

func isReport(b []byte, n int) bool { return n == reportLen && b[0] == tReport }

// Totals over all adaptive encoders, per data packet, for the stats line.
var actr struct{ pkts, msum, atMin, atMax atomic.Uint64 }

// adapt chooses m for one sender. report() runs on the decode goroutine, target() and
// count() on the encode goroutine.
type adapt struct {
	k, min, max int
	goal        float64   // the one target: at most this share of data lost after repair
	pmax        []float64 // pmax[m]: the highest random loss at which k:m meets target

	cur  atomic.Int32 // chosen m
	last atomic.Int64 // unix nanoseconds of the last report: the peer is there
	tr   *stream      // -trace: adapt records when m changes (nil: off)

	// decode goroutine only
	have       bool
	e0, l0, u0 uint16
	at0        time.Time // when e0, l0, u0 were taken: the next sample covers the time since
	est        float64   // loss estimate
	floor      int
	floorAt    time.Time
	uAcc, dAcc float64 // unrecovered and data packets in the current window
}

// newAdapt: m in [min, max] for blocks of k, aiming at target (share of data lost after
// repair). m is picked from the measured loss with a random-loss model, no margin; measured
// unrecovered loss above target (bursts) raises a floor.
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
	a.est = a.pmax[mid]
	return a
}

// residual is the expected share of data lost after repair in a block of k data and m
// parity packets, at independent loss p: blocks that lose more than m packets lose j*k/n
// data packets of k on average.
func residual(k, m int, p float64) float64 {
	n := k + m
	if p <= 0 {
		return 0
	}
	if p >= 1 {
		return 1
	}
	lp, lq := math.Log(p), math.Log1p(-p)
	ln, _ := math.Lgamma(float64(n + 1))
	r := 0.0
	for j := m + 1; j <= n; j++ {
		lj, _ := math.Lgamma(float64(j + 1))
		lnj, _ := math.Lgamma(float64(n - j + 1))
		r += math.Exp(ln-lj-lnj+float64(j)*lp+float64(n-j)*lq) * float64(j) / float64(n)
	}
	return r
}

func maxLoss(k, m int, target float64) float64 {
	lo, hi := 0.0, 1.0
	for i := 0; i < 50; i++ {
		mid := (lo + hi) / 2
		if residual(k, m, mid) <= target {
			lo = mid
		} else {
			hi = mid
		}
	}
	return lo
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

// report takes a report packet from the peer's decoder.
func (a *adapt) report(b []byte, now time.Time) {
	e, l, u := binary.BigEndian.Uint16(b[1:3]), binary.BigEndian.Uint16(b[3:5]), binary.BigEndian.Uint16(b[5:7])
	dt := time.Duration(now.UnixNano() - a.last.Load())
	stale := dt > reportsLost
	a.last.Store(now.UnixNano())
	if !a.have || stale {
		// First report, or after a gap long enough for the counters to have wrapped.
		a.have, a.e0, a.l0, a.u0, a.at0 = true, e, l, u, now
		return
	}
	de := int(e - a.e0)
	dl := max(int(int16(l-a.l0)), 0) // net of late arrivals: may go down a little
	du := max(int(int16(u-a.u0)), 0)
	if de == 0 {
		// Nothing accounted since the last sample (accounting is per block); it still shows the
		// peer is there. The next sample covers this time too: the decay is per time, not report.
		return
	}
	span := now.Sub(a.at0)
	a.e0, a.l0, a.u0, a.at0 = e, l, u, now
	if de > 1<<15 || dl > de || du > de {
		return // implausible: resync
	}
	p := float64(dl) / float64(de)
	if p > a.est {
		a.est += float64(de) / float64(de+upPkts) * (p - a.est)
	} else {
		a.est += -math.Expm1(-float64(span)/float64(downTau)) * (p - a.est)
	}

	cur := int(a.cur.Load())
	a.dAcc += float64(de) * float64(a.k) / float64(a.k+cur) // data share of the shards, roughly
	a.uAcc += float64(du)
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
	m := max(a.pick(a.est), a.floor)
	a.cur.Store(int32(m))
	if a.tr != nil && m != cur {
		a.tr.rec(&tf.Record{Kind: tf.KAdapt, H0: byte(cur), H1: byte(m)}, trc.now())
	}
}
