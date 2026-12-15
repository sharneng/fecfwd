// Package fecmodel holds the loss model and the loss estimator of adaptive FEC, shared by
// fecfwd's controller and fectrace's replays, so a replay sizes parity the way the sender does.
package fecmodel

import (
	"math"
	"time"
)

const (
	// The loss estimate rises fast (averaging over about UpPkts packets) and falls slowly
	// (time constant DownTau, while reports carry packets).
	UpPkts  = 200
	DownTau = 10 * time.Second
	// ReportsLost: no report for this long and the sender sends max; the next report only sets
	// a new baseline.
	ReportsLost = 2 * time.Second
)

// lgf[i] is ln(i!) for every block size (at most 256 shards).
var lgf = func() (t [257]float64) {
	for i := range t {
		t[i], _ = math.Lgamma(float64(i + 1))
	}
	return
}()

// tail sums P(j of n lost) for j > m at independent loss p, each term weighted by w(j, n).
func tail(k, m int, p float64, w func(j, n int) float64) float64 {
	n := k + m
	if p <= 0 {
		return 0
	}
	if p >= 1 {
		return w(n, n)
	}
	lp, lq := math.Log(p), math.Log1p(-p)
	r := 0.0
	for j := m + 1; j <= n; j++ {
		r += math.Exp(lgf[n]-lgf[j]-lgf[n-j]+float64(j)*lp+float64(n-j)*lq) * w(j, n)
	}
	return r
}

// Residual is the expected share of data lost after repair in a block of k data and m parity
// packets, at independent loss p: blocks that lose more than m packets lose j*k/n data packets
// of k on average.
func Residual(k, m int, p float64) float64 {
	return tail(k, m, p, func(j, n int) float64 { return float64(j) / float64(n) })
}

// Failed is the probability that a block of k data and m parity packets fails, losing more
// than m of its k+m packets at independent loss p. Unlike Residual it doesn't weight the tail
// by the data lost: it counts blocks, not packets (issue #31).
func Failed(k, m int, p float64) float64 {
	return tail(k, m, p, func(int, int) float64 { return 1 })
}

// MaxLoss is the highest loss p at which f(p) stays within goal, for f rising with p.
func MaxLoss(f func(p float64) float64, goal float64) float64 {
	lo, hi := 0.0, 1.0
	for i := 0; i < 50; i++ {
		mid := (lo + hi) / 2
		if f(mid) <= goal {
			lo = mid
		} else {
			hi = mid
		}
	}
	return lo
}

// ShortTable is, per short block size k (1 … bk-1) and parity m (0 … max), the highest random
// loss at which a block of k data and m parity fails at most eps of the time.
type ShortTable [][]float64

// NewShortTable builds the table for blocks of bk, at most max parity, failed-block goal eps.
func NewShortTable(bk, max int, eps float64) ShortTable {
	t := make(ShortTable, bk)
	for k := 1; k < bk; k++ {
		t[k] = make([]float64, max+1)
		for m := 0; m <= max; m++ {
			t[k][m] = MaxLoss(func(p float64) float64 { return Failed(k, m, p) }, eps)
		}
	}
	return t
}

// Min is mε(k): the fewest parity packets for a block of k data packets to fail at most eps of
// the time at loss p, or max if none do (best effort).
func (t ShortTable) Min(k int, p float64) int {
	row := t[k]
	for m := 0; m < len(row)-1; m++ {
		if row[m] >= p {
			return m
		}
	}
	return len(row) - 1
}

// Feedback is the sender's view of one receiver's loss reports: the report counters and the
// loss estimate they feed. Not safe for concurrent use.
type Feedback struct {
	Est        float64 // the loss estimate
	P          float64 // the latest loss sample (lost / expected over its span), for replays
	have       bool
	valid      bool // a loss sample arrived since the last baseline
	e0, l0, u0 uint16
	at0        time.Time // when e0, l0, u0 were taken: the next sample covers the time since
	last       time.Time // the last report
}

// NewFeedback starts with estimate est, until reports say otherwise.
func NewFeedback(est float64) *Feedback { return &Feedback{Est: est} }

// Valid says whether Est rests on a loss sample taken since the last baseline: the first
// report, and the first after ReportsLost without one, only set a baseline.
func (f *Feedback) Valid() bool { return f.valid }

// Report takes a report's counters (shards expected, lost net of late arrivals, data
// unrecovered; cumulative, mod 2^16) received at now. sample says it carried a loss sample,
// which updated Est; de and du are its expected and unrecovered deltas.
func (f *Feedback) Report(e, l, u uint16, now time.Time) (de, du int, sample bool) {
	stale := !f.last.IsZero() && now.Sub(f.last) > ReportsLost
	f.last = now
	if !f.have || stale {
		// First report, or after a gap long enough for the counters to have wrapped.
		f.have, f.valid, f.e0, f.l0, f.u0, f.at0 = true, false, e, l, u, now
		return 0, 0, false
	}
	de = int(e - f.e0)
	dl := max(int(int16(l-f.l0)), 0) // net of late arrivals: may go down a little
	du = max(int(int16(u-f.u0)), 0)
	if de == 0 {
		// Nothing accounted since the last sample (accounting is per block); it still shows the
		// peer is there. The next sample covers this time too: the decay is per time, not report.
		return 0, 0, false
	}
	span := now.Sub(f.at0)
	f.e0, f.l0, f.u0, f.at0 = e, l, u, now
	if de > 1<<15 || dl > de || du > de {
		return 0, 0, false // implausible: resync
	}
	p := float64(dl) / float64(de)
	f.P = p
	if p > f.Est {
		f.Est += float64(de) / float64(de+UpPkts) * (p - f.Est)
	} else {
		f.Est += -math.Expm1(-float64(span)/float64(DownTau)) * (p - f.Est)
	}
	f.valid = true
	return de, du, true
}
