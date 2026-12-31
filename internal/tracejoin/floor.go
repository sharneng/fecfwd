package tracejoin

import (
	"fmt"
	"sort"
	"strconv"
	"strings"
	"time"

	fm "github.com/sharneng/fecfwd/internal/fecmodel"
)

// The parity floor's what-if (issue #16): replay a joined trace as if the sender had raised
// every short block's parity count to the floor N, m = max(m, min(N, mmax)), and judge the
// blocks again. The recorded packets keep their recorded outcomes. The parity packets the
// floor adds were never sent, so their outcome is modeled from the packets sent next to them.

// Model gives the outcome of a parity packet the floor adds. It would have gone out right
// after its block's last packet, so its neighbours are that packet and the next packet the
// sender sent. Under BothLost and EitherLost every packet a block gains shares one outcome.
type Model int

const (
	// BothLost: an added packet is lost only if both neighbours were.
	BothLost Model = iota
	// EitherLost: an added packet is lost if either neighbour was (the pessimistic edge).
	EitherLost
	// Chain: added packets continue a two-state chain from the block's last packet, with
	// P(lost after lost) and P(lost after delivered) measured over recorded packets sent within
	// chainGap of each other, per chainWindow (the whole pair if a window has too few).
	// Outcomes are expected values, so counts are fractional.
	Chain
)

func (m Model) String() string { return [...]string{"both-lost", "either-lost", "chain"}[m] }

const (
	chainGap    = 1000       // µs: back to back (one sendmmsg call, or the next)
	chainWindow = 60_000_000 // µs
	// Transitions out of a state an estimate needs: a window's, else the session's. With
	// neither, the chain has no estimate for that state (see FloorResult.Fallback).
	chainMinState = 100
)

// ChainFit is P(lost | previous lost) and P(lost | previous delivered), with the number of
// transitions out of each state each was measured over.
type ChainFit struct {
	AfterLost, AfterOK float64
	LostN, OKN         int
}

type chainCount struct{ ll, lN, dl, dN int }

func (c chainCount) fit() ChainFit {
	f := ChainFit{LostN: c.lN, OKN: c.dN}
	if c.lN > 0 {
		f.AfterLost = float64(c.ll) / float64(c.lN)
	}
	if c.dN > 0 {
		f.AfterOK = float64(c.dl) / float64(c.dN)
	}
	return f
}

// chainAt is the fit for a block whose last packet was at t: each state from its window if
// the window has enough transitions out of it, else from the session; ok is false if a state
// the replay needs (the start state, and the other one too when more than one packet is
// added) has enough in neither.
func chainAt(win map[int64]chainCount, all chainCount, t int64, prevLost bool, add int) (ChainFit, bool) {
	w, s := win[t-t%chainWindow].fit(), all.fit()
	f := ChainFit{}
	okL, okD := true, true
	switch {
	case w.LostN >= chainMinState:
		f.AfterLost = w.AfterLost
	case s.LostN >= chainMinState:
		f.AfterLost = s.AfterLost
	default:
		okL = false
	}
	switch {
	case w.OKN >= chainMinState:
		f.AfterOK = w.AfterOK
	case s.OKN >= chainMinState:
		f.AfterOK = s.AfterOK
	default:
		okD = false
	}
	if add > 1 {
		return f, okL && okD
	}
	if prevLost {
		return f, okL
	}
	return f, okD
}

// fitChain measures the chain per window of r's packets, keyed by window start, and pair-wide.
func fitChain(r *Result) (map[int64]chainCount, chainCount) {
	win := map[int64]chainCount{}
	var all chainCount
	judged := func(o Outcome) bool { return o == Delivered || o == Late || o == Lost }
	for i := 1; i < len(r.Packets); i++ {
		a, b := &r.Packets[i-1], &r.Packets[i]
		if b.TX-a.TX > chainGap || !judged(a.Outcome) || !judged(b.Outcome) {
			continue
		}
		w := b.TX - b.TX%chainWindow
		c := win[w]
		if a.Outcome == Delivered {
			c.dN++
			all.dN++
			if b.Outcome != Delivered {
				c.dl++
				all.dl++
			}
		} else {
			c.lN++
			all.lN++
			if b.Outcome != Delivered {
				c.ll++
				all.ll++
			}
		}
		win[w] = c
	}
	return win, all
}

// pDeliver is the probability that at least need of add packets get through, the chain
// starting after a packet that was lost (prevLost) or delivered.
func (f ChainFit) pDeliver(add, need int, prevLost bool) float64 {
	if need <= 0 {
		return 1
	}
	// p[s][g]: probability of state s (0 delivered, 1 lost) for the last packet with g delivered so far.
	p := [2][]float64{make([]float64, add+1), make([]float64, add+1)}
	if prevLost {
		p[1][0] = 1
	} else {
		p[0][0] = 1
	}
	for i := 0; i < add; i++ {
		q := [2][]float64{make([]float64, add+1), make([]float64, add+1)}
		for s := 0; s < 2; s++ {
			pl := f.AfterOK
			if s == 1 {
				pl = f.AfterLost
			}
			for g := 0; g <= i; g++ {
				q[1][g] += p[s][g] * pl
				q[0][g+1] += p[s][g] * (1 - pl)
			}
		}
		p = q
	}
	ok := 0.0
	for g := need; g <= add; g++ {
		ok += p[0][g] + p[1][g]
	}
	return ok
}

// Setting is what the replay applies: the sender's block size and most parity per block (from
// its fec), the adaptive minimum target Min (k:Min:max; 0: as recorded), the parity floor N, and
// the sender's block-timeout in µs (0: the default, 4 ms), which Min needs to re-form blocks.
//
// Eps, if above 0, replays short-target (issue #31): a short block that gets parity gets at least
// mε(k), the parity for at most Eps of such blocks to fail at the loss estimate the sender had
// when the block closed. The estimate is the sender's own, run over the reports it received
// (Result.ReportLog) from Est0, the estimate it starts from. Those reports come from the
// recorded run, so the replay can't show how the extra parity would have changed later reports.
type Setting struct {
	BK, Max, Min, N int
	Timeout         int64
	Eps, Est0       float64
}

// KStat is one block size's part of a replay. The Est* fields cover only the blocks that closed
// with a valid estimate from fresh reports (the cohort): their count and data packets, their
// replayed failed blocks and unrecovered data, and the loss model's expectation of both at that
// estimate with the replayed parity (Exp*). Compare Exp* with Est*, not with the totals.
type KStat struct {
	Blocks, Raised, Data    int
	AddedBytes              int64
	BlocksLost, Unrecovered float64

	Estimated, EstData      int
	EstBlocksLost, EstUnrec float64
	ExpFailed, ExpUnrec     float64
}

func (k KStat) add(o KStat) KStat {
	k.Blocks += o.Blocks
	k.Raised += o.Raised
	k.Data += o.Data
	k.Estimated += o.Estimated
	k.EstData += o.EstData
	k.EstBlocksLost += o.EstBlocksLost
	k.EstUnrec += o.EstUnrec
	k.AddedBytes += o.AddedBytes
	k.BlocksLost += o.BlocksLost
	k.Unrecovered += o.Unrecovered
	k.ExpFailed += o.ExpFailed
	k.ExpUnrec += o.ExpUnrec
	return k
}

// FloorResult is one replay of a joined trace.
type FloorResult struct {
	Setting
	Model Model
	// Judged blocks; short ones the floor applies to (k < bk, target above 0); ones raised.
	Blocks, Short, Raised int
	// Inner bytes (as traced, without IP/UDP or obfuscation): data, parity sent, parity added.
	DataBytes, ParityBytes, AddedBytes int64
	// Judged data packets; those unrecovered after FEC; blocks with unrecovered data; blocks
	// the replay recovered that the recording lost. Fractional only under Chain.
	DataJudged              int
	Unrecovered, BlocksLost float64
	Saved                   float64
	// Chain: P(lost after lost) and P(lost after delivered) over the whole pair; blocks for
	// which the trace had too few transitions to estimate the chain: their added packets are
	// taken as lost (the fallback), and the result is a bound for them, not an estimate.
	Fit      ChainFit
	Fallback int
	// By block size k (index k, 1 … BK).
	ByK []KStat
}

// Add sums two replays of the same setting and model (e.g. two sessions of one leg).
func (f FloorResult) Add(o FloorResult) FloorResult {
	f.Setting, f.Model = o.Setting, o.Model
	f.Blocks += o.Blocks
	f.Short += o.Short
	f.Raised += o.Raised
	f.DataBytes += o.DataBytes
	f.ParityBytes += o.ParityBytes
	f.AddedBytes += o.AddedBytes
	f.DataJudged += o.DataJudged
	f.Unrecovered += o.Unrecovered
	f.BlocksLost += o.BlocksLost
	f.Saved += o.Saved
	f.Fallback += o.Fallback
	if len(f.ByK) < len(o.ByK) {
		f.ByK = append(f.ByK, make([]KStat, len(o.ByK)-len(f.ByK))...)
	}
	for k := range o.ByK {
		f.ByK[k] = f.ByK[k].add(o.ByK[k])
	}
	return f
}

// ParseFEC returns the block size and the most parity a block can get from an fec value:
// k:m (fixed) or k:lo:hi (adaptive).
func ParseFEC(s string) (bk, mmax int, err error) {
	f := strings.Split(s, ":")
	if len(f) < 2 || len(f) > 3 {
		return 0, 0, fmt.Errorf("fec %q: want k:m or k:lo:hi", s)
	}
	bk, err = strconv.Atoi(f[0])
	if err == nil {
		mmax, err = strconv.Atoi(f[len(f)-1])
	}
	if err != nil {
		return 0, 0, fmt.Errorf("fec %q: %v", s, err)
	}
	return bk, mmax, nil
}

// Floor replays r with setting s. Only blocks Join judged count. Min 0 and N 0 reproduce
// Join's own counts.
//
// A block's recorded m is ⌈t·k/bk⌉ for the target t the controller had (m > 0 exactly when
// t > 0). The floor raises short blocks whose target is above 0 to min(N, mmax).
//
// A minimum target Min changes the blocks themselves. At target 0 the encoder sends each data
// packet as a block of its own, with no parity; at a positive target it collects data packets
// into blocks of up to bk, closed by the timeout. So runs of consecutive zero-target blocks are
// re-formed the encoder's way (a block opens at its first packet's send time and closes at bk
// packets or after the timeout) before parity is added. Every block then gets at least
// ⌈Min·k/bk⌉ parity (⌈max(t, Min)·k/bk⌉ = max(m, ⌈Min·k/bk⌉)), and the floor applies to every
// short block. The controller's own reaction to the setting (its target follows measured loss,
// which the extra parity doesn't change, but also unrecovered loss, which it does) isn't
// replayed. Blocks and failed blocks count the replayed blocks; Saved is the recorded failed
// blocks minus the replayed ones.
func Floor(r *Result, s Setting, model Model) FloorResult {
	bk, mmax, n := s.BK, s.Max, s.N
	timeout := s.Timeout
	if timeout <= 0 {
		timeout = 4000
	}
	type blk struct {
		data, par, got, dataGot int
		dataBytes, parLen, dlen int   // dlen: largest data packet
		first                   int64 // send time of the first packet
		last                    int   // index in r.Packets of the block's last packet
		judged                  bool
		seq                     uint32
		reformed                bool // a zero-target block replayed under Min: its close is synthetic
	}
	per := map[uint32]*blk{}
	var order []*blk
	for i := range r.Packets {
		pk := &r.Packets[i]
		a := per[pk.Seq]
		if a == nil {
			a = &blk{first: pk.TX, seq: pk.Seq}
			per[pk.Seq] = a
			order = append(order, a)
		}
		a.last = i
		if pk.Parity {
			a.par++
			a.parLen = int(pk.Len)
		} else {
			a.data++
			a.dataBytes += int(pk.Len)
			a.dlen = max(a.dlen, int(pk.Len))
			a.judged = a.judged || pk.Judged
		}
		if pk.Outcome == Delivered {
			a.got++ // in time: counts toward repair
		}
		if pk.DataDelivered() {
			a.dataGot++ // forwarded, in time or late
		}
	}
	res := FloorResult{Setting: s, Model: model}
	recLost := 0
	var blocks []*blk // judged blocks as the replayed sender would form them
	var open *blk     // re-formed block being filled from zero-target blocks
	for _, a := range order {
		if !a.judged {
			open = nil // a run of zero-target blocks needs every one of its packets judged
			continue
		}
		res.DataBytes += int64(a.dataBytes)
		res.ParityBytes += int64(a.par * a.parLen)
		if a.got < a.data && a.dataGot < a.data {
			recLost++
		}
		if s.Min == 0 || a.par > 0 || a.data != 1 {
			open = nil
			blocks = append(blocks, a)
			continue
		}
		// A zero-target block: one data packet.
		if open != nil && open.data < bk && r.Packets[a.last].TX-open.first < timeout {
			open.data++
			open.got += a.got
			open.dataGot += a.dataGot
			open.dataBytes += a.dataBytes
			open.dlen = max(open.dlen, a.dlen)
			open.last = a.last
			open.reformed = true
			continue
		}
		c := *a
		c.reformed = true
		open = &c
		blocks = append(blocks, open)
	}

	bad := func(o Outcome) bool { return o != Delivered }
	var win map[int64]chainCount
	var all chainCount
	if model == Chain {
		win, all = fitChain(r)
		res.Fit = all.fit()
	}
	// Close times (µs). A recorded block: its block-close record, else the send time of its last
	// packet. A block re-formed under Min closes as the encoder would close it: at its bk-th data
	// packet, else at the timeout after its first.
	closes := make([]int64, len(blocks))
	for i, a := range blocks {
		c, ok := r.Closes[a.seq]
		switch {
		case a.reformed && a.data >= bk:
			closes[i] = r.Packets[a.last].TX
		case a.reformed:
			closes[i] = a.first + timeout
		case ok:
			closes[i] = c
		default:
			closes[i] = r.Packets[a.last].TX
		}
	}
	est, fresh := LiveEstimate(r, closes, s.Est0)
	var tbl fm.ShortTable
	if s.Eps > 0 {
		tbl = fm.NewShortTable(bk, mmax, s.Eps)
	}
	res.ByK = make([]KStat, bk+1)
	for i, a := range blocks {
		k, m := a.data, a.par
		res.Blocks++
		res.DataJudged += a.data
		if a.parLen == 0 {
			a.parLen = a.dlen + 2 // a shard is the largest payload and its 2-byte length
		}
		mt := m
		if s.Min > 0 {
			mt = max(m, min((s.Min*k+bk-1)/bk, mmax))
		}
		if (m > 0 || s.Min > 0) && k < bk {
			res.Short++
			mt = max(mt, min(n, mmax))
			if tbl != nil && fresh[i] {
				mt = max(mt, tbl.Min(k, est[i]))
			}
		}
		add := mt - m
		ks := KStat{Blocks: 1, Data: a.data}
		if fresh[i] {
			ks.Estimated = 1
			ks.ExpFailed = fm.Failed(k, mt, est[i])
			ks.ExpUnrec = fm.Residual(k, mt, est[i]) * float64(k)
		}
		pFail := 0.0 // the replayed block's probability of unrecovered data
		if a.got < k && a.dataGot < a.data {
			pFail = 1
		}
		if add > 0 {
			res.Raised++
			res.AddedBytes += int64(add * a.parLen)
			ks.Raised = 1
			ks.AddedBytes = int64(add * a.parLen)
			last := &r.Packets[a.last]
			prev := bad(last.Outcome)
			if pFail > 0 {
				switch model {
				case Chain:
					if f, ok := chainAt(win, all, last.TX, prev, add); ok {
						pFail = 1 - f.pDeliver(add, k-a.got, prev)
					} else {
						res.Fallback++ // no estimate: the added packets count as lost
					}
				default:
					lost := prev
					if a.last+1 < len(r.Packets) {
						if o := r.Packets[a.last+1].Outcome; o != Unknown {
							if model == BothLost {
								lost = prev && bad(o)
							} else {
								lost = prev || bad(o)
							}
						}
					}
					if !lost && a.got+add >= k {
						pFail = 0
					}
				}
			}
		}
		res.BlocksLost += pFail
		res.Unrecovered += pFail * float64(a.data-a.dataGot)
		ks.BlocksLost = pFail
		ks.Unrecovered = pFail * float64(a.data-a.dataGot)
		if fresh[i] {
			ks.EstData = a.data
			ks.EstBlocksLost, ks.EstUnrec = ks.BlocksLost, ks.Unrecovered
		}
		if k <= bk {
			res.ByK[k] = res.ByK[k].add(ks)
		}
	}
	res.Saved = float64(recLost) - res.BlocksLost
	return res
}

// LiveEstimate runs the sender's loss estimator (fecmodel.Feedback, from est0) over the reports
// it received, and gives the estimate at each close time and whether it was valid and fresh
// then: a loss sample since the last baseline, and a report within ReportsLost. That is when
// the sender would have applied a short-target bound.
func LiveEstimate(r *Result, closes []int64, est0 float64) (est []float64, fresh []bool) {
	est, fresh = make([]float64, len(closes)), make([]bool, len(closes))
	idx := make([]int, len(closes))
	for i := range idx {
		idx[i] = i
	}
	sort.SliceStable(idx, func(a, b int) bool { return closes[idx[a]] < closes[idx[b]] })
	fb := fm.NewFeedback(est0)
	j, last := 0, int64(0)
	for _, i := range idx {
		for ; j < len(r.ReportLog) && r.ReportLog[j].At <= closes[i]; j++ {
			rp := r.ReportLog[j]
			fb.Report(rp.E, rp.L, rp.U, time.UnixMicro(rp.At))
			last = rp.At
		}
		est[i] = fb.Est
		fresh[i] = fb.Valid() && closes[i]-last <= fm.ReportsLost.Microseconds()
	}
	return est, fresh
}

// StartEstimate is the loss estimate an adaptive sender with fec fec and target target (%, as in
// the trace header) starts from: what the parity halfway between min and max (rounded up) is
// sized for. 0 for fixed FEC.
func StartEstimate(fec, target string) (float64, error) {
	f := strings.Split(fec, ":")
	if len(f) != 3 {
		return 0, nil
	}
	bk, e1 := strconv.Atoi(f[0])
	lo, e2 := strconv.Atoi(f[1])
	hi, e3 := strconv.Atoi(f[2])
	tg, e4 := strconv.ParseFloat(target, 64)
	for _, e := range []error{e1, e2, e3, e4} {
		if e != nil {
			return 0, fmt.Errorf("fec %q target %q: %v", fec, target, e)
		}
	}
	mid := (lo + hi + 1) / 2
	return fm.MaxLoss(func(p float64) float64 { return fm.Residual(bk, mid, p) }, tg/100), nil
}
