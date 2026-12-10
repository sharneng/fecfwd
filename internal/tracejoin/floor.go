package tracejoin

import (
	"fmt"
	"strconv"
	"strings"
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
	chainMin    = 1000       // pairs a window needs, else the pair-wide fit is used
)

// ChainFit is P(lost | previous lost) and P(lost | previous delivered).
type ChainFit struct{ AfterLost, AfterOK float64 }

type chainCount struct{ ll, lN, dl, dN int }

func (c chainCount) fit() ChainFit {
	f := ChainFit{}
	if c.lN > 0 {
		f.AfterLost = float64(c.ll) / float64(c.lN)
	}
	if c.dN > 0 {
		f.AfterOK = float64(c.dl) / float64(c.dN)
	}
	return f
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

// FloorResult is one replay of a joined trace.
type FloorResult struct {
	N     int
	Model Model
	// Judged blocks; short ones (k < bk, with parity: the floor applies); ones the floor raised.
	Blocks, Short, Raised int
	// Inner bytes (as traced, without IP/UDP or obfuscation): data, parity sent, parity added.
	DataBytes, ParityBytes, AddedBytes int64
	// Judged data packets; those unrecovered after FEC; blocks with unrecovered data; blocks
	// the replay recovered that the recording lost. Fractional only under Chain.
	DataJudged              int
	Unrecovered, BlocksLost float64
	Saved                   float64
	// Chain: P(lost after lost) and P(lost after delivered) over the whole pair.
	Fit ChainFit
}

// Add sums two replays of the same N and model (e.g. two sessions of one leg).
func (f FloorResult) Add(o FloorResult) FloorResult {
	f.N, f.Model = o.N, o.Model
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
	return f
}

// ParseFEC returns the block size and the most parity a block can get from an -f value:
// k:m (fixed) or k:lo:hi (adaptive).
func ParseFEC(s string) (bk, mmax int, err error) {
	f := strings.Split(s, ":")
	if len(f) < 2 || len(f) > 3 {
		return 0, 0, fmt.Errorf("-f %q: want k:m or k:lo:hi", s)
	}
	bk, err = strconv.Atoi(f[0])
	if err == nil {
		mmax, err = strconv.Atoi(f[len(f)-1])
	}
	if err != nil {
		return 0, 0, fmt.Errorf("-f %q: %v", s, err)
	}
	return bk, mmax, nil
}

// Floor replays r with the parity floor n for a sender of block size bk and at most mmax
// parity per block. Only blocks Join judged count. n = 0 reproduces Join's own counts.
func Floor(r *Result, bk, mmax, n int, model Model) FloorResult {
	type agg struct {
		data, par, got, dataGot int
		dataBytes, parLen       int
		last                    int // index in r.Packets of the block's last packet
		judged                  bool
	}
	per := map[uint32]*agg{}
	var order []uint32
	for i := range r.Packets {
		pk := &r.Packets[i]
		a := per[pk.Seq]
		if a == nil {
			a = &agg{}
			per[pk.Seq] = a
			order = append(order, pk.Seq)
		}
		a.last = i
		if pk.Parity {
			a.par++
			a.parLen = int(pk.Len)
		} else {
			a.data++
			a.dataBytes += int(pk.Len)
			a.judged = a.judged || pk.Judged
		}
		if pk.Outcome == Delivered {
			a.got++
			if !pk.Parity {
				a.dataGot++
			}
		}
	}
	bad := func(o Outcome) bool { return o != Delivered }
	res := FloorResult{N: n, Model: model}
	var win map[int64]chainCount
	var all chainCount
	if model == Chain {
		win, all = fitChain(r)
		res.Fit = all.fit()
	}
	for _, seq := range order {
		a := per[seq]
		if !a.judged {
			continue
		}
		k, m := a.data, a.par
		res.Blocks++
		res.DataJudged += a.data
		res.DataBytes += int64(a.dataBytes)
		res.ParityBytes += int64(m * a.parLen)
		add := 0
		if m > 0 && k < bk { // m > 0: the controller's target is above 0 (short blocks round up)
			res.Short++
			add = max(m, min(n, mmax)) - m
		}
		wasLost := a.got < k && a.dataGot < a.data
		pFail := 0.0 // the replayed block's probability of unrecovered data
		if wasLost {
			pFail = 1
		}
		if add > 0 {
			res.Raised++
			res.AddedBytes += int64(add * a.parLen)
			last := &r.Packets[a.last]
			prev := bad(last.Outcome)
			if wasLost {
				switch model {
				case Chain:
					c := win[last.TX-last.TX%chainWindow]
					if c.lN+c.dN < chainMin {
						c = all
					}
					pFail = 1 - c.fit().pDeliver(add, k-a.got, prev)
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
		if wasLost {
			res.Saved += 1 - pFail
		}
	}
	return res
}
