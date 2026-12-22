package tracejoin

import (
	"fmt"
	"sort"
)

// The target sweep (issue #36): the controller replayed with other loss targets over the
// recorded blocks, compared on the blocks every candidate replayed. A looser target mostly gives
// blocks fewer parity shards than recorded, and those outcomes are exact (the trace says which
// of the first mc parity shards arrived in time); blocks given more parity than recorded take
// the added shards' outcomes from a loss mapping, as in #33.

// Fails is, per block, the probability that it loses data after repair with the candidate's
// parity under mapping mp; -1 for a block not kept.
func Fails(bs []RBlock, run *CapRun, keep []bool, m *LossModel, mp Mapping) []float64 {
	out := make([]float64, len(bs))
	for i := range bs {
		out[i] = -1
		if keep[i] {
			out[i], _ = m.PFail(&bs[i], run.MC[i], mp)
		}
	}
	return out
}

// Modeled counts the kept blocks whose outcome depends on parity shards that were never sent:
// given more parity than recorded, and short of k without the added shards. (Under a mapping
// without a fit, such a block is taken as failed: its probability is 1, still modeled.)
func Modeled(bs []RBlock, run *CapRun, keep []bool) int {
	n := 0
	for i := range bs {
		b := &bs[i]
		if keep[i] && run.MC[i] > b.M && b.DataGot < b.K && b.Got(b.M) < b.K {
			n++
		}
	}
	return n
}

// SizeBands are the block sizes (data packets) the sweep reports loss by.
var SizeBands = [][2]int{{1, 1}, {2, 4}, {5, 9}, {10, 14}, {15, 19}, {20, 255}}

// SizeRow is one band's kept blocks: their data, expected unrecovered data, and parity sent.
type SizeRow struct {
	Blocks, Data, Parity int
	Unrec                float64
}

// BySize tallies the kept blocks by SizeBands.
func BySize(bs []RBlock, run *CapRun, fail []float64) []SizeRow {
	out := make([]SizeRow, len(SizeBands))
	for i := range bs {
		if fail[i] < 0 {
			continue
		}
		b := &bs[i]
		for j, sb := range SizeBands {
			if b.K >= sb[0] && b.K <= sb[1] {
				r := &out[j]
				r.Blocks++
				r.Data += b.K
				r.Parity += run.MC[i]
				r.Unrec += fail[i] * float64(b.Unrec())
				break
			}
		}
	}
	return out
}

// WindowUnrec sums the kept blocks' expected unrecovered data into windows of win µs from from,
// by block close.
func WindowUnrec(bs []RBlock, fail []float64, from, win int64, n int) []float64 {
	out := make([]float64, n)
	for i := range bs {
		if fail[i] <= 0 {
			continue
		}
		if j, ok := binAt(bs[i].Close, from, win, n); ok {
			out[j] += fail[i] * float64(bs[i].Unrec())
		}
	}
	return out
}

// AlignedUnrec is WindowUnrec on windows aligned to multiples of win (wall-clock seconds for
// 1 s), over the span of all of bs's closes: the same windows whichever blocks a run keeps.
// Plan its array with DenseBudget.Windows first; a span over MaxBinBytes is an error here too.
func AlignedUnrec(bs []RBlock, fail []float64, win int64) ([]float64, error) {
	if len(bs) == 0 {
		return nil, nil
	}
	var d DenseBudget
	lo, hi := closes(bs)
	from, n, err := Span(lo, hi, win)
	if err != nil {
		return nil, fmt.Errorf("%d µs windows: %v", win, err)
	}
	nw, err := d.Reserve(n, 1, fmt.Sprintf("%d µs windows", win))
	if err != nil {
		return nil, err
	}
	return WindowUnrec(bs, fail, from, win, nw), nil
}

// WinStats describes windows of unrecovered data: how many had any (at least 1 expected), at
// least 10 and at least 100, the largest, and the 99.9th percentile of the windows with any.
type WinStats struct {
	Any, Ten, Hundred int
	Max, P999         float64
}

func WindowStats(w []float64) WinStats {
	var s WinStats
	for _, v := range w {
		if v >= 1 {
			s.Any++
		}
		if v >= 10 {
			s.Ten++
		}
		if v >= 100 {
			s.Hundred++
		}
		s.Max = max(s.Max, v)
	}
	if s.Any > 0 {
		nz := make([]float64, 0, s.Any) // at most the RatesScratch a replay plans for
		for _, v := range w {
			if v >= 1 {
				nz = append(nz, v)
			}
		}
		sort.Float64s(nz)
		s.P999 = nz[min(len(nz)-1, int(float64(len(nz))*0.999))]
	}
	return s
}

// RunStats are runs of consecutive unrecovered data packets, in send order over the kept
// blocks' data packets (a block not kept ends a run). A block counts as failed when its fail
// probability is at least one half: exact but for Modeled blocks.
type RunStats struct {
	Runs, Max      int
	Ge2, Ge5, Ge20 int // runs of at least 2, 5 and 20 data packets
	Lost           int // data packets in runs
}

func LossRuns(r *Result, bs []RBlock, fail []float64) RunStats {
	idx := make(map[uint32]int, len(bs))
	for i := range bs {
		idx[bs[i].Seq] = i
	}
	var s RunStats
	run := 0
	end := func() {
		if run == 0 {
			return
		}
		s.Runs++
		s.Lost += run
		s.Max = max(s.Max, run)
		if run >= 2 {
			s.Ge2++
		}
		if run >= 5 {
			s.Ge5++
		}
		if run >= 20 {
			s.Ge20++
		}
		run = 0
	}
	for i := range r.Packets {
		p := &r.Packets[i]
		if p.Parity {
			continue
		}
		j, ok := idx[p.Seq]
		if !ok || fail[j] < 0 {
			end()
			continue
		}
		if fail[j] >= 0.5 && !p.DataDelivered() {
			run++
		} else {
			end()
		}
	}
	end()
	return s
}
