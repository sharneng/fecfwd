package tracejoin

import (
	"fmt"
	"math"
	"math/bits"
	"sort"
	"strings"
	"time"

	fm "github.com/sharneng/fecfwd/internal/fecmodel"
)

// Replays of loss episodes (issue #33): how fast parity reaches max after a loss step, and what
// a higher max would recover. They take the recorded blocks as they were formed, and give each
// a candidate parity count mc:
//   - mc at or above the recorded m: every recorded shard keeps its outcome, and the added shards'
//     outcomes come from a loss mapping (the chain model, fitted three ways);
//   - mc below it: the block keeps its data and only its first mc parity shards, and repair is
//     recomputed from those that arrived in time.
//
// Late data stays delivered (#25); a shard counts toward repair only if it arrived in time.
// Every result is a fixed-feedback estimate: better repair would change later reports'
// unrecovered counts, and so the controller's burst floor, which a replay over the recorded
// reports can't follow.

// Episode is a span of interest, in wall µs.
type Episode struct{ From, To int64 }

// ParseEpisode reads FROM/TO: RFC 3339 times, or TO as a time of day (15:04:05) on FROM's date
// and in its zone.
func ParseEpisode(s string) (Episode, error) {
	a, b, ok := strings.Cut(s, "/")
	if !ok {
		return Episode{}, fmt.Errorf("episode %q: want FROM/TO", s)
	}
	from, err := time.Parse(time.RFC3339, a)
	if err != nil {
		return Episode{}, fmt.Errorf("episode %q: %v", s, err)
	}
	to, err := time.Parse(time.RFC3339, b)
	if err != nil {
		tod, e2 := time.Parse("15:04:05", b)
		if e2 != nil {
			return Episode{}, fmt.Errorf("episode %q: %v", s, err)
		}
		to = time.Date(from.Year(), from.Month(), from.Day(), tod.Hour(), tod.Minute(), tod.Second(), 0, from.Location())
	}
	if !to.After(from) {
		return Episode{}, fmt.Errorf("episode %q: TO before FROM", s)
	}
	return Episode{from.UnixMicro(), to.UnixMicro()}, nil
}

func (e Episode) has(t int64) bool { return t >= e.From && t < e.To }

// Minutes widens e to whole minutes.
func (e Episode) Minutes() Episode {
	const min = 60_000_000
	return Episode{e.From - e.From%min, (e.To + min - 1) / min * min}
}

// RBlock is one judged block as recorded, for replays.
type RBlock struct {
	Seq             uint32
	K, M, Bound     int   // data packets, parity, -shorteps bound (recorded)
	Open, Close     int64 // first data packet sent; block-close record
	DataIn, DataGot int   // data packets in time for repair; forwarded (in time or late)
	ParIn           Shards
	ParLen, ParWire int     // one parity shard: inner bytes, wire bytes
	Wire            int64   // the block's recorded wire bytes
	Last            int     // r.Packets index of the block's last packet
	Pars            []int32 // r.Packets indices of its parity packets, in send order
}

// removed calls f with the send time and wire and inner bytes of each recorded parity packet
// block b would not send with mc parity (it keeps the first mc ordinals); send failures put
// nothing on the wire and are left out.
func (b *RBlock) removed(r *Result, mc int, f func(tx int64, wire, inner int)) {
	for _, j := range b.Pars {
		p := &r.Packets[j]
		if int(p.Idx)-b.K >= mc && p.Outcome != SendFailed {
			f(p.TX, int(p.Wire), int(p.Len))
		}
	}
}

// Shards is a set of parity ordinals (0 … 255): which of a block's parity shards arrived in time.
type Shards [4]uint64

func (s *Shards) Set(j int) { s[j>>6] |= 1 << (j & 63) }

// Count is how many of the ordinals below m are in s.
func (s *Shards) Count(m int) int {
	n := 0
	for w := 0; w < 4 && m > 0; w++ {
		mask := uint64(math.MaxUint64)
		if m < 64 {
			mask = 1<<m - 1
		}
		n += bits.OnesCount64(s[w] & mask)
		m -= 64
	}
	return n
}

// Got is the shards in time for repair if the block kept its data and first m parity shards.
func (b *RBlock) Got(m int) int { return b.DataIn + b.ParIn.Count(m) }

// Unrec is the block's data packets not forwarded: unrecovered if repair fails.
func (b *RBlock) Unrec() int { return b.K - b.DataGot }

// Failed says whether the recorded block lost data after repair.
func (b *RBlock) Failed() bool { return b.Got(b.M) < b.K && b.DataGot < b.K }

// Blocks gives r's judged blocks that have a close record, in close order, with the mean wire
// overhead of a packet (wire bytes minus inner bytes) over r.
func Blocks(r *Result) ([]RBlock, float64) {
	cl := make(map[uint32]BlockClose, len(r.CloseLog))
	for _, c := range r.CloseLog {
		cl[c.Seq] = c
	}
	idx := map[uint32]int{}
	var bs []RBlock
	judged := map[uint32]bool{}
	var ovh float64
	var n int
	for i := range r.Packets {
		p := &r.Packets[i]
		if p.Wire > 0 {
			ovh += float64(int(p.Wire) - int(p.Len))
			n++
		}
		c, ok := cl[p.Seq]
		if !ok {
			continue
		}
		j, ok := idx[p.Seq]
		if !ok {
			j = len(bs)
			idx[p.Seq] = j
			bs = append(bs, RBlock{Seq: p.Seq, K: int(c.K), M: int(c.M), Bound: int(c.Bound), Open: p.TX, Close: c.At})
		}
		b := &bs[j]
		b.Last = i
		if p.Outcome != SendFailed {
			b.Wire += int64(p.Wire)
		}
		if p.Parity {
			b.Pars = append(b.Pars, int32(i))
			b.ParLen = int(p.Len)
			b.ParWire = int(p.Wire)
			if p.Outcome == Delivered && int(p.Idx) >= b.K {
				b.ParIn.Set(int(p.Idx) - b.K)
			}
			continue
		}
		if p.Judged {
			judged[p.Seq] = true
		}
		b.Open = min(b.Open, p.TX)
		b.ParLen = max(b.ParLen, int(p.Len)+2) // a shard: the largest payload and its length
		if p.Outcome == Delivered {
			b.DataIn++
		}
		if p.DataDelivered() {
			b.DataGot++
		}
	}
	if n > 0 {
		ovh /= float64(n)
	}
	out := bs[:0]
	for _, b := range bs {
		if !judged[b.Seq] {
			continue
		}
		if b.ParWire == 0 {
			b.ParWire = b.ParLen + int(math.Round(ovh))
		}
		out = append(out, b)
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i].Close < out[j].Close })
	return out, ovh
}

// Mapping is how a replay gives outcomes to shards that weren't sent.
type Mapping int

const (
	// Chain60: the chain fitted per 60 s window, with the pair-wide fit as fallback (Floor's).
	Chain60 Mapping = iota
	// ChainEpisode: inside an episode, the chain fitted over that episode's packets; else Chain60.
	ChainEpisode
	// Pessimistic: each transition probability the highest of the fits available for the block
	// (its 60 s window, the pair, its episode).
	Pessimistic
)

var Mappings = []Mapping{Chain60, ChainEpisode, Pessimistic}

func (m Mapping) String() string { return [...]string{"chain-60s", "chain-episode", "pessimistic"}[m] }

// LossModel gives the outcome of added shards in a joined trace.
type LossModel struct {
	r   *Result
	win map[int64]chainCount
	all chainCount
	eps []Episode
	ep  []chainCount // per episode
}

// NewLossModel fits the chain over r, per window, pair-wide and per episode.
func NewLossModel(r *Result, eps []Episode) *LossModel {
	m := &LossModel{r: r, eps: eps, ep: make([]chainCount, len(eps))}
	m.win, m.all = fitChain(r)
	judged := func(o Outcome) bool { return o == Delivered || o == Late || o == Lost }
	for e, ep := range eps {
		i := sort.Search(len(r.Packets), func(i int) bool { return r.Packets[i].TX >= ep.From })
		c := chainCount{}
		for ; i+1 < len(r.Packets) && r.Packets[i+1].TX < ep.To; i++ {
			a, b := &r.Packets[i], &r.Packets[i+1]
			if b.TX-a.TX > chainGap || !judged(a.Outcome) || !judged(b.Outcome) {
				continue
			}
			if a.Outcome == Delivered {
				c.dN++
				if b.Outcome != Delivered {
					c.dl++
				}
			} else {
				c.lN++
				if b.Outcome != Delivered {
					c.ll++
				}
			}
		}
		m.ep[e] = c
	}
	return m
}

// EpisodeFit is the chain fitted over episode e's packets.
func (m *LossModel) EpisodeFit(e int) ChainFit { return m.ep[e].fit() }

// Fit is the pair-wide chain fit.
func (m *LossModel) Fit() ChainFit { return m.all.fit() }

func (m *LossModel) episode(t int64) int {
	for e, ep := range m.eps {
		if ep.has(t) {
			return e
		}
	}
	return -1
}

// deliver is the probability that at least need of add shards sent after block b's last packet
// arrive, under mapping mp; ok is false if the fits had too few transitions (the fallback: the
// added shards count as lost).
func (m *LossModel) deliver(b *RBlock, add, need int, mp Mapping) (float64, bool) {
	last := &m.r.Packets[b.Last]
	prev := last.Outcome != Delivered
	t := last.TX
	// The fits that apply, most specific first: the block's episode (ChainEpisode, Pessimistic),
	// its 60 s window, the pair.
	var fits []ChainFit
	if e := m.episode(t); e >= 0 && mp != Chain60 {
		fits = append(fits, m.ep[e].fit())
	}
	fits = append(fits, m.win[t-t%chainWindow].fit(), m.all.fit())
	var f ChainFit
	okL, okD := false, false
	for _, c := range fits {
		if c.LostN >= chainMinState && (!okL || mp == Pessimistic && c.AfterLost > f.AfterLost) {
			f.AfterLost, okL = c.AfterLost, true
		}
		if c.OKN >= chainMinState && (!okD || mp == Pessimistic && c.AfterOK > f.AfterOK) {
			f.AfterOK, okD = c.AfterOK, true
		}
	}
	ok := okD
	if prev {
		ok = okL
	}
	if add > 1 {
		ok = okL && okD
	}
	if !ok {
		return 0, false
	}
	return f.pDeliver(add, need, prev), true
}

// PFail is the probability that block b, given mc parity shards, loses data after repair, under
// mapping mp; fallback says the added shards had no fit and were taken as lost.
func (m *LossModel) PFail(b *RBlock, mc int, mp Mapping) (p float64, fallback bool) {
	if b.DataGot >= b.K {
		return 0, false
	}
	got := b.Got(min(mc, b.M))
	if got >= b.K {
		return 0, false
	}
	if mc <= b.M {
		return 1, false
	}
	d, ok := m.deliver(b, mc-b.M, b.K-got, mp)
	if !ok {
		return 1, true
	}
	return 1 - d, false
}

// Bins counts judged packets (delivered, late, lost) and lost ones per 10 ms, from From.
// It is sparse: only bins with judged packets are kept, so a long gap between packets costs
// nothing (a trace's timestamps come from its files and can be far apart).
type Bins struct {
	From      int64
	idx       []int64 // bin numbers from From that hold judged packets, ascending
	cn, clost []int64 // prefix sums over idx: len(idx)+1
}

const binUS = 10_000

// LossBins bins r's judged packets.
func LossBins(r *Result) *Bins {
	b := &Bins{cn: []int64{0}, clost: []int64{0}}
	if len(r.Packets) == 0 {
		return b
	}
	b.From = r.Packets[0].TX - r.Packets[0].TX%binUS
	type judged struct {
		bin  int64
		lost bool
	}
	var js []judged
	for i := range r.Packets {
		p := &r.Packets[i]
		if p.Outcome != Delivered && p.Outcome != Late && p.Outcome != Lost {
			continue
		}
		js = append(js, judged{(p.TX - b.From) / binUS, p.Outcome == Lost})
	}
	sort.SliceStable(js, func(i, j int) bool { return js[i].bin < js[j].bin }) // Join's order already
	for _, x := range js {
		if k := len(b.idx); k == 0 || b.idx[k-1] != x.bin {
			b.idx = append(b.idx, x.bin)
			b.cn, b.clost = append(b.cn, b.cn[k]), append(b.clost, b.clost[k])
		}
		k := len(b.idx)
		b.cn[k]++
		if x.lost {
			b.clost[k]++
		}
	}
	return b
}

// Loss is the loss over [from, to): rate and judged packets.
func (b *Bins) Loss(from, to int64) (float64, int) {
	// Bin numbers, clamped as the dense bins were: from before From starts at bin 0.
	bin := func(t int64) int64 { return max(0, (t-b.From)/binUS) }
	i, j := bin(from), bin(to)
	if from < b.From {
		i = 0
	}
	a := sort.Search(len(b.idx), func(k int) bool { return b.idx[k] >= i })
	z := sort.Search(len(b.idx), func(k int) bool { return b.idx[k] >= j })
	if z <= a {
		return 0, 0
	}
	n := b.cn[z] - b.cn[a]
	if n == 0 {
		return 0, 0
	}
	return float64(b.clost[z]-b.clost[a]) / float64(n), int(n)
}

// OnsetRule: the first 1 s whose loss is at least Rise above the preceding Base span's and at
// least Ratio times it, over at least Pkts judged packets.
type OnsetRule struct {
	Rise, Ratio float64
	Base        int64 // µs
	Pkts        int
}

// Onset searches ep, from Lead µs before it, for the loss step; 0 if none.
func (b *Bins) Onset(ep Episode, lead int64, o OnsetRule) int64 {
	for t := ep.From - lead; t < ep.To; t += 1_000_000 {
		l, n := b.Loss(t, t+1_000_000)
		if n < o.Pkts {
			continue
		}
		base, bn := b.Loss(t-o.Base, t)
		if bn == 0 {
			continue
		}
		if l >= base+o.Rise && l >= o.Ratio*base {
			return t
		}
	}
	return 0
}

// Timing is replay 1's three timestamps for one episode (µs; 0: none), and how the recorded
// unrecovered data of blocks closed from the onset to the episode's end falls around them.
type Timing struct {
	Ep                     Episode
	Onset, Eligible, AtMax int64
	// AtMaxBefore: the controller's m was already max just before Eligible. Never: full blocks
	// closed from Eligible to the episode's end, none at max; NoFull: none closed at all.
	AtMaxBefore, Never, NoFull bool
	EligibleDe                 int
	EligibleP, EstThen         float64
	// The first loss sample after the onset above the estimate, of any size.
	FirstSample   int64
	FirstSampleDe int
	FirstSampleP  float64
	OnsetPkts     int
	// Unrecovered data (recorded) of blocks closed in [Onset, Eligible), [Eligible, AtMax) and
	// [AtMax, end); with no AtMax, the second runs to the end. Data: judged data in the span.
	UnrecFeedback, UnrecController, UnrecAfter int
	Data                                       int
}

// EpisodeTiming finds the timestamps: the onset (OnsetRule), the first report after it whose
// sample covers at least minShards expected shards and is above the estimate then, and the first
// full block closed at max after that, from the recorded controller run.
func EpisodeTiming(bs []RBlock, run *CtlRun, bins *Bins, ep Episode, lead int64, o OnsetRule, minShards int) Timing {
	tm := Timing{Ep: ep, Onset: bins.Onset(ep, lead, o)}
	if tm.Onset == 0 {
		return tm
	}
	_, tm.OnsetPkts = bins.Loss(tm.Onset, tm.Onset+1_000_000)
	for _, s := range run.Samples {
		if s.At >= ep.To {
			break
		}
		if s.At < tm.Onset || !s.Sample || s.P <= s.EstBefore {
			continue
		}
		if tm.FirstSample == 0 {
			tm.FirstSample, tm.FirstSampleDe, tm.FirstSampleP = s.At, s.De, s.P
		}
		if s.De >= minShards {
			tm.Eligible, tm.EligibleDe, tm.EligibleP, tm.EstThen = s.At, s.De, s.P, s.EstBefore
			break
		}
	}
	bk, mx := run.Cfg.BK, run.Cfg.Max
	if tm.Eligible != 0 {
		tm.AtMaxBefore = run.CurAt(tm.Eligible-1) == mx
		full := false
		for i := range bs {
			b := &bs[i]
			if b.K != bk || b.Close < tm.Eligible || b.Close >= ep.To {
				continue
			}
			full = true
			if b.M == mx {
				tm.AtMax = b.Close
				break
			}
		}
		tm.Never = full && tm.AtMax == 0
		tm.NoFull = !full
	}
	for i := range bs {
		b := &bs[i]
		if b.Close < tm.Onset || b.Close >= ep.To {
			continue
		}
		tm.Data += b.K
		if !b.Failed() {
			continue
		}
		switch {
		case tm.Eligible == 0 || b.Close < tm.Eligible:
			tm.UnrecFeedback += b.Unrec()
		case tm.AtMax == 0 || b.Close < tm.AtMax:
			tm.UnrecController += b.Unrec()
		default:
			tm.UnrecAfter += b.Unrec()
		}
	}
	return tm
}

// Outcome of giving a set of blocks candidate parity counts, under one mapping.
type Tally struct {
	Blocks, Data          int
	Failed, Unrec         float64
	AddedBytes, AddedWire int64 // parity added (negative: removed), inner and wire bytes
	Fallback              int
}

func (t *Tally) add(b *RBlock, mc int, m *LossModel, mp Mapping) {
	p, fb := m.PFail(b, mc, mp)
	t.Blocks++
	t.Data += b.K
	t.Failed += p
	t.Unrec += p * float64(b.Unrec())
	if mc > b.M {
		t.AddedBytes += int64((mc - b.M) * b.ParLen)
		t.AddedWire += int64((mc - b.M) * b.ParWire)
	} else if mc < b.M {
		b.removed(m.r, mc, func(_ int64, wire, inner int) {
			t.AddedBytes -= int64(inner)
			t.AddedWire -= int64(wire)
		})
	}
	if fb {
		t.Fallback++
	}
}

// Recorded tallies blocks as recorded.
func (t *Tally) addRecorded(b *RBlock) {
	t.Blocks++
	t.Data += b.K
	if b.Failed() {
		t.Failed++
		t.Unrec += float64(b.Unrec())
	}
}

// BestCase is replay 1's bound on any faster rise: every block that got parity and closed from
// Eligible to the episode's end gets the parity of a target at max. Rec is those blocks as
// recorded; Best[mapping] as replayed.
func BestCase(bs []RBlock, tm Timing, cfg CtlConfig, m *LossModel) (rec Tally, best [3]Tally) {
	if tm.Eligible == 0 {
		return
	}
	for i := range bs {
		b := &bs[i]
		if b.Close < tm.Eligible || b.Close >= tm.Ep.To || b.M == 0 {
			continue
		}
		rec.addRecorded(b)
		mc := max(b.M, ParityCount(cfg.Max, b.K, cfg.BK, cfg.MinPar, cfg.Max))
		for _, mp := range Mappings {
			best[mp].add(b, mc, m, mp)
		}
	}
	return
}

// Bucket is one 5 % band of local loss (a block's ±0.5 s) in the forced-parity curve: full
// blocks, recorded, and per candidate parity and mapping; IID is the random-loss expectation of
// failed blocks at each block's local loss.
type Bucket struct {
	Rec  Tally
	Cand [][3]Tally // per candidate m
	IID  []float64
}

// Forced is replay 2a: every full block closed in the episodes' minutes gets each candidate
// parity count, by local loss band (index: ⌊loss·20⌋).
func Forced(bs []RBlock, eps []Episode, cands []int, bins *Bins, bk int, m *LossModel) []Bucket {
	out := make([]Bucket, 20)
	for i := range out {
		out[i].Cand = make([][3]Tally, len(cands))
		out[i].IID = make([]float64, len(cands))
	}
	for i := range bs {
		b := &bs[i]
		if b.K != bk {
			continue
		}
		in := false
		for _, e := range eps {
			if e.Minutes().has(b.Close) {
				in = true
			}
		}
		if !in {
			continue
		}
		l, _ := bins.Loss(b.Close-500_000, b.Close+500_000)
		bu := &out[min(int(l*20), 19)]
		bu.Rec.addRecorded(b)
		for c, mc := range cands {
			for _, mp := range Mappings {
				bu.Cand[c][mp].add(b, mc, m, mp)
			}
			bu.IID[c] += fm.Failed(bk, mc, l)
		}
	}
	return out
}

// CapRun is one candidate controller replayed over a leg for replay 2b: the parity it gives
// each block (MC, by index into the blocks), and how its m behaved from the sync point.
type CapRun struct {
	Cfg             CtlConfig
	MC              []int // NotReplayed, Regrouped, or the block's parity count
	RoseIn, RoseOut int   // Rise rule firings in and outside the episodes
	Reports, AtMax  int   // reports from the sync point, and those after which m was max
	// From the sync point to the last report: µs in all, and µs with the target at max (m at
	// max after a report, or no report for ReportsLost).
	SpanUS, AtMaxUS int64
	Tgt             []int // per block the controller replayed: its target (CtlRun.TargetAt)
}

const (
	NotReplayed = -1 // opened before the sync point, or no controller state for it
	Regrouped   = -2 // the zero-target decision changed: the block would have been formed differently
)

func inEpisodes(eps []Episode, t int64) bool {
	for _, e := range eps {
		if e.has(t) {
			return true
		}
	}
	return false
}

// RunCap replays the controller with cfg over r's reports and gives every block opened from
// sync the parity it would have got.
func RunCap(r *Result, bs []RBlock, cfg CtlConfig, seed int, sync int64, eps []Episode) CapRun {
	run := RunCtl(r, cfg, seed)
	res := CapRun{Cfg: cfg, MC: make([]int, len(bs)), Tgt: make([]int, len(bs))}
	lost := fm.ReportsLost.Microseconds()
	for i, s := range run.Samples {
		if s.At < sync {
			continue
		}
		if i+1 < len(run.Samples) {
			d := run.Samples[i+1].At - s.At
			res.SpanUS += d
			if s.New == cfg.Max {
				res.AtMaxUS += d
			} else if d > lost {
				res.AtMaxUS += d - lost
			}
		}
		res.Reports++
		if s.New == cfg.Max {
			res.AtMax++
		}
		if s.Rose {
			if inEpisodes(eps, s.At) {
				res.RoseIn++
			} else {
				res.RoseOut++
			}
		}
	}
	for i := range bs {
		b := &bs[i]
		res.MC[i], res.Tgt[i] = NotReplayed, -1
		if b.Open < sync {
			continue
		}
		res.Tgt[i] = run.TargetAt(b.Open, b.Close)
		mc, _, noPar, ok := run.Block(b.K, b.Open, b.Close)
		switch {
		case !ok:
		case noPar != (b.M == 0):
			res.MC[i] = Regrouped
		default:
			res.MC[i] = mc
		}
	}
	return res
}

// Common says which blocks every run replayed without regrouping: the blocks candidates and
// control are compared on.
func Common(n int, runs ...*CapRun) []bool {
	keep := make([]bool, n)
	for i := range keep {
		keep[i] = true
		for _, r := range runs {
			if r.MC[i] < 0 {
				keep[i] = false
				break
			}
		}
	}
	return keep
}

// CapTally is a run's outcome over the kept blocks, in the episodes and outside, per mapping,
// with its wire byte changes per 10 ms bin from wireFrom (each block's change at its close).
// Blocks not kept keep their recorded traffic. The changes are a list, not dense bins, so
// a sweep of many candidates holds memory in proportion to its blocks, not its time span.
type CapTally struct {
	In, Out [3]Tally
	Wire    []WireChange
}

// WireChange is a change of wire bytes in one 10 ms bin.
type WireChange struct {
	Bin   int
	Bytes int64
}

// AddWire adds the run's wire changes to bins (bytes per 10 ms from the same wireFrom).
func (c *CapTally) AddWire(bins []int64) {
	for _, w := range c.Wire {
		if w.Bin < len(bins) {
			bins[w.Bin] += w.Bytes
		}
	}
}

func TallyCap(bs []RBlock, run *CapRun, keep []bool, eps []Episode, m *LossModel, wireFrom int64, nbins int) CapTally {
	var res CapTally
	for i := range bs {
		if !keep[i] {
			continue
		}
		b, mc := &bs[i], run.MC[i]
		t := &res.Out
		if inEpisodes(eps, b.Close) {
			t = &res.In
		}
		for _, mp := range Mappings {
			t[mp].add(b, mc, m, mp)
		}
		bin := func(t int64, d int) {
			if j := (t - wireFrom) / binUS; j >= 0 && j < int64(nbins) {
				if k := len(res.Wire); k > 0 && res.Wire[k-1].Bin == int(j) {
					res.Wire[k-1].Bytes += int64(d)
				} else {
					res.Wire = append(res.Wire, WireChange{int(j), int64(d)})
				}
			}
		}
		switch {
		case mc > b.M:
			// Added shards are put at the block's close: the earliest the encoder could send them.
			bin(b.Close, (mc-b.M)*b.ParWire)
		case mc < b.M:
			// Removed ones come off where the recorded ones were sent.
			b.removed(m.r, mc, func(tx int64, wire, _ int) { bin(tx, -wire) })
		}
	}
	return res
}

// RecordedUnrec is the recorded outcome of the kept blocks: unrecovered data of those that
// failed, and judged data, as the trace has them (not as a replayed control gives them).
func RecordedUnrec(bs []RBlock, keep []bool) (unrec, data int) {
	for i := range bs {
		if !keep[i] {
			continue
		}
		data += bs[i].K
		if bs[i].Failed() {
			unrec += bs[i].Unrec()
		}
	}
	return
}

// ValidParity checks a parity count for blocks of bk under an adaptive setting min:max as a
// candidate: at least 1 and min, and k+m at most 255 shards.
func ValidParity(bk, min, m int) error {
	if m < 1 || m < min || bk+m > 255 {
		return fmt.Errorf("parity %d: want %d ≤ m ≤ %d (blocks of %d, at most 255 shards)", m, max(1, min), 255-bk, bk)
	}
	return nil
}

// WireBins is a leg's recorded wire bytes per 10 ms from From, over its TX packets.
func WireBins(r *Result, from int64, n int) []int64 {
	w := make([]int64, n)
	for i := range r.Packets {
		p := &r.Packets[i]
		if p.Outcome == SendFailed {
			continue
		}
		if j := (p.TX - from) / binUS; j >= 0 && j < int64(n) {
			w[j] += int64(p.Wire)
		}
	}
	return w
}

// RateStats is the offered wire rate over windows of Win 10 ms bins: the highest, the 99.9th
// percentile, and the time above each limit (bit/s), in windows.
type RateStats struct {
	Win       int
	Max, P999 float64
	Above     []int
	Limits    []float64
}

// Rates aggregates bins (bytes per 10 ms) into windows of win bins.
func Rates(bins []int64, win int, limits ...float64) RateStats {
	rs := RateStats{Win: win, Limits: limits, Above: make([]int, len(limits))}
	var r []float64
	for i := 0; i+win <= len(bins); i += win {
		var s int64
		for _, v := range bins[i : i+win] {
			s += v
		}
		rate := float64(s) * 8 / (float64(win) * binUS / 1e6)
		r = append(r, rate)
		for j, l := range limits {
			if rate > l {
				rs.Above[j]++
			}
		}
	}
	if len(r) == 0 {
		return rs
	}
	sort.Float64s(r)
	rs.Max = r[len(r)-1]
	rs.P999 = r[min(len(r)-1, int(math.Ceil(0.999*float64(len(r))))-1)]
	return rs
}

// NewlyAbove counts windows of win 10 ms bins in which cand is above limit and rec is not.
func NewlyAbove(rec, cand []int64, win int, limit float64) int {
	n := 0
	for i := 0; i+win <= len(rec) && i+win <= len(cand); i += win {
		var a, b int64
		for j := i; j < i+win; j++ {
			a += rec[j]
			b += cand[j]
		}
		scale := 8 / (float64(win) * binUS / 1e6)
		if float64(b)*scale > limit && float64(a)*scale <= limit {
			n++
		}
	}
	return n
}

// MaxBinBytes bounds the dense 10 ms wire bins a replay allocates at once (all its arrays).
// Trace timestamps come from the files: a set whose packets lie far apart is refused rather
// than binned. 1 GiB holds, for instance, five arrays over 37 hours.
const MaxBinBytes = 1 << 30

// BinsFor returns the 10 ms bin start and count covering [from, to), for a replay that holds
// arrays arrays of them at once; an error if that is over MaxBinBytes.
func BinsFor(from, to int64, arrays int) (int64, int, error) {
	if to < from {
		return 0, 0, fmt.Errorf("wire bins: span ends (%d µs) before it starts (%d µs)", to, from)
	}
	from -= from % binUS
	n := (to-from)/binUS + 1
	if arrays < 1 || n > MaxBinBytes/8/int64(arrays) {
		return 0, 0, fmt.Errorf("wire bins: a %.1f h span needs %d arrays of %d 10 ms bins, over the %d MiB limit; replay fewer or shorter traces",
			float64(to-from)/3.6e9, arrays, n, MaxBinBytes>>20)
	}
	return from, int(n), nil
}
