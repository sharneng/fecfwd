package main

import (
	"fmt"
	"strings"
	"time"

	tf "github.com/sharneng/fecfwd/internal/tracefmt"
	"github.com/sharneng/fecfwd/internal/tracejoin"
)

// legRun is one joined pair, with the sender's controller replayed and checked against it.
type legRun struct {
	h     tf.Header
	r     *tracejoin.Result
	cfg   tracejoin.CtlConfig
	seed  int // -1: from the session's start
	run   *tracejoin.CtlRun
	check tracejoin.CtlCheck
	opens map[uint32]int64
}

func (l *legRun) name() string { return l.h.Leg + " " + l.h.Dir }

// joinCtl joins every pair in files and replays each adaptive sender's controller as recorded.
// A trace that starts at its session's start (part 0) replays from the start; else from a seed,
// checked after warm.
func joinCtl(files, explicit []string, grace time.Duration, minpar int, warm, quiet time.Duration) ([]*legRun, error) {
	sets, err := tracejoin.Load(files)
	if err != nil {
		return nil, err
	}
	pairs, probs, err := tracejoin.MakePairs(sets, explicit)
	if err != nil {
		return nil, err
	}
	for _, p := range probs {
		fmt.Printf("PAIRING PROBLEM rx %s: %s\n", p.RX.ID, p.Reason)
	}
	var out []*legRun
	for _, p := range pairs {
		h := p.TX.Header
		cfg, err := tracejoin.ConfigFrom(h.FEC, h.Target, h.ShortEps, minpar)
		if err != nil {
			fmt.Printf("skip %s %s: %v\n", h.Leg, h.Dir, err)
			continue
		}
		cfg.Steer = h.Steer
		r := tracejoin.Join(p, grace.Microseconds())
		l := &legRun{h: h, r: r, cfg: cfg, seed: -1, opens: tracejoin.Opens(r)}
		w := int64(-1)
		if h := p.TX.Parts[0].Header; h.Part != 0 || h.Series != 0 {
			l.seed = tracejoin.SeedFrom(r, cfg.BK)
			w = warm.Microseconds()
		}
		l.run = tracejoin.RunCtl(r, cfg, l.seed)
		l.check = tracejoin.Check(r, l.run, l.opens, w, quiet.Microseconds())
		out = append(out, l)
	}
	return out, nil
}

// validShare: the replay must match at least this share of reports and block closes.
const validShare = 0.995

func printCheck(l *legRun) {
	c := l.check
	pc := func(a, b int) string {
		if b == 0 {
			return "-"
		}
		return fmt.Sprintf("%.3f%%", 100*float64(a)/float64(b))
	}
	start := "from the session's start"
	if l.seed >= 0 {
		start = fmt.Sprintf("seeded at m %d; in step from %s: the first report %v or more in after which m matched for %v",
			l.seed, clock(c.Sync), time.Duration(c.Warm)*time.Microsecond, time.Duration(c.Quiet)*time.Microsecond)
		if c.Sync == 0 {
			start = fmt.Sprintf("seeded at m %d; NEVER in step for %v", l.seed, time.Duration(c.Quiet)*time.Microsecond)
		}
	}
	fmt.Printf("   controller replay (fec %s, target %s%%%s, short-min %d, short-target %s; %s):\n", l.h.FEC, l.h.Target, map[bool]string{true: " on average"}[l.cfg.Steer], l.cfg.MinPar, orDash(l.h.ShortEps), start)
	fmt.Print(peerMaxNote(l.r.PeerMax()))
	ok := "VALIDATED"
	if !c.Validated(validShare) {
		ok = fmt.Sprintf("NOT VALIDATED (reports, recorded m changes, block-close m or applicable bounds below %.1f%%)", 100*validShare)
	}
	fmt.Printf("     %s\n", ok)
	fmt.Printf("     m after each report: %d of %d match (%s); KAdapt changes made at the same report: %d of %d (%s)\n",
		c.ReportsMatch, c.Reports, pc(c.ReportsMatch, c.Reports), c.ChangesMatch, c.Changes, pc(c.ChangesMatch, c.Changes))
	fmt.Printf("     block closes: m %d of %d (%s), short-target bound %d (%s); where a bound applies (either side above 0): %d of %d (%s)",
		c.CloseM, c.Closes, pc(c.CloseM, c.Closes), c.CloseBound, pc(c.CloseBound, c.Closes), c.BoundMatch, c.BoundN, pc(c.BoundMatch, c.BoundN))
	if c.FirstMismatch != 0 {
		fmt.Printf("; mismatches from %s to %s", clock(c.FirstMismatch), clock(c.LastMismatch))
	}
	fmt.Println()
}

func orDash(s string) string {
	if s == "" {
		return "-"
	}
	return s
}

// clock prints a time of day in the local zone (fectrace's times are wall µs).
func clock(us int64) string {
	if us == 0 {
		return "-"
	}
	return time.UnixMicro(us).Format("15:04:05.000 MST")
}

// burstOpts are the flags of rise and cap (issue #33).
type burstOpts struct {
	episodes  []tracejoin.Episode
	onset     tracejoin.OnsetRule
	lead      int64
	minShards int
	caps      []int
	forced    []int
	rise      float64 // cap: also replay each max with this Rise rule (share; 0: off)
}

// The screening gates of #33, for the leg that would run a trial.
const (
	gateRel       = 0.25   // unrecovered data down by at least this share of the control's
	gateAbs       = 0.0005 // and by at least this share of judged data (0.05 points)
	gateBytes     = 0.10   // added wire bytes at most this share of the leg's recorded wire bytes
	gateP999      = 450e6  // 1 s offered rate, p99.9, per leg
	gateLeg       = 500e6  // the paced leg's ceiling: no new 100 ms time above it
	gateAll       = 300e6  // both legs: time above it over 1 s at most gateAllX the recorded run
	gateAllX      = 1.5
	fixedFeedNote = "fixed-feedback estimates: the recorded reports drive the controller, so better repair can't change later unrecovered counts or the burst floor"
)

// steerNote: why cap and target don't replay other settings on a leg sent with a target on average.
const steerNote = "sent with a target on average (without !), which sets parity by the loss left after repair: under the recorded loss another setting's parity would run to a limit"

func pctF(a, b float64) string {
	if b == 0 {
		return "-"
	}
	return fmt.Sprintf("%.3f%%", 100*a/b)
}

func span(e tracejoin.Episode) string {
	return fmt.Sprintf("%s–%s", clock(e.From), clock(e.To))
}

// legBlocks is a validated leg's blocks from its sync point, with its fits and bins.
type legBlocks struct {
	*legRun
	bs    []tracejoin.RBlock
	lm    *tracejoin.LossModel
	bins  *tracejoin.Bins
	ok    bool
	data  int     // judged data of blocks opened from sync
	unrec float64 // recorded unrecovered data of those
	from  int64   // coverage: first block opened from sync, last close
	to    int64
}

func prepare(l *legRun, eps []tracejoin.Episode) *legBlocks {
	lb := &legBlocks{legRun: l}
	printCheck(l)
	if !l.check.Validated(validShare) {
		fmt.Println("   no what-if: the controller replay doesn't reproduce the recording")
		return lb
	}
	all, _ := tracejoin.Blocks(l.r)
	for _, b := range all {
		if b.Open < l.check.Sync {
			continue
		}
		lb.bs = append(lb.bs, b)
		lb.data += b.K
		if b.Failed() {
			lb.unrec += float64(b.Unrec())
		}
		if lb.from == 0 || b.Open < lb.from {
			lb.from = b.Open
		}
		lb.to = max(lb.to, b.Close)
	}
	lb.lm = tracejoin.NewLossModel(l.r, eps)
	bins, err := tracejoin.LossBins(l.r)
	if err != nil {
		fmt.Printf("   no what-if: %v\n", err)
		return lb
	}
	lb.bins = bins
	lb.ok = len(lb.bs) > 0
	f := lb.lm.Fit()
	fmt.Printf("   coverage: blocks opened %s to %s: %d judged data packets, %.0f unrecovered (%s); pair chain fit: P(lost|lost) %.3f over %d, P(lost|ok) %.3f over %d\n",
		clock(lb.from), clock(lb.to), lb.data, lb.unrec, pctF(lb.unrec, float64(lb.data)), f.AfterLost, f.LostN, f.AfterOK, f.OKN)
	for e, ep := range eps {
		f := lb.lm.EpisodeFit(e)
		fmt.Printf("   episode %s chain fit: P(lost|lost) %.3f over %d, P(lost|ok) %.3f over %d transitions\n", span(ep), f.AfterLost, f.LostN, f.AfterOK, f.OKN)
	}
	return lb
}

// material says whether a reduction of unrecovered data from ctl to c passes the gain gate.
func material(ctl, c, data float64) bool {
	d := ctl - c
	return d >= gateRel*ctl && d >= gateAbs*data
}

func rise(files, explicit []string, grace time.Duration, minpar int, warm, quiet time.Duration, o burstOpts) error {
	ls, err := joinCtl(files, explicit, grace, minpar, warm, quiet)
	if err != nil {
		return err
	}
	fmt.Println("Replay 1 (issue #33): feedback and controller delay after a loss step;", fixedFeedNote+".")
	for _, l := range ls {
		fmt.Printf("\n== %s\n", l.name())
		lb := prepare(l, o.episodes)
		if !lb.ok {
			continue
		}
		var saved [3]float64
		for _, ep := range o.episodes {
			if ep.To <= lb.from || ep.From >= lb.to {
				fmt.Printf("   episode %s: outside the coverage\n", span(ep))
				continue
			}
			tm := tracejoin.EpisodeTiming(lb.bs, l.run, lb.bins, ep, o.lead, o.onset, o.minShards)
			fmt.Printf("   episode %s:\n", span(ep))
			if tm.Onset == 0 {
				fmt.Println("     no onset found")
				continue
			}
			lo, _ := lb.bins.Loss(tm.Onset, tm.Onset+1_000_000)
			base, _ := lb.bins.Loss(tm.Onset-o.onset.Base, tm.Onset)
			fmt.Printf("     1 onset              %s  loss %.1f%% over 1 s (%d packets), against %.1f%% over the %v before\n", clock(tm.Onset), 100*lo, tm.OnsetPkts, 100*base, time.Duration(o.onset.Base)*time.Microsecond)
			if tm.FirstSample != 0 {
				fmt.Printf("       first sample above the estimate, any size: %s  +%.3f s, %d shards, loss %.1f%%\n", clock(tm.FirstSample), float64(tm.FirstSample-tm.Onset)/1e6, tm.FirstSampleDe, 100*tm.FirstSampleP)
			}
			if tm.Eligible == 0 {
				fmt.Printf("     2 no eligible sample before the episode's end (at least %d shards, above the estimate)\n", o.minShards)
			} else {
				fmt.Printf("     2 eligible sample    %s  +%.3f s: %d shards, loss %.1f%% against the estimate's %.1f%%\n",
					clock(tm.Eligible), float64(tm.Eligible-tm.Onset)/1e6, tm.EligibleDe, 100*tm.EligibleP, 100*tm.EstThen)
				switch {
				case tm.NoFull:
					fmt.Printf("     3 no full block closed from the sample to the episode's end")
				case tm.Never:
					fmt.Printf("     3 never at max: full blocks closed from the sample to the episode's end, none at max (%d)", l.cfg.Max)
				default:
					fmt.Printf("     3 first full block at max %s  +%.3f s after the sample", clock(tm.AtMax), float64(tm.AtMax-tm.Eligible)/1e6)
				}
				if tm.AtMaxBefore {
					fmt.Printf(" (ALREADY AT MAX: the controller's m was max before the sample)")
				}
				fmt.Println()
			}
			tot := tm.UnrecFeedback + tm.UnrecController + tm.UnrecAfter
			fmt.Printf("     recorded unrecovered data from the onset to the end: %d of %d judged (%s): %d before the sample (out of reach), %d from the sample to max, %d after\n",
				tot, tm.Data, pctF(float64(tot), float64(tm.Data)), tm.UnrecFeedback, tm.UnrecController, tm.UnrecAfter)
			rec, best := tracejoin.BestCase(lb.bs, tm, l.cfg, lb.lm)
			if rec.Blocks == 0 {
				continue
			}
			fmt.Printf("     best case for a faster rise, every block with parity at max from the sample (%d blocks): recorded %.0f failed, %.0f unrecovered\n", rec.Blocks, rec.Failed, rec.Unrec)
			for _, mp := range tracejoin.Mappings {
				b := best[mp]
				fmt.Printf("       %-14s %7.1f failed, %7.1f unrecovered: %7.1f recoverable; +%d parity bytes, %d fallback\n", mp, b.Failed, b.Unrec, rec.Unrec-b.Unrec, b.AddedBytes, b.Fallback)
				saved[mp] += rec.Unrec - b.Unrec
			}
		}
		fmt.Printf("   over the episodes, the best case recovers (of %.0f unrecovered in the coverage, %s of judged data):\n", lb.unrec, pctF(lb.unrec, float64(lb.data)))
		for _, mp := range tracejoin.Mappings {
			v := "below the gate"
			if material(lb.unrec, lb.unrec-saved[mp], float64(lb.data)) {
				v = "MATERIAL"
			}
			fmt.Printf("     %-14s %7.1f: %.1f%% of it, %.3f points: %s\n", mp, saved[mp], 100*saved[mp]/max(lb.unrec, 1), 100*saved[mp]/float64(lb.data), v)
		}
		fmt.Printf("   (material: at least %.0f%% of the unrecovered data and %.2f points, under the pessimistic mapping; passing only under chain-episode is inconclusive)\n", 100*gateRel, 100*gateAbs)
	}
	return nil
}

// capReplay is replay 2: forced parity on full blocks in the episodes' minutes (2a), and the
// controller with other maxima over the whole run (2b), with the wire load each would add.
func capReplay(files, explicit []string, grace time.Duration, minpar int, warm, quiet time.Duration, o burstOpts) error {
	ls, err := joinCtl(files, explicit, grace, minpar, warm, quiet)
	if err != nil {
		return err
	}
	fmt.Println("Replay 2 (issue #33): more parity in loss episodes;", fixedFeedNote+".")
	lbs := make([]*legBlocks, len(ls))
	for i, l := range ls {
		fmt.Printf("\n== %s\n", l.name())
		lbs[i] = prepare(l, o.episodes)
	}
	// The span every leg's wire load is binned over: all of each leg's packets.
	var from, to int64
	for _, l := range ls {
		if n := len(l.r.Packets); n > 0 {
			a, b := l.r.Packets[0].TX, l.r.Packets[n-1].TX
			if from == 0 || a < from {
				from = a
			}
			to = max(to, b)
		}
	}
	wf, nb, err := capBins(from, to+1, len(ls))
	if err != nil {
		return err
	}
	rec := make([][]int64, len(ls))
	for i, l := range ls {
		rec[i] = tracejoin.WireBins(l.r, wf, nb)
	}
	for i, lb := range lbs {
		l := lb.legRun
		fmt.Printf("\n== %s\n", l.name())
		if !lb.ok {
			fmt.Println("   skipped: not validated")
			continue
		}
		bk := l.cfg.BK
		valid := func(ms []int, min int) []int {
			var out []int
			for _, m := range ms {
				if err := tracejoin.ValidParity(bk, min, m); err != nil {
					fmt.Printf("   skipped %v\n", err)
					continue
				}
				out = append(out, m)
			}
			return out
		}
		forced := valid(o.forced, 0)
		forcedReplay(lb, o.episodes, forced)

		if l.cfg.Steer {
			fmt.Println("   2b skipped: " + steerNote)
			continue
		}
		caps := valid(o.caps, l.cfg.Min)
		hasCtl := false
		for _, mx := range caps {
			hasCtl = hasCtl || mx == l.cfg.Max
		}
		if !hasCtl {
			caps = append([]int{l.cfg.Max}, caps...)
		}
		fmt.Print(peerMaxOther(l.r.PeerMax(), caps))
		capsReplay(lb, i, o, caps, rec, wf, nb)
	}
	fmt.Println("\n(unrecovered data shown chain-60s/chain-episode/pessimistic; gates use the pessimistic mapping, against the replayed recorded max (the control) on the same blocks; a gain only under chain-episode is INCONCLUSIVE)")
	return nil
}

// capBins plans cap's dense arrays over [from, last] for legs legs: each leg's recorded wire
// bins, and per candidate its leg's both-legs total, the candidate and its total (plus the
// Rates scratch, which DenseBudget.Bins counts).
func capBins(from, last int64, legs int) (int64, int, error) {
	var d tracejoin.DenseBudget
	return d.Bins(from, last, legs+3)
}

// forcedReplay prints replay 2a for one leg.
func forcedReplay(lb *legBlocks, eps []tracejoin.Episode, forced []int) {
	bk := lb.cfg.BK
	fmt.Printf("   2a forced parity on full blocks (k %d) closed in the episodes' minutes, by local loss (±0.5 s); failed blocks, recorded and per candidate m under each mapping, with the iid expectation:\n", bk)
	bu := tracejoin.Forced(lb.bs, eps, forced, lb.bins, bk, lb.lm)
	hdr := "     loss    blocks  recorded"
	for _, m := range forced {
		hdr += fmt.Sprintf(" | m %-3d chain60 episode pessim   iid", m)
	}
	fmt.Println(hdr)
	var tot tracejoin.Bucket
	tot.Cand, tot.IID = make([][3]tracejoin.Tally, len(forced)), make([]float64, len(forced))
	addT := func(a *tracejoin.Tally, b tracejoin.Tally) {
		a.Blocks += b.Blocks
		a.Data += b.Data
		a.Failed += b.Failed
		a.Unrec += b.Unrec
		a.AddedBytes += b.AddedBytes
		a.AddedWire += b.AddedWire
		a.Fallback += b.Fallback
	}
	band := func(j int) string {
		if j < 0 {
			return "all    "
		}
		return fmt.Sprintf("%2d-%3d%%", 5*j, 5*j+5)
	}
	var used []int
	for j, b := range bu {
		if b.Rec.Blocks == 0 {
			continue
		}
		used = append(used, j)
		addT(&tot.Rec, b.Rec)
		for c := range forced {
			for mp := range b.Cand[c] {
				addT(&tot.Cand[c][mp], b.Cand[c][mp])
			}
			tot.IID[c] += b.IID[c]
		}
	}
	rows := append(used, -1)
	get := func(j int) tracejoin.Bucket {
		if j < 0 {
			return tot
		}
		return bu[j]
	}
	for _, j := range rows {
		b := get(j)
		line := fmt.Sprintf("     %s %6d %9.0f", band(j), b.Rec.Blocks, b.Rec.Failed)
		for c := range forced {
			line += fmt.Sprintf(" |       %7.1f %7.1f %6.1f %5.1f", b.Cand[c][0].Failed, b.Cand[c][1].Failed, b.Cand[c][2].Failed, b.IID[c])
		}
		fmt.Println(line)
	}
	fmt.Println("     unrecovered data, recorded and per candidate m (chain60/episode/pessimistic), with the parity bytes added (inner):")
	for _, j := range rows {
		b := get(j)
		line := fmt.Sprintf("     %s %6d data %6.0f", band(j), b.Rec.Data, b.Rec.Unrec)
		for c, m := range forced {
			t := b.Cand[c]
			line += fmt.Sprintf(" | m %d %.1f/%.1f/%.1f %+.1fMB", m, t[0].Unrec, t[1].Unrec, t[2].Unrec, float64(t[2].AddedBytes)/1e6)
		}
		fmt.Println(line)
	}
	fb := 0
	for c := range forced {
		fb += tot.Cand[c][2].Fallback
	}
	fmt.Printf("     fallback (added shards taken as lost, no fit): %d block-candidates\n", fb)
}

func rateLine(bins []int64) string {
	var s []string
	for _, w := range []struct {
		n    int
		name string
	}{{1, "10 ms"}, {10, "100 ms"}, {100, "1 s"}} {
		r := tracejoin.Rates(bins, w.n)
		s = append(s, fmt.Sprintf("%s max %s p99.9 %s", w.name, mbps(r.Max), mbps(r.P999)))
	}
	return strings.Join(s, "; ")
}

// capsReplay prints replay 2b for leg i: every candidate and the control are compared on the
// blocks all of them replayed without regrouping.
func capsReplay(lb *legBlocks, i int, o burstOpts, caps []int, rec [][]int64, wf int64, nb int) {
	l := lb.legRun
	rises := []float64{0}
	if o.rise > 0 {
		rises = append(rises, o.rise)
	}
	type cand struct {
		name string
		run  tracejoin.CapRun
		t    tracejoin.CapTally
	}
	var cs []cand
	ctl := -1
	for _, mx := range caps {
		for _, rr := range rises {
			cfg := l.cfg
			cfg.Max = mx
			name := fmt.Sprintf("max %d", mx)
			if rr > 0 {
				cfg.Rise = tracejoin.Rise{MinShards: o.minShards, Above: rr}
				name += " rise " + cfg.Rise.String()
			}
			if mx == l.cfg.Max && rr == 0 {
				ctl = len(cs)
			}
			cs = append(cs, cand{name: name, run: tracejoin.RunCap(l.r, lb.bs, cfg, l.seed, l.check.Sync, o.episodes)})
		}
	}
	runs := make([]*tracejoin.CapRun, len(cs))
	for c := range cs {
		runs[c] = &cs[c].run
	}
	keep := tracejoin.Common(len(lb.bs), runs...)
	var kb, kd, xb, xd, regrouped int
	var legWire int64
	for j := range lb.bs {
		b := &lb.bs[j]
		if keep[j] {
			kb++
			kd += b.K
			legWire += b.Wire
			continue
		}
		xb++
		xd += b.K
		for _, r := range runs {
			if r.MC[j] == tracejoin.Regrouped {
				regrouped++
				break
			}
		}
	}
	for c := range cs {
		cs[c].t = tracejoin.TallyCap(lb.bs, &cs[c].run, keep, o.episodes, lb.lm, wf, nb)
	}
	ct := cs[ctl].t
	unrec := func(t tracejoin.CapTally, mp tracejoin.Mapping) float64 { return t.In[mp].Unrec + t.Out[mp].Unrec }
	recU, _ := tracejoin.RecordedUnrec(lb.bs, keep)
	fmt.Printf("   2b controller with other maxima from %s, compared on the %d blocks (%d judged data, %s of wire) every candidate replayed; excluded %d blocks (%d data), %d of them regrouped by some candidate\n",
		clock(l.check.Sync), kb, kd, mbytes(legWire), xb, xd, regrouped)
	fmt.Printf("     unrecovered data on those blocks: %d recorded in the trace, %.1f/%.1f/%.1f by the replayed control (max %d)\n",
		recU, unrec(ct, 0), unrec(ct, 1), unrec(ct, 2), l.cfg.Max)
	if kd == 0 || legWire == 0 {
		fmt.Println("     INSUFFICIENT COVERAGE: no blocks every candidate replayed without regrouping; no cap decision for this leg")
		return
	}
	all := func(mine []int64) []int64 {
		out := append([]int64(nil), mine...)
		for j := range rec {
			if j != i {
				for k := range out {
					out[k] += rec[j][k]
				}
			}
		}
		return out
	}
	recAll := all(rec[i])
	recNew500 := tracejoin.Rates(rec[i], 10, gateLeg).Above[0]
	recAll300 := tracejoin.Rates(recAll, 100, gateAll).Above[0]
	fmt.Printf("     recorded wire load, this leg: %s; 100 ms windows above 500M: %d\n", rateLine(rec[i]), recNew500)
	fmt.Printf("     recorded wire load, both legs: %s; 1 s above 300M: %d s\n", rateLine(recAll), recAll300)
	for c, cd := range cs {
		t := cd.t
		fmt.Printf("     %s:", cd.name)
		if cd.run.Cfg.Rise.Above > 0 {
			fmt.Printf(" rise fired %d in, %d outside the episodes;", cd.run.RoseIn, cd.run.RoseOut)
		}
		fmt.Printf(" at max after %.2f%% of reports\n", 100*float64(cd.run.AtMax)/float64(max(cd.run.Reports, 1)))
		for _, sp := range []struct {
			name string
			t    *[3]tracejoin.Tally
		}{{"in the episodes", &t.In}, {"outside", &t.Out}} {
			x := sp.t
			fmt.Printf("       %-15s %6d blocks %8d data: failed %.1f/%.1f/%.1f, unrecovered %.1f/%.1f/%.1f (%s pessimistic); wire %+s\n",
				sp.name, x[2].Blocks, x[2].Data, x[0].Failed, x[1].Failed, x[2].Failed, x[0].Unrec, x[1].Unrec, x[2].Unrec,
				pctF(x[2].Unrec, float64(x[2].Data)), mbytes(x[2].AddedWire))
		}
		if c == ctl {
			fmt.Println("       (the control)")
			continue
		}
		mine := append([]int64(nil), rec[i]...)
		t.AddWire(mine)
		both := all(mine)
		wire := t.In[2].AddedWire + t.Out[2].AddedWire
		p999 := tracejoin.Rates(mine, 100).P999
		new500 := tracejoin.NewlyAbove(rec[i], mine, 10, gateLeg)
		all300 := tracejoin.Rates(both, 100, gateAll).Above[0]
		fmt.Printf("       wire load, this leg: %s\n", rateLine(mine))
		fmt.Printf("       wire load, both legs (the other as recorded): %s\n", rateLine(both))
		data := float64(ct.In[2].Data + ct.Out[2].Data)
		cu, nu := unrec(ct, tracejoin.Pessimistic), unrec(t, tracejoin.Pessimistic)
		g := gateInput{ctl: cu, cand: nu, ctlOpt: unrec(ct, tracejoin.ChainEpisode), candOpt: unrec(t, tracejoin.ChainEpisode),
			data: data, wire: wire, legWire: legWire, p999: p999, new500: new500, all300: all300, recAll300: recAll300}
		v, gain, bytesOK, p999OK, legOK, allOK := g.verdict()
		if _, ok := l.r.PeerMax().One(); !ok {
			v = "APPROXIMATE, " + v
		}
		fmt.Printf("       gates vs max %d: gain %.1f (%.1f%%, %.3f points) %s; added wire %s (%.2f%%) %s; 1 s p99.9 %s %s; 100 ms windows newly above 500M %d %s; both legs 1 s above 300M %d s (recorded %d) %s: %s\n",
			l.cfg.Max, cu-nu, 100*(cu-nu)/max(cu, 1), 100*(cu-nu)/max(data, 1), okStr(gain),
			mbytes(wire), 100*float64(wire)/float64(max(legWire, 1)), okStr(bytesOK), mbps(p999), okStr(p999OK), new500, okStr(legOK), all300, recAll300, okStr(allOK), v)
	}
}

func mbytes(b int64) string { return fmt.Sprintf("%.1fMB", float64(b)/1e6) }

// gateInput is one candidate's figures against the control, on the compared blocks.
type gateInput struct {
	ctl, cand, ctlOpt, candOpt float64 // unrecovered data: pessimistic, chain-episode
	data                       float64 // judged data compared
	wire, legWire              int64   // added wire bytes; the compared blocks' recorded wire bytes
	p999                       float64 // this leg's 1 s p99.9 with the candidate
	new500, all300, recAll300  int
}

// verdict applies #33's gates: PASS, FAIL, INCONCLUSIVE (a gain under chain-episode only), or
// INSUFFICIENT COVERAGE when nothing was compared.
func (g gateInput) verdict() (v string, gain, bytesOK, p999OK, legOK, allOK bool) {
	if g.data <= 0 || g.legWire <= 0 {
		return "INSUFFICIENT COVERAGE", false, false, false, false, false
	}
	gain = material(g.ctl, g.cand, g.data)
	gainOpt := material(g.ctlOpt, g.candOpt, g.data)
	bytesOK = float64(g.wire) <= gateBytes*float64(g.legWire)
	p999OK = g.p999 <= gateP999
	legOK = g.new500 == 0
	allOK = float64(g.all300) <= gateAllX*float64(g.recAll300)
	cost := bytesOK && p999OK && legOK && allOK
	switch {
	case gain && cost:
		v = "PASS"
	case !gain && gainOpt && cost:
		v = "INCONCLUSIVE"
	default:
		v = "FAIL"
	}
	return
}

func okStr(ok bool) string {
	if ok {
		return "ok"
	}
	return "FAILS"
}

func mbps(bps float64) string { return fmt.Sprintf("%.0fM", bps/1e6) }
