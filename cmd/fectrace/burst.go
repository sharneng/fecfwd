package main

import (
	"fmt"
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
		r := tracejoin.Join(p, grace.Microseconds())
		l := &legRun{h: h, r: r, cfg: cfg, seed: -1, opens: tracejoin.Opens(r)}
		w := int64(-1)
		if p.TX.Parts[0].Header.Part != 0 {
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
	fmt.Printf("   controller replay (-f %s -target %s%% -minpar %d -shorteps %s; %s):\n", l.h.FEC, l.h.Target, l.cfg.MinPar, orDash(l.h.ShortEps), start)
	ok := "VALIDATED"
	if !c.Validated(validShare) {
		ok = fmt.Sprintf("NOT VALIDATED (below %.1f%%)", 100*validShare)
	}
	fmt.Printf("     %s\n", ok)
	fmt.Printf("     m after each report: %d of %d match (%s); KAdapt changes made at the same report: %d of %d (%s)\n",
		c.ReportsMatch, c.Reports, pc(c.ReportsMatch, c.Reports), c.ChangesMatch, c.Changes, pc(c.ChangesMatch, c.Changes))
	fmt.Printf("     block closes: m %d of %d (%s), -shorteps bound %d (%s)", c.CloseM, c.Closes, pc(c.CloseM, c.Closes), c.CloseBound, pc(c.CloseBound, c.Closes))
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
	lb.bins = tracejoin.LossBins(l.r)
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
	wf, nb := tracejoin.BinsFor(from, to+1)
	rec := make([][]int64, len(ls))
	for i, l := range ls {
		rec[i] = tracejoin.WireBins(l.r, wf, nb)
	}
	sum := func(a, b []int64) []int64 {
		out := make([]int64, len(a))
		for i := range a {
			out[i] = a[i] + b[i]
		}
		return out
	}
	combined := func(skip int, mine []int64) []int64 {
		out := append([]int64(nil), mine...)
		for j := range ls {
			if j != skip {
				out = sum(out, rec[j])
			}
		}
		return out
	}
	recAll := combined(-1, make([]int64, nb))
	for i, lb := range lbs {
		l := lb.legRun
		fmt.Printf("\n== %s\n", l.name())
		if !lb.ok {
			fmt.Println("   skipped: not validated")
			continue
		}
		// 2a
		bk := l.cfg.BK
		fmt.Printf("   2a forced parity on full blocks (k %d) closed in the episodes' minutes, by local loss (±0.5 s); failed blocks, recorded and per candidate m under each mapping, with the iid expectation:\n", bk)
		bu := tracejoin.Forced(lb.bs, o.episodes, o.forced, lb.bins, bk, lb.lm)
		hdr := "     loss    blocks  recorded"
		for _, m := range o.forced {
			hdr += fmt.Sprintf(" | m %-2d chain60 episode pessim   iid", m)
		}
		fmt.Println(hdr)
		var tot struct {
			rec tracejoin.Tally
			c   [][3]tracejoin.Tally
			iid []float64
		}
		tot.c, tot.iid = make([][3]tracejoin.Tally, len(o.forced)), make([]float64, len(o.forced))
		for j, b := range bu {
			if b.Rec.Blocks == 0 {
				continue
			}
			line := fmt.Sprintf("     %2d-%3d%% %6d %9.0f", 5*j, 5*j+5, b.Rec.Blocks, b.Rec.Failed)
			tot.rec.Blocks += b.Rec.Blocks
			tot.rec.Failed += b.Rec.Failed
			tot.rec.Unrec += b.Rec.Unrec
			for c := range o.forced {
				line += fmt.Sprintf(" |      %7.1f %7.1f %6.1f %5.1f", b.Cand[c][0].Failed, b.Cand[c][1].Failed, b.Cand[c][2].Failed, b.IID[c])
				for mp := range b.Cand[c] {
					tot.c[c][mp].Failed += b.Cand[c][mp].Failed
					tot.c[c][mp].Unrec += b.Cand[c][mp].Unrec
					tot.c[c][mp].Fallback += b.Cand[c][mp].Fallback
				}
				tot.iid[c] += b.IID[c]
			}
			fmt.Println(line)
		}
		line := fmt.Sprintf("     all     %6d %9.0f", tot.rec.Blocks, tot.rec.Failed)
		for c := range o.forced {
			line += fmt.Sprintf(" |      %7.1f %7.1f %6.1f %5.1f", tot.c[c][0].Failed, tot.c[c][1].Failed, tot.c[c][2].Failed, tot.iid[c])
		}
		fmt.Println(line)
		fmt.Printf("     unrecovered data: recorded %.0f;", tot.rec.Unrec)
		for c, m := range o.forced {
			fmt.Printf(" m %d: %.1f/%.1f/%.1f (fallback %d)", m, tot.c[c][0].Unrec, tot.c[c][1].Unrec, tot.c[c][2].Unrec, tot.c[c][2].Fallback)
		}
		fmt.Println()

		// 2b
		sync := l.check.Sync
		var legWire int64
		for j := range rec[i] {
			if t := wf + int64(j)*10_000; t >= lb.from && t <= lb.to {
				legWire += rec[i][j]
			}
		}
		fmt.Printf("   2b controller with other maxima, blocks opened from %s (%d judged data, %.0f unrecovered recorded); in the episodes / outside; unrecovered data per mapping:\n", clock(sync), lb.data, lb.unrec)
		type cand struct {
			name string
			res  tracejoin.CapResult
		}
		var cands []cand
		rises := []float64{0}
		if o.rise > 0 {
			rises = append(rises, o.rise)
		}
		for _, mx := range o.caps {
			for _, rr := range rises {
				cfg := l.cfg
				cfg.Max = mx
				name := fmt.Sprintf("max %d", mx)
				if rr > 0 {
					cfg.Rise = tracejoin.Rise{MinShards: o.minShards, Above: rr}
					name += " rise " + cfg.Rise.String()
				}
				cands = append(cands, cand{name, tracejoin.Cap(l.r, lb.bs, cfg, l.seed, sync, o.episodes, lb.lm, wf, nb)})
			}
		}
		var ctl *tracejoin.CapResult
		for c := range cands {
			if cands[c].res.Cfg.Max == l.cfg.Max && cands[c].res.Cfg.Rise.Above == 0 {
				ctl = &cands[c].res
			}
		}
		recRates := []tracejoin.RateStats{tracejoin.Rates(rec[i], 1, gateLeg), tracejoin.Rates(rec[i], 10, gateLeg), tracejoin.Rates(rec[i], 100, gateLeg)}
		recAllR := tracejoin.Rates(recAll, 100, gateAll)
		recAll100 := tracejoin.Rates(recAll, 10, gateAll)
		fmt.Printf("     recorded wire load: 10 ms max %s p99.9 %s, %d above 500M; 100 ms max %s p99.9 %s, %d above 500M; 1 s max %s p99.9 %s; both legs above 300M: %d of 100 ms, %d s\n",
			mbps(recRates[0].Max), mbps(recRates[0].P999), recRates[0].Above[0], mbps(recRates[1].Max), mbps(recRates[1].P999), recRates[1].Above[0], mbps(recRates[2].Max), mbps(recRates[2].P999), recAll100.Above[0], recAllR.Above[0])
		for _, c := range cands {
			r := c.res
			unrec := func(mp tracejoin.Mapping) float64 { return r.In[mp].Unrec + r.Out[mp].Unrec }
			wire := r.In[0].AddedWire + r.Out[0].AddedWire
			fmt.Printf("     %-22s in %7.1f/%7.1f/%7.1f  out %7.1f/%7.1f/%7.1f  total %s (pessimistic); wire %+.2f%% of the leg's; excluded %d blocks (%d data); at max after %.2f%% of reports",
				c.name, r.In[0].Unrec, r.In[1].Unrec, r.In[2].Unrec, r.Out[0].Unrec, r.Out[1].Unrec, r.Out[2].Unrec,
				pctF(unrec(tracejoin.Pessimistic), float64(r.In[2].Data+r.Out[2].Data)), 100*float64(wire)/float64(max(legWire, 1)), r.ExclBlocks, r.ExclData, 100*float64(r.AtMax)/float64(max(r.Reports, 1)))
			if r.Cfg.Rise.Above > 0 {
				fmt.Printf("; rise fired %d in, %d outside the episodes", r.RoseIn, r.RoseOut)
			}
			fmt.Println()
			if ctl == nil || r.Cfg.Max == l.cfg.Max && r.Cfg.Rise.Above == 0 {
				continue
			}
			mine := sum(rec[i], r.Wire)
			rs := []tracejoin.RateStats{tracejoin.Rates(mine, 10, gateLeg), tracejoin.Rates(mine, 100, gateP999)}
			all := tracejoin.Rates(combined(i, mine), 100, gateAll)
			r10 := tracejoin.Rates(mine, 1, gateLeg)
			fmt.Printf("       wire load: 10 ms max %s p99.9 %s, %d above 500M; 100 ms max %s p99.9 %s; 1 s max %s p99.9 %s\n",
				mbps(r10.Max), mbps(r10.P999), r10.Above[0], mbps(rs[0].Max), mbps(rs[0].P999), mbps(rs[1].Max), mbps(rs[1].P999))
			cu := func(mp tracejoin.Mapping) float64 { return ctl.In[mp].Unrec + ctl.Out[mp].Unrec }
			data := float64(ctl.In[2].Data + ctl.Out[2].Data)
			gain := material(cu(tracejoin.Pessimistic), unrec(tracejoin.Pessimistic), data)
			gainOpt := material(cu(tracejoin.ChainEpisode), unrec(tracejoin.ChainEpisode), data)
			bytesOK := float64(wire) <= gateBytes*float64(legWire)
			p999OK := rs[1].P999 <= gateP999
			legOK := rs[0].Above[0] <= recRates[1].Above[0]
			allOK := float64(all.Above[0]) <= gateAllX*float64(recAllR.Above[0])
			v := "FAIL"
			switch {
			case gain && bytesOK && p999OK && legOK && allOK:
				v = "PASS"
			case !gain && gainOpt && bytesOK && p999OK && legOK && allOK:
				v = "INCONCLUSIVE"
			}
			fmt.Printf("       gates vs max %d: gain %.1f (%.1f%%, %.3f points) %s; added wire %s; 1 s p99.9 %s %s; 100 ms above 500M %d (recorded %d) %s; both legs 1 s above 300M %d s (recorded %d) %s: %s\n",
				l.cfg.Max, cu(2)-unrec(2), 100*(cu(2)-unrec(2))/max(cu(2), 1), 100*(cu(2)-unrec(2))/max(data, 1), okStr(gain),
				okStr(bytesOK), mbps(rs[1].P999), okStr(p999OK), rs[0].Above[0], recRates[1].Above[0], okStr(legOK), all.Above[0], recAllR.Above[0], okStr(allOK), v)
		}
		if ctl != nil {
			fmt.Printf("     (control: max %d replayed, %.0f unrecovered against %.0f recorded over the same blocks)\n", l.cfg.Max, ctl.In[0].Unrec+ctl.Out[0].Unrec, lb.unrec)
		}
	}
	fmt.Println("\n(unrecovered data shown chain-60s/chain-episode/pessimistic; gates use the pessimistic mapping, against the replayed control; a gain only under chain-episode is INCONCLUSIVE)")
	return nil
}

func okStr(ok bool) string {
	if ok {
		return "ok"
	}
	return "FAILS"
}

func mbps(bps float64) string { return fmt.Sprintf("%.0fM", bps/1e6) }
