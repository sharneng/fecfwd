package main

import (
	"fmt"
	"time"

	"github.com/sharneng/fecfwd/internal/tracejoin"
)

// sweepCand is one setting of the target sweep (issue #36).
type sweepCand struct {
	max         int
	target, eps float64 // shares; eps 0: no short-target
	run         tracejoin.CapRun
	t           tracejoin.CapTally
	fail        [3][]float64 // per block, by mapping
}

func (c *sweepCand) name() string {
	return fmt.Sprintf("target %g%% shorteps %s max %d", 100*c.target, epsName(c.eps), c.max)
}

// short is target/shorteps/max.
func (c *sweepCand) short() string {
	return fmt.Sprintf("%g%%/%s/%d", 100*c.target, epsName(c.eps), c.max)
}

func epsName(e float64) string {
	if e <= 0 {
		return "-"
	}
	return fmt.Sprintf("%g%%", 100*e)
}

// targetReplay is #36 part 1.1: the controller with other loss targets (and maxima), each leg
// with its recorded settings, compared on the blocks every candidate replayed.
func targetReplay(files, explicit []string, grace time.Duration, minpar int, warm, quiet time.Duration, o burstOpts, targets []float64, maxes []int, tie bool) error {
	ls, err := joinCtl(files, explicit, grace, minpar, warm, quiet)
	if err != nil {
		return err
	}
	fmt.Println("Target sweep (issue #36): the controller with other loss targets, every leg and span with its recorded settings;", fixedFeedNote+".")
	fmt.Println("A looser target sends less parity than recorded: those blocks' outcomes are exact (the trace says which parity arrived). Blocks given more parity than recorded are modeled, and counted.")
	fmt.Println("The replay holds feedback fixed: later reports, and so the estimate and the burst floor, are the recorded ones whatever a setting would have changed; it can't tell which way the closed-loop result would move.")
	if tie {
		fmt.Println("Each setting sets short-target to its target (-tie-shorteps); the control is the leg as recorded.")
	} else {
		fmt.Println("Each setting keeps the leg's recorded short-target.")
	}
	for _, l := range ls {
		fmt.Printf("\n== %s\n", l.name())
		lb := prepare(l, o.episodes)
		if !lb.ok {
			continue
		}
		if l.cfg.Steer {
			fmt.Println("   skipped: " + steerNote)
			continue
		}
		if err := sweepLeg(lb, o, targets, maxes, tie); err != nil {
			return fmt.Errorf("%s: %v", l.name(), err)
		}
	}
	fmt.Println("\n(unrecovered data: pessimistic mapping unless shown chain-60s/chain-episode/pessimistic; all fixed-feedback estimates)")
	return nil
}

func sweepLeg(lb *legBlocks, o burstOpts, targets []float64, maxes []int, tie bool) error {
	l := lb.legRun
	if len(maxes) == 0 {
		maxes = []int{l.cfg.Max}
	}
	fmt.Print(peerMaxOther(l.r.PeerMax(), maxes))
	var cs []*sweepCand
	ctl := -1
	for _, mx := range maxes {
		if err := tracejoin.ValidParity(l.cfg.BK, l.cfg.Min, mx); err != nil {
			fmt.Printf("   skipped %v\n", err)
			continue
		}
		for _, tg := range targets {
			cfg, eps := l.cfg, l.cfg.Eps
			if tie {
				eps = tg
			}
			if mx == l.cfg.Max && tg == l.cfg.Target && eps == l.cfg.Eps {
				ctl = len(cs)
			} else {
				cfg = cfg.Variant(tg, eps, mx)
			}
			cs = append(cs, &sweepCand{max: mx, target: tg, eps: eps, run: tracejoin.RunCap(l.r, lb.bs, cfg, l.seed, l.check.Sync, o.episodes)})
		}
	}
	if ctl < 0 {
		cfg := l.cfg
		ctl = len(cs)
		cs = append(cs, &sweepCand{max: cfg.Max, target: cfg.Target, eps: cfg.Eps, run: tracejoin.RunCap(l.r, lb.bs, cfg, l.seed, l.check.Sync, o.episodes)})
	}
	runs := make([]*tracejoin.CapRun, len(cs))
	for i, c := range cs {
		runs[i] = &c.run
	}
	keep := tracejoin.Common(len(lb.bs), runs...)
	// The wire span: from the first kept block's open to the last send of a kept block (its
	// parity can go after its close).
	var kb, kd int
	var legWire, from, to int64
	for j := range lb.bs {
		if !keep[j] {
			continue
		}
		b := &lb.bs[j]
		kb++
		kd += b.K
		legWire += b.Wire
		if from == 0 || b.Open < from {
			from = b.Open
		}
		to = max(to, b.Close, l.r.Packets[b.Last].TX)
		for _, p := range b.Pars {
			to = max(to, l.r.Packets[p].TX)
		}
	}
	recU, _ := tracejoin.RecordedUnrec(lb.bs, keep)
	fmt.Printf("   compared on %d blocks (%d judged data, %s of wire, closes %s to %s) every candidate replayed; %d recorded unrecovered (%s)\n",
		kb, kd, mbytes(legWire), clock(from), clock(to), recU, pctF(float64(recU), float64(kd)))
	if kd == 0 || legWire == 0 {
		fmt.Println("   INSUFFICIENT COVERAGE: no blocks every candidate replayed without regrouping")
		return nil
	}
	wf, nb, err := targetBins(lb.bs, from, to+1)
	if err != nil {
		return err
	}
	rec := tracejoin.WireBins(l.r, wf, nb)
	for _, c := range cs {
		c.t = tracejoin.TallyCap(lb.bs, &c.run, keep, o.episodes, lb.lm, wf, nb)
		for _, mp := range tracejoin.Mappings {
			c.fail[mp] = tracejoin.Fails(lb.bs, &c.run, keep, lb.lm, mp)
		}
	}
	unrec := func(c *sweepCand, mp tracejoin.Mapping) float64 { return c.t.In[mp].Unrec + c.t.Out[mp].Unrec }
	ct := cs[ctl]
	fmt.Printf("   replica check: the control (recorded settings) replays %.1f unrecovered on these blocks against %d recorded (pessimistic; exact where parity is as recorded)\n",
		unrec(ct, tracejoin.Pessimistic), recU)
	approx := "" // also where a looser target would be exact
	if _, ok := l.r.PeerMax().One(); !ok {
		approx = " (approximate)"
	}
	fmt.Printf("   recorded wire load: %s\n", rateLine(rec))
	if err := mainTable(lb, o, cs, ctl, approx, keep, legWire, from, to); err != nil {
		return err
	}

	// The curve.
	fmt.Println("   the curve (P: pessimistic):")
	fmt.Println("     target at max: time from report to report (max after the report, or no report for 2 s), and data in blocks whose target was max")
	fmt.Println("     modeled: blocks whose outcome depends on shards never sent (given more parity than recorded, short of k without them); fallback: of those, taken as failed for want of a fit (pessimistic)")
	fmt.Println("     setting               parity/data  target at max: time  data |  unrecovered P (share)    chain-60s/episode/P   |  wire          vs recorded | 1 s p99.9  100 ms max | modeled (fallback)")
	for i, c := range cs {
		var par, atMaxData int
		for j := range lb.bs {
			if keep[j] {
				par += c.run.MC[j]
				if c.run.Tgt[j] == c.max {
					atMaxData += lb.bs[j].K
				}
			}
		}
		added := c.t.In[2].AddedWire + c.t.Out[2].AddedWire
		mine := append([]int64(nil), rec...)
		c.t.AddWire(mine)
		r1, r100 := tracejoin.Rates(mine, 100), tracejoin.Rates(mine, 10)
		u := unrec(c, tracejoin.Pessimistic)
		mark := approx
		if i == ctl {
			mark = " (control)"
		}
		fmt.Printf("     %-21s %10.3f  %18.1f%% %5.1f%% | %10.1f (%s) %8.1f/%.1f/%.1f | %s %+6.1f%%       | %8s %10s | %d (%d)%s\n",
			c.name(), float64(par)/float64(kd), 100*float64(c.run.AtMaxUS)/float64(max(c.run.SpanUS, 1)), 100*float64(atMaxData)/float64(kd),
			u, pctF(u, float64(kd)), unrec(c, 0), unrec(c, 1), u,
			mbytes(legWire+added), 100*float64(added)/float64(legWire), mbps(r1.P999), mbps(r100.Max),
			tracejoin.Modeled(lb.bs, &c.run, keep), c.t.In[2].Fallback+c.t.Out[2].Fallback, mark)
	}

	// By block size.
	fmt.Println("   by block size (data packets): data, then per setting unrecovered P (share) and parity per data")
	rows := make([][]tracejoin.SizeRow, len(cs))
	for i, c := range cs {
		rows[i] = tracejoin.BySize(lb.bs, &c.run, c.fail[2])
	}
	for j, sb := range tracejoin.SizeBands {
		band := fmt.Sprintf("%d-%d", sb[0], sb[1])
		if sb[0] == sb[1] {
			band = fmt.Sprint(sb[0])
		}
		if sb[1] > 200 {
			band = fmt.Sprintf("%d+", sb[0])
		}
		d := rows[0][j].Data
		if d == 0 {
			continue
		}
		line := fmt.Sprintf("     k %-6s %9d data", band, d)
		for i, c := range cs {
			r := rows[i][j]
			line += fmt.Sprintf(" | %s: %.0f (%s) %.2f", c.short(), r.Unrec, pctF(r.Unrec, float64(r.Data)), float64(r.Parity)/float64(r.Data))
		}
		fmt.Println(line)
	}

	// Short windows and runs.
	fmt.Println("   unrecovered data in short windows (P; aligned to wall-clock 100 ms and seconds), and runs of consecutive unrecovered data packets (send order; a modeled block counts as failed at p >= 0.5):")
	for _, c := range cs {
		line := fmt.Sprintf("     %-21s", c.name())
		for _, w := range []struct {
			us   int64
			name string
		}{{100_000, "100 ms"}, {1_000_000, "1 s"}} {
			aw, err := tracejoin.AlignedUnrec(lb.bs, c.fail[2], w.us)
			if err != nil {
				return err
			}
			s := tracejoin.WindowStats(aw)
			line += fmt.Sprintf(" | %s: %d with any, %d >= 10, %d >= 100, max %.0f, p99.9 of those with any %.0f", w.name, s.Any, s.Ten, s.Hundred, s.Max, s.P999)
		}
		rs := tracejoin.LossRuns(l.r, lb.bs, c.fail[2])
		line += fmt.Sprintf(" | runs %d (%d data), >= 2: %d, >= 5: %d, >= 20: %d, longest %d", rs.Runs, rs.Lost, rs.Ge2, rs.Ge5, rs.Ge20, rs.Max)
		fmt.Println(line)
	}

	// Episodes.
	for _, ep := range o.episodes {
		var d int
		for j := range lb.bs {
			if keep[j] && lb.bs[j].Close >= ep.From && lb.bs[j].Close < ep.To {
				d += lb.bs[j].K
			}
		}
		line := fmt.Sprintf("   episode %s: %d data", span(ep), d)
		if d > 0 {
			for _, c := range cs {
				var u float64
				for j := range lb.bs {
					if b := &lb.bs[j]; keep[j] && b.Close >= ep.From && b.Close < ep.To && c.fail[2][j] > 0 {
						u += c.fail[2][j] * float64(b.Unrec())
					}
				}
				line += fmt.Sprintf(" | %s: %.0f (%s)", c.short(), u, pctF(u, float64(d)))
			}
		}
		fmt.Println(line)
	}
	return nil
}

// targetBins plans one leg's target sweep: the recorded wire bins and one candidate's over
// [from, last], and the 100 ms windows of unrecovered data (the 1 s ones are fewer, and made
// after), each with the scratch of their percentiles. It returns the wire bins' start and count.
func targetBins(bs []tracejoin.RBlock, from, last int64) (int64, int, error) {
	var d tracejoin.DenseBudget
	if err := d.Windows(bs, 100_000, 1); err != nil {
		return 0, 0, err
	}
	return d.Bins(from, last, 2)
}

// mainTable is #36's main figure: unrecovered data outside the episode minutes (each -episode
// widened to whole minutes), with the episode minutes on their own.
func mainTable(lb *legBlocks, o burstOpts, cs []*sweepCand, ctl int, approx string, keep []bool, legWire, from, to int64) error {
	var mins []tracejoin.Episode
	for _, ep := range o.episodes {
		mins = append(mins, ep.Minutes())
	}
	inEp := func(t int64) bool {
		for _, e := range mins {
			if t >= e.From && t < e.To {
				return true
			}
		}
		return false
	}
	var dOut, dIn int
	for j := range lb.bs {
		if keep[j] {
			if inEp(lb.bs[j].Close) {
				dIn += lb.bs[j].K
			} else {
				dOut += lb.bs[j].K
			}
		}
	}
	wire := func(c *sweepCand) int64 { return legWire + c.t.In[2].AddedWire + c.t.Out[2].AddedWire }
	fmt.Printf("   main table (pessimistic): outside the episode minutes %d data, in them %d; 1 s windows (wall-clock seconds) by block close, outside the episode minutes\n", dOut, dIn)
	fmt.Println("     setting (target/shorteps/max)  | unrecovered outside episodes (share) | wire vs control | 1 s windows >= 100 lost | episode minutes: unrecovered (share)")
	for i, c := range cs {
		out := make([]float64, len(c.fail[2]))
		var uOut, uIn float64
		for j, p := range c.fail[2] {
			out[j] = p
			if p < 0 {
				continue
			}
			u := p * float64(lb.bs[j].Unrec())
			if inEp(lb.bs[j].Close) {
				out[j] = -1
				uIn += u
			} else {
				uOut += u
			}
		}
		aw, err := tracejoin.AlignedUnrec(lb.bs, out, 1_000_000)
		if err != nil {
			return err
		}
		w := tracejoin.WindowStats(aw)
		mark := approx
		if i == ctl {
			mark = " (control: as recorded)"
		}
		fmt.Printf("     %-30s | %10.0f (%s) | %+14.1f%% | %23d | %8.0f (%s)%s\n", c.short(), uOut, pctF(uOut, float64(dOut)),
			100*(float64(wire(c))/float64(wire(cs[ctl]))-1), w.Hundred, uIn, pctF(uIn, float64(dIn)), mark)
	}
	return nil
}
