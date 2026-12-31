package tracejoin

import (
	"testing"

	fm "github.com/sharneng/fecfwd/internal/fecmodel"
)

const ms = 1000 // µs

var sweepCfg = CtlConfig{BK: 20, Min: 0, Max: 20, MinPar: 2, Target: 0.001}

// The override sets the target where the estimate becomes m. Seeded alike, both follow the same
// estimate (it doesn't depend on the target); unseeded, each starts at its own target's table.
func TestTargetOverrideEstimateToM(t *testing.T) {
	strict, loose := NewCtl(sweepCfg), NewCtl(sweepCfg.Variant(0.02, 0, 20))
	strict.Seed(10)
	loose.Seed(10)
	at := int64(0)
	var e, l uint16
	for i := 0; i < 50; i++ {
		rp := ReportRx{At: at, E: e, L: l}
		strict.Report(rp)
		loose.Report(rp)
		at += 100 * ms
		e += 1000
		l += 80 // 8 % loss
	}
	if strict.Est() != loose.Est() {
		t.Fatalf("the estimate depends on the target: %v, %v", strict.Est(), loose.Est())
	}
	ps, pl := lossTable(20, 20, 0.001), lossTable(20, 20, 0.02)
	want := func(p []float64) int {
		for m := 0; m < 20; m++ {
			if p[m] >= strict.Est() {
				return m
			}
		}
		return 20
	}
	if strict.Cur != want(ps) || loose.Cur != want(pl) || loose.Cur >= strict.Cur {
		t.Errorf("m at loss %.3f: strict %d (want %d), loose %d (want %d)", strict.Est(), strict.Cur, want(ps), loose.Cur, want(pl))
	}
}

// The override sets the burst floor's threshold too: unrecovered data above 0.1 % of the data
// accounted, but below 2 %, raises the strict floor only.
func TestTargetOverrideFloor(t *testing.T) {
	strict, loose := NewCtl(sweepCfg), NewCtl(sweepCfg.Variant(0.02, 0, 20))
	cur := strict.Cur
	if loose.Cur != NewCtl(CtlConfig{BK: 20, Max: 20, Target: 0.02}).Cur {
		t.Fatal("start")
	}
	// 2000 shards at m cur: 2000·20/(20+cur) data; 25 unrecovered is above 0.1 % and the
	// evidence threshold (20), and below 2 %.
	data := 2000 * 20 / float64(20+cur)
	if 25 <= 0.001*data || 25 >= 0.02*data {
		t.Fatalf("test setup: %v data", data)
	}
	for _, a := range []*Ctl{strict, loose} {
		a.Report(ReportRx{At: 0})
		a.Report(ReportRx{At: 100 * ms, E: 2000, U: 25})
	}
	if strict.floor != cur+1 || loose.floor != 0 {
		t.Errorf("floors: strict %d (want %d), loose %d (want 0)", strict.floor, cur+1, loose.floor)
	}
}

// A seeded what-if starts from the recorded controller's seed estimate, whatever its target and
// max, and picks its own m from it.
func TestSeedVariantKeepsEstimate(t *testing.T) {
	rec, loose := NewCtl(sweepCfg), NewCtl(sweepCfg.Variant(0.02, 0, 20))
	rec.Seed(15)
	loose.Seed(15)
	if rec.Est() != loose.Est() || rec.Cur != 15 {
		t.Fatalf("estimates %v, %v; recorded m %d", rec.Est(), loose.Est(), rec.Cur)
	}
	if loose.Cur != loose.pick(loose.Est()) || loose.Cur >= 15 {
		t.Errorf("loose m %d, want pick %d below 15", loose.Cur, loose.pick(loose.Est()))
	}
	// The recorded setting as a what-if seeds as the recorded controller does.
	same := NewCtl(sweepCfg.Variant(0.001, 0, 20))
	same.Seed(15)
	if same.Cur != 15 || same.Est() != rec.Est() {
		t.Errorf("same setting: m %d est %v", same.Cur, same.Est())
	}
	// Seeded at the recorded max (saturated, the estimate at max's loss limit): a lower max
	// starts at its max with the recorded estimate, not its own max's; a higher max at the
	// recorded max, with the recorded (saturated) estimate, not a midpoint below it.
	rec.Seed(20)
	for _, mx := range []int{15, 25} {
		v := NewCtl(sweepCfg.Variant(0.001, 0, mx))
		v.Seed(20)
		if v.Est() != rec.Est() || v.Cur != v.pick(rec.Est()) {
			t.Errorf("max %d: estimate %v (recorded %v), m %d (pick %d)", mx, v.Est(), rec.Est(), v.Cur, v.pick(rec.Est()))
		}
		if mx == 15 && v.Cur != 15 || mx == 25 && v.Cur != 20 {
			t.Errorf("max %d: m %d", mx, v.Cur)
		}
	}
}

func TestSweepStats(t *testing.T) {
	// k 4, m 2. Block 0 loses data 3 and its first parity: repaired with 2 parity, not with 1.
	// Block 1 loses data 0-2: fails either way. Block 2 is clean.
	r := synth(3, 4, 2, func(b, i int) bool { return b == 0 && (i == 3 || i == 4) || b == 1 && i < 3 })
	bs, _ := Blocks(r)
	lm := NewLossModel(r, nil)
	all := []bool{true, true, true}
	ctl, cand := CapRun{MC: []int{2, 2, 2}}, CapRun{MC: []int{1, 2, 2}}
	fc, fn := Fails(bs, &ctl, all, lm, Pessimistic), Fails(bs, &cand, all, lm, Pessimistic)
	if fc[0] != 0 || fc[1] != 1 || fn[0] != 1 || fn[1] != 1 || fn[2] != 0 || Modeled(bs, &cand, all) != 0 {
		t.Fatalf("fails: control %v, candidate %v", fc, fn)
	}
	// Runs in send order: block 0's data 3, then block 1's data 0-2, one run of 4.
	if rs := LossRuns(r, bs, fn); rs.Runs != 1 || rs.Max != 4 || rs.Lost != 4 || rs.Ge2 != 1 || rs.Ge5 != 0 {
		t.Errorf("candidate runs %+v", rs)
	}
	if rs := LossRuns(r, bs, fc); rs.Runs != 1 || rs.Max != 3 {
		t.Errorf("control runs %+v", rs)
	}
	// A block not kept ends a run.
	if rs := LossRuns(r, bs, Fails(bs, &cand, []bool{true, false, true}, lm, Pessimistic)); rs.Runs != 1 || rs.Max != 1 {
		t.Errorf("runs with block 1 excluded %+v", rs)
	}
	rows := BySize(bs, &cand, fn)
	if r := rows[1]; r.Blocks != 3 || r.Data != 12 || r.Parity != 5 || r.Unrec != 4 {
		t.Errorf("k 2-4: %+v", r)
	}
	if w := WindowUnrec(bs, fn, 0, 1<<62, 1); w[0] != 4 {
		t.Errorf("windows %v", w)
	}
	s := WindowStats([]float64{0.4, 1, 12, 150, 0})
	if s.Any != 3 || s.Ten != 2 || s.Hundred != 1 || s.Max != 150 || s.P999 != 150 {
		t.Errorf("window stats %+v", s)
	}
	// More parity than recorded: block 1 (short of k with its 2) depends on the added shard;
	// block 2 (clean) doesn't.
	if n := Modeled(bs, &CapRun{MC: []int{2, 3, 3}}, all); n != 1 {
		t.Errorf("modeled %d", n)
	}
}

// RunCap's time at max is the time from each report to the next with the target at max: m at
// max after the report, or no report for ReportsLost.
func TestCapRunTimeAtMax(t *testing.T) {
	r := synth(1, 4, 2, func(int, int) bool { return false })
	cfg := CtlConfig{BK: 4, Min: 0, Max: 2, MinPar: 0, Target: 0.001}
	// Heavy loss from the third report: m goes to max.
	r.ReportLog = []ReportRx{{At: 0}, {At: 100 * ms, E: 1000, L: 0}, {At: 200 * ms, E: 2000, L: 500}, {At: 400 * ms, E: 3000, L: 1000}}
	run := RunCap(r, nil, cfg, -1, 0, nil)
	if run.SpanUS != 400*ms || run.AtMaxUS != 200*ms {
		t.Errorf("span %d at max %d (samples %+v)", run.SpanUS, run.AtMaxUS, RunCtl(r, cfg, -1).Samples)
	}
	// No loss, then a 5 s gap: the last 3 s of it are at max.
	r.ReportLog = []ReportRx{{At: 0}, {At: 100 * ms, E: 1000}, {At: 5100 * ms, E: 2000}}
	run = RunCap(r, nil, cfg, -1, 0, nil)
	if c := RunCtl(r, cfg, -1); c.Samples[1].New == cfg.Max {
		t.Fatalf("m at max without loss: %+v", c.Samples)
	}
	if run.SpanUS != 5100*ms || run.AtMaxUS != 3000*ms {
		t.Errorf("gap: span %d at max %d", run.SpanUS, run.AtMaxUS)
	}
	c := RunCtl(r, cfg, -1)
	if got := c.TargetAt(1000*ms, 2000*ms); got != c.CurAt(2000*ms) {
		t.Errorf("target 0.9 s after a report: %d, want m %d", got, c.CurAt(2000*ms))
	}
	if got := c.TargetAt(2101*ms, 2200*ms); got != cfg.Max {
		t.Errorf("target over 2 s after a report: %d, want max", got)
	}
}

// Removed parity comes off the wire bins where it was sent; added parity goes at the close.
func TestTallyCapWireBins(t *testing.T) {
	r := synth(1, 4, 2, func(int, int) bool { return false })
	r.CloseLog[0].At = 95 * ms
	for i := range r.Packets {
		r.Packets[i].TX = int64(90*ms) + int64(i)*ms
	}
	r.Packets[5].TX, r.Packets[5].Wire = 102*ms, 130 // parity ordinal 1, sent after the close
	bs, _ := Blocks(r)
	lm := NewLossModel(r, nil)
	keep := []bool{true}
	n := 20
	dense := func(c CapTally) []int64 {
		w := make([]int64, n)
		c.AddWire(w)
		return w
	}
	got := TallyCap(bs, &CapRun{MC: []int{1}}, keep, nil, lm, 0, n)
	for j, w := range dense(got) {
		want := int64(0)
		if j == int(102*ms/binUS) {
			want = -130
		}
		if w != want {
			t.Errorf("removed: bin %d: %d, want %d", j, w, want)
		}
	}
	if a := got.Out[Pessimistic].AddedWire; a != -130 {
		t.Errorf("removed wire %d", a)
	}
	got = TallyCap(bs, &CapRun{MC: []int{3}}, keep, nil, lm, 0, n)
	if w := dense(got)[95*ms/binUS]; w != 130 {
		t.Errorf("added: bin at close %d, want 130 (one shard of the block's last parity size)", w)
	}
	// A send failure was never on the wire: nothing to remove.
	r.Packets[5].Outcome = SendFailed
	bs, _ = Blocks(r)
	if got := TallyCap(bs, &CapRun{MC: []int{1}}, keep, nil, lm, 0, n); dense(got)[102*ms/binUS] != 0 {
		t.Errorf("send failure removed: %v", got.Wire)
	}
}

// Variant's short-target goal sets the short-block bound: none with 0, as fecfwd's table with eps.
func TestVariantShortEps(t *testing.T) {
	off, on := NewCtl(sweepCfg.Variant(0.005, 0, 20)), NewCtl(sweepCfg.Variant(0.005, 0.005, 20))
	for _, a := range []*Ctl{off, on} {
		a.Report(ReportRx{At: 0})
		a.Report(ReportRx{At: 100 * ms, E: 1000, L: 50})
	}
	if off.ShortBound(5, 100*ms) != 0 {
		t.Errorf("bound without short-target: %d", off.ShortBound(5, 100*ms))
	}
	want := fm.NewShortTable(20, 20, 0.005).Min(5, on.Est())
	if got := on.ShortBound(5, 100*ms); got != want || got == 0 {
		t.Errorf("bound with short-target 0.5%%: %d, want %d", got, want)
	}
}

// Windows don't move when a run excludes an earlier, clean block: they are wall-clock seconds.
func TestAlignedWindowsIgnoreKeep(t *testing.T) {
	const base = int64(1_000_000_000_000) // a whole second
	bs := []RBlock{{K: 20, DataGot: 20, Close: base + 1_000_000}}
	for _, c := range []int64{1_600_000, 1_700_000, 1_800_000, 2_100_000, 2_200_000} {
		bs = append(bs, RBlock{K: 20, Close: base + c}) // 20 unrecovered each, 100 in all
	}
	kept, excl := []float64{0, 1, 1, 1, 1, 1}, []float64{-1, 1, 1, 1, 1, 1}
	a, b := WindowStats(mustAligned(t, bs, kept, 1_000_000)), WindowStats(mustAligned(t, bs, excl, 1_000_000))
	if a != b || a.Hundred != 0 || a.Max != 60 {
		t.Errorf("with the clean block %+v, without %+v; want max 60 (seconds 1 and 2: 60, 40)", a, b)
	}
}
