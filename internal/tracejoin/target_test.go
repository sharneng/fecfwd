package tracejoin

import "testing"

const ms = 1000 // µs

var sweepCfg = CtlConfig{BK: 20, Min: 0, Max: 20, MinPar: 2, Target: 0.001}

// The override sets the target where the estimate becomes m. Seeded alike, both follow the same
// estimate (it doesn't depend on the target); unseeded, each starts at its own target's table.
func TestTargetOverrideEstimateToM(t *testing.T) {
	strict, loose := NewCtl(sweepCfg), NewCtl(sweepCfg.WithTarget(0.02))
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
	strict, loose := NewCtl(sweepCfg), NewCtl(sweepCfg.WithTarget(0.02))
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

// A seeded replay with another target starts from the recorded controller's seed estimate.
func TestSeedTargetKeepsEstimate(t *testing.T) {
	rec, loose := NewCtl(sweepCfg), NewCtl(sweepCfg.WithTarget(0.02))
	rec.Seed(15)
	loose.Seed(15)
	if rec.Est() != loose.Est() || rec.Cur != 15 {
		t.Fatalf("estimates %v, %v; recorded m %d", rec.Est(), loose.Est(), rec.Cur)
	}
	if loose.Cur != loose.pick(loose.Est()) || loose.Cur >= 15 {
		t.Errorf("loose m %d, want pick %d below 15", loose.Cur, loose.pick(loose.Est()))
	}
	// Without an override, Seed is as before.
	same := NewCtl(sweepCfg.WithTarget(0.001))
	same.Seed(15)
	if same.Cur != 15 || same.Est() != rec.Est() {
		t.Errorf("same target: m %d est %v", same.Cur, same.Est())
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
	if fc[0] != 0 || fc[1] != 1 || fn[0] != 1 || fn[1] != 1 || fn[2] != 0 || Modeled(fn) != 0 {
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
	if Modeled([]float64{0.3, 1, 0, -1}) != 1 {
		t.Error("modeled")
	}
}

// RunCap's time at max is the time from each report to the next with m at max.
func TestCapRunTimeAtMax(t *testing.T) {
	r := synth(1, 4, 2, func(int, int) bool { return false })
	cfg := CtlConfig{BK: 4, Min: 0, Max: 2, MinPar: 0, Target: 0.001}
	// Heavy loss from the second report: m goes to max.
	r.ReportLog = []ReportRx{{At: 0}, {At: 100 * ms, E: 1000, L: 0}, {At: 200 * ms, E: 2000, L: 500}, {At: 400 * ms, E: 3000, L: 1000}}
	run := RunCap(r, nil, cfg, -1, 0, nil)
	if run.SpanUS != 400*ms || run.AtMaxUS != 200*ms {
		t.Errorf("span %d at max %d (samples %+v)", run.SpanUS, run.AtMaxUS, RunCtl(r, cfg, -1).Samples)
	}
}
