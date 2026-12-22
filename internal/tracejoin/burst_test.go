package tracejoin

import (
	"math"
	"math/rand"
	"testing"
	"time"
)

func TestParseEpisode(t *testing.T) {
	e, err := ParseEpisode("2026-12-15T20:29:04+08:00/20:30:05")
	if err != nil {
		t.Fatal(err)
	}
	from := time.Date(2026, 12, 15, 12, 29, 4, 0, time.UTC).UnixMicro()
	if e.From != from || e.To != from+61_000_000 {
		t.Errorf("got %+v", e)
	}
	e2, err := ParseEpisode("2026-12-15T20:29:04+08:00/2026-12-15T12:30:05Z")
	if err != nil || e2 != e {
		t.Errorf("RFC 3339 TO: %+v %v", e2, err)
	}
	m := e.Minutes()
	if m.From != from-4_000_000 || m.To != from+116_000_000 {
		t.Errorf("minutes %+v", m)
	}
	for _, bad := range []string{"2026-12-15T20:29:04+08:00", "x/20:30:05", "2026-12-15T20:29:04+08:00/20:29:00", "2026-12-15T20:29:04+08:00/25:00"} {
		if _, err := ParseEpisode(bad); err == nil {
			t.Errorf("%q: no error", bad)
		}
	}
}

// synth builds a joined result of full blocks (k data, m parity each), one packet every 100 µs,
// with outcomes from lost(block, index), and a block-close record after each block's last packet.
func synth(blocks, k, m int, lost func(b, i int) bool) *Result {
	r := &Result{}
	t := int64(1_000_000_000_000)
	for b := 0; b < blocks; b++ {
		for i := 0; i < k+m; i++ {
			p := Packet{Seq: uint32(b), Idx: byte(i), Parity: i >= k, Len: 1000, Wire: 1028, TX: t, Outcome: Delivered, Judged: i < k}
			if lost(b, i) {
				p.Outcome = Lost
			}
			r.Packets = append(r.Packets, p)
			t += 100
		}
		r.CloseLog = append(r.CloseLog, BlockClose{At: t - 100 + 50, Seq: uint32(b), K: byte(k), M: byte(m)})
	}
	return r
}

func TestBlocksAndPFail(t *testing.T) {
	// Block 0: two data and parity 0 lost: repaired. Block 1: 3 data and the first 2 parity
	// lost: failed (k 4, 5 shards in time of the needed 4 is ok, so lose more). Block 2: clean.
	lostSet := map[[2]int]bool{
		{0, 0}: true, {0, 1}: true, {0, 4}: true,
		{1, 0}: true, {1, 1}: true, {1, 2}: true, {1, 4}: true, {1, 5}: true,
	}
	r := synth(3, 4, 3, func(b, i int) bool { return lostSet[[2]int{b, i}] })
	bs, ovh := Blocks(r)
	if len(bs) != 3 || ovh != 28 {
		t.Fatalf("%d blocks, overhead %v", len(bs), ovh)
	}
	b0, b1, b2 := &bs[0], &bs[1], &bs[2]
	if b0.K != 4 || b0.M != 3 || b0.DataIn != 2 || b0.ParIn != (Shards{0b110}) || b0.ParWire != 1028 || b0.Failed() {
		t.Errorf("block 0 %+v", *b0)
	}
	if b1.Got(3) != 2 || !b1.Failed() || b1.Unrec() != 3 {
		t.Errorf("block 1 %+v", *b1)
	}
	// Fewer parity: block 0 keeps parity 0 and 1; only parity 1 arrived: 3 of 4, fails.
	if b0.Got(2) != 3 || b0.Got(3) != 4 {
		t.Errorf("block 0 got %d with 2, %d with 3", b0.Got(2), b0.Got(3))
	}
	lm := NewLossModel(r, nil)
	for _, mp := range Mappings {
		if p, _ := lm.PFail(b0, 3, mp); p != 0 {
			t.Errorf("%v: repaired block fails with recorded parity: %v", mp, p)
		}
		if p, _ := lm.PFail(b0, 2, mp); p != 1 {
			t.Errorf("%v: block 0 with 2 parity: %v", mp, p)
		}
		if p, _ := lm.PFail(b2, 0, mp); p != 0 {
			t.Errorf("%v: clean block fails: %v", mp, p)
		}
		if p, _ := lm.PFail(b1, 3, mp); p != 1 {
			t.Errorf("%v: failed block, recorded parity: %v", mp, p)
		}
	}
	// Too few transitions for any fit: the added shards fall back to lost.
	if p, fb := lm.PFail(b1, 6, Chain60); p != 1 || !fb {
		t.Errorf("fallback: %v %v", p, fb)
	}
}

func TestPFailAddedShards(t *testing.T) {
	// iid loss at 30 %, many blocks: the chain fits close to 0.3 both ways, and adding parity to
	// a block that's short by one shard gives about the chance one of the added arrives.
	rng := rand.New(rand.NewSource(1))
	r := synth(4000, 10, 2, func(b, i int) bool { return rng.Float64() < 0.3 })
	bs, _ := Blocks(r)
	lm := NewLossModel(r, nil)
	f := lm.Fit()
	if math.Abs(f.AfterLost-0.3) > 0.02 || math.Abs(f.AfterOK-0.3) > 0.02 {
		t.Fatalf("fit %+v", f)
	}
	n := 0
	for i := range bs {
		b := &bs[i]
		if b.DataGot >= b.K || b.Got(b.M) != b.K-1 {
			continue
		}
		n++
		for _, mp := range Mappings {
			p1, fb := lm.PFail(b, b.M+1, mp)
			p3, _ := lm.PFail(b, b.M+3, mp)
			if fb || p1 < 0.2 || p1 > 0.4 || math.Abs(p3-0.027) > 0.02 || p3 >= p1 {
				t.Fatalf("%v block %d: one added %v, three %v (fallback %v)", mp, i, p1, p3, fb)
			}
		}
	}
	if n == 0 {
		t.Fatal("no block short by one")
	}
	// Pessimistic takes the higher of each state's fits: an episode of heavy loss raises it
	// for blocks inside, and chain-episode uses the episode's fit there.
	var heavy Episode
	r2 := synth(4000, 10, 2, func(b, i int) bool {
		if b >= 2000 && b < 2400 {
			return rng.Float64() < 0.6
		}
		return rng.Float64() < 0.1
	})
	heavy = Episode{r2.Packets[2000*12].TX, r2.Packets[2400*12].TX}
	bs2, _ := Blocks(r2)
	lm2 := NewLossModel(r2, []Episode{heavy})
	if ef := lm2.EpisodeFit(0); math.Abs(ef.AfterOK-0.6) > 0.05 {
		t.Fatalf("episode fit %+v", ef)
	}
	b := &bs2[2200]
	b.DataGot, b.DataIn, b.ParIn = 9, 9, Shards{}
	pc, _ := lm2.PFail(b, b.M+1, Chain60)
	pe, _ := lm2.PFail(b, b.M+1, ChainEpisode)
	pp, _ := lm2.PFail(b, b.M+1, Pessimistic)
	if !(pe > pc) || pp < pe-1e-9 {
		t.Errorf("in the episode: chain-60s %v, chain-episode %v, pessimistic %v", pc, pe, pp)
	}
}

func TestBinsOnsetRates(t *testing.T) {
	// 1000 packets a second for 120 s; loss 10 % until 90 s, then 50 %.
	r := &Result{}
	t0 := int64(1_000_000_000_000)
	for i := 0; i < 120_000; i++ {
		p := Packet{TX: t0 + int64(i)*1000, Wire: 1250, Outcome: Delivered}
		if (i < 90_000 && i%10 == 0) || (i >= 90_000 && i%2 == 0) {
			p.Outcome = Lost
		}
		r.Packets = append(r.Packets, p)
	}
	b := mustLossBins(t, r)
	if l, n := b.Loss(t0, t0+60_000_000); n != 60_000 || math.Abs(l-0.1) > 1e-9 {
		t.Errorf("loss %v over %d", l, n)
	}
	o := OnsetRule{Rise: 0.1, Ratio: 1.5, Base: 60_000_000, Pkts: 10}
	if on := b.Onset(Episode{t0 + 95_000_000, t0 + 110_000_000}, 30_000_000, o); on != t0+90_000_000 {
		t.Errorf("onset %v s", float64(on-t0)/1e6)
	}
	if on := b.Onset(Episode{t0 + 60_000_000, t0 + 80_000_000}, 0, o); on != 0 {
		t.Errorf("onset in flat loss at %v s", float64(on-t0)/1e6)
	}
	from, n, err := BinsFor(t0, t0+120_000_000, 1)
	if err != nil {
		t.Fatal(err)
	}
	w := WireBins(r, from, n)
	for _, win := range []int{1, 10, 100} {
		rs := Rates(w, win, 9e6, 11e6)
		if math.Abs(rs.Max-10e6) > 1 || math.Abs(rs.P999-10e6) > 1 || rs.Above[0] == 0 || rs.Above[1] != 0 {
			t.Errorf("window %d: %+v", win, rs)
		}
	}
}

func TestForcedAndBestCase(t *testing.T) {
	rng := rand.New(rand.NewSource(2))
	r := synth(2000, 20, 4, func(b, i int) bool { return rng.Float64() < 0.25 })
	bs, _ := Blocks(r)
	ep := Episode{r.Packets[0].TX, r.Packets[len(r.Packets)-1].TX + 1000}
	lm := NewLossModel(r, []Episode{ep})
	bins := mustLossBins(t, r)
	bu := Forced(bs, []Episode{ep}, []int{4, 8, 20}, bins, 20, lm)
	var rec, f4, f8, f20 float64
	var blocks int
	for _, b := range bu {
		blocks += b.Rec.Blocks
		rec += b.Rec.Failed
		f4 += b.Cand[0][Pessimistic].Failed
		f8 += b.Cand[1][Pessimistic].Failed
		f20 += b.Cand[2][Pessimistic].Failed
	}
	if blocks != 2000 || rec == 0 || math.Abs(f4-rec) > 1e-9 || !(f8 < rec) || !(f20 < f8) || f20 > 1 {
		t.Errorf("blocks %d recorded %v, m 4 %v, 8 %v, 20 %v", blocks, rec, f4, f8, f20)
	}
	cfg := CtlConfig{BK: 20, Min: 0, Max: 20, MinPar: 2}
	tm := Timing{Ep: ep, Eligible: ep.From}
	rc, best := BestCase(bs, tm, cfg, lm)
	if rc.Failed != rec || !(best[Pessimistic].Unrec < rc.Unrec) || best[Pessimistic].AddedBytes != int64(2000*16*bs[0].ParLen) {
		t.Errorf("best case: recorded %+v, pessimistic %+v", rc, best[Pessimistic])
	}
}

func TestShardsPast64(t *testing.T) {
	// A 20:65 block: 19 data in time and only its 65th parity shard (ordinal 64).
	r := synth(1, 20, 65, func(b, i int) bool { return i == 3 || i >= 20 && i != 20+64 })
	bs, _ := Blocks(r)
	b := &bs[0]
	if b.Got(65) != 20 || b.Got(64) != 19 || b.Failed() {
		t.Errorf("got %d with 65, %d with 64, failed %v", b.Got(65), b.Got(64), b.Failed())
	}
	var s Shards
	for _, j := range []int{0, 63, 64, 127, 200, 255} {
		s.Set(j)
	}
	for m, want := range map[int]int{0: 0, 1: 1, 64: 2, 65: 3, 128: 4, 201: 5, 256: 6} {
		if got := s.Count(m); got != want {
			t.Errorf("Count(%d) = %d, want %d", m, got, want)
		}
	}
}

func TestValidParity(t *testing.T) {
	for _, c := range []struct {
		bk, min, m int
		ok         bool
	}{{20, 0, 20, true}, {20, 0, 235, true}, {20, 0, 236, false}, {100, 0, 200, false}, {20, 5, 4, false}, {20, 0, 0, false}} {
		if err := ValidParity(c.bk, c.min, c.m); (err == nil) != c.ok {
			t.Errorf("%+v: %v", c, err)
		}
	}
}

func TestValidated(t *testing.T) {
	good := CtlCheck{Sync: 1, Reports: 1000, ReportsMatch: 1000, Closes: 1000, CloseM: 1000}
	if !good.Validated(0.995) {
		t.Error("a run with no recorded changes and no bounds should validate")
	}
	c := good
	c.BoundN, c.BoundMatch = 1000, 0
	if c.Validated(0.995) {
		t.Error("validated with none of 1000 bounds matching")
	}
	c = good
	c.Changes, c.ChangesMatch = 1, 0
	if c.Validated(0.995) {
		t.Error("validated with the recorded change mismatched")
	}
	c = good
	c.BoundN, c.BoundMatch, c.Changes, c.ChangesMatch = 1000, 996, 200, 200
	if !c.Validated(0.995) {
		t.Error("not validated at 99.6 % of bounds")
	}
}

func TestCapComparesCommonBlocks(t *testing.T) {
	// Block 1 failed as recorded. A candidate that regroups it must not count as recovering it:
	// it is dropped from the control too.
	r := synth(3, 4, 2, func(b, i int) bool { return b == 1 && i < 3 })
	bs, _ := Blocks(r)
	lm := NewLossModel(r, nil)
	ctl := CapRun{MC: []int{2, 2, 2}}
	cand := CapRun{MC: []int{4, Regrouped, 4}}
	keep := Common(len(bs), &ctl, &cand)
	if keep[1] || !keep[0] || !keep[2] {
		t.Fatalf("keep %v", keep)
	}
	ct := TallyCap(bs, &ctl, keep, nil, lm, 0, 0)
	nt := TallyCap(bs, &cand, keep, nil, lm, 0, 0)
	for _, mp := range Mappings {
		if ct.Out[mp].Unrec != 0 || nt.Out[mp].Unrec != 0 || ct.Out[mp].Blocks != 2 || nt.Out[mp].Data != ct.Out[mp].Data {
			t.Errorf("%v: control %+v, candidate %+v", mp, ct.Out[mp], nt.Out[mp])
		}
	}
	// Not dropped, the control would have counted block 1's 3 unrecovered.
	all := []bool{true, true, true}
	if c := TallyCap(bs, &ctl, all, nil, lm, 0, 0); c.Out[Pessimistic].Unrec != 3 {
		t.Errorf("control over all blocks: %+v", c.Out[Pessimistic])
	}
	wf, nb, err := BinsFor(r.Packets[0].TX, r.Packets[len(r.Packets)-1].TX+1000, 1)
	if err != nil {
		t.Fatal(err)
	}
	nt = TallyCap(bs, &cand, keep, nil, lm, wf, nb)
	var w int64
	for _, v := range nt.Wire {
		w += v.Bytes
	}
	if w != 2*2*1028 || nt.Out[0].AddedWire != w {
		t.Errorf("wire added %d, tallied %d", w, nt.Out[0].AddedWire)
	}
}

func TestNewlyAbove(t *testing.T) {
	// 100 ms windows of 10 bins: one window just above 500M, recorded and candidate in different places.
	over := int64(500e6/8*0.1/10) + 1000 // bytes per 10 ms bin, a window just above 500M
	rec := make([]int64, 40)
	for j := 0; j < 10; j++ {
		rec[j] = over // window 0 over
	}
	cand := make([]int64, 40)
	for j := 20; j < 30; j++ {
		cand[j] = over // window 2 over instead: the count stays at one
	}
	if a, b := Rates(rec, 10, 500e6).Above[0], Rates(cand, 10, 500e6).Above[0]; a != 1 || b != 1 {
		t.Fatalf("counts %d %d", a, b)
	}
	if n := NewlyAbove(rec, cand, 10, 500e6); n != 1 {
		t.Errorf("newly above %d, want 1", n)
	}
	if n := NewlyAbove(rec, rec, 10, 500e6); n != 0 {
		t.Errorf("recorded against itself: %d", n)
	}
}

func TestEligibleStopsAtEpisodeEnd(t *testing.T) {
	// 1000 packets a second, loss 10 % then 50 % from 60 s; the episode is 60–70 s. The only
	// eligible sample comes at exactly 70 s: none during the episode.
	r := &Result{}
	t0 := int64(1_000_000_000_000)
	for i := 0; i < 80_000; i++ {
		p := Packet{TX: t0 + int64(i)*1000, Outcome: Delivered}
		if (i < 60_000 && i%10 == 0) || (i >= 60_000 && i%2 == 0) {
			p.Outcome = Lost
		}
		r.Packets = append(r.Packets, p)
	}
	bins := mustLossBins(t, r)
	ep := Episode{t0 + 60_000_000, t0 + 70_000_000}
	o := OnsetRule{Rise: 0.1, Ratio: 1.5, Base: 60_000_000, Pkts: 10}
	run := &CtlRun{Cfg: CtlConfig{BK: 20, Max: 20}, Samples: []Sample{
		{At: t0 + 65_000_000, Sample: true, De: 50, P: 0.5, EstBefore: 0.1},
		{At: ep.To, Sample: true, De: 500, P: 0.5, EstBefore: 0.1},
	}}
	tm := EpisodeTiming(nil, run, bins, ep, 0, o, 100)
	if tm.Onset != ep.From || tm.Eligible != 0 || tm.FirstSample != t0+65_000_000 {
		t.Errorf("onset %d, eligible %d, first %d", tm.Onset-t0, tm.Eligible, tm.FirstSample-t0)
	}
	run.Samples[1].At = ep.To - 1
	run.cur = []uint8{10, 10}
	if tm := EpisodeTiming(nil, run, bins, ep, 0, o, 100); tm.Eligible != ep.To-1 {
		t.Errorf("eligible %d just before the end", tm.Eligible)
	}
}

func TestRecordedUnrecIsTheTrace(t *testing.T) {
	// Block 1 failed as recorded with 2 parity (3 data lost). A replayed control that gives it 3
	// parity, the third modeled, must not change what the trace recorded.
	r := synth(3, 4, 2, func(b, i int) bool { return b == 1 && i < 3 })
	bs, _ := Blocks(r)
	lm := NewLossModel(r, nil)
	ctl := CapRun{MC: []int{2, 3, 2}}
	keep := []bool{true, true, true}
	recU, data := RecordedUnrec(bs, keep)
	ct := TallyCap(bs, &ctl, keep, nil, lm, 0, 0)
	if recU != 3 || data != 12 {
		t.Errorf("recorded %d of %d", recU, data)
	}
	if ct.Out[Pessimistic].Unrec != 3 || ct.Out[Pessimistic].AddedBytes == 0 {
		t.Fatalf("control %+v", ct.Out[Pessimistic])
	}
	// With the block's added shard modeled as delivered, the control differs from the trace.
	ctl.MC[1] = 4
	ok := *lm
	ok.all = chainCount{lN: 1000, dN: 1000}
	ct = TallyCap(bs, &ctl, keep, nil, &ok, 0, 0)
	if ct.Out[Chain60].Unrec == float64(recU) {
		t.Errorf("replayed control %v equals recorded %d", ct.Out[Chain60].Unrec, recU)
	}
	if u, _ := RecordedUnrec(bs, []bool{true, false, true}); u != 0 {
		t.Errorf("recorded with the failed block excluded: %d", u)
	}
}
