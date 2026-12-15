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
	if b0.K != 4 || b0.M != 3 || b0.DataIn != 2 || b0.ParIn != 0b110 || b0.ParWire != 1028 || b0.Failed() {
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
	b.DataGot, b.DataIn, b.ParIn = 9, 9, 0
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
	b := LossBins(r)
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
	from, n := BinsFor(t0, t0+120_000_000)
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
	bins := LossBins(r)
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
