package tracejoin

import (
	"math"
	"testing"
)

// blk appends one judged block to ps: outcomes of its data packets, then of its parity
// ('.' delivered, 'L' late, 'S' late and stale, 'u' unknown, anything else lost). Its
// packets are all sent at the time len(ps) µs.
func blk(ps []Packet, seq uint32, data, par string) []Packet {
	return blkAt(ps, seq, data, par, int64(len(ps)), 0)
}

// blkAt is blk with the data sent at tx and the parity at tx + gap.
func blkAt(ps []Packet, seq uint32, data, par string, tx, gap int64) []Packet {
	out := func(c byte) Outcome {
		switch c {
		case '.':
			return Delivered
		case 'L':
			return Late
		case 'u':
			return Unknown
		case 'S':
			return Late // stale: see below
		}
		return Lost
	}
	for i := 0; i < len(data); i++ {
		ps = append(ps, Packet{Seq: seq, Idx: byte(i), Len: 100, TX: tx, Outcome: out(data[i]), Stale: data[i] == 'S', Judged: true})
	}
	for i := 0; i < len(par); i++ {
		ps = append(ps, Packet{Seq: seq, Idx: byte(len(data) + i), Parity: true, Len: 120, TX: tx + gap, Outcome: out(par[i])})
	}
	return ps
}

func TestFloorReplay(t *testing.T) {
	full := "...................." // 20 data, delivered
	for _, tc := range []struct {
		name               string
		build              func() []Packet
		n, mmax            int
		model              Model
		lost, unrec, saved float64
		raised             int
		added              int64
	}{
		{"singleton lost with its parity, next delivered: both-lost saves it", func() []Packet {
			return blk(blk(nil, 1, "x", "x"), 2, full, ".")
		}, 2, 20, BothLost, 0, 0, 1, 1, 120},
		{"same, either-lost: still lost", func() []Packet {
			return blk(blk(nil, 1, "x", "x"), 2, full, ".")
		}, 2, 20, EitherLost, 1, 1, 0, 1, 120},
		{"same, N 0: the recording", func() []Packet {
			return blk(blk(nil, 1, "x", "x"), 2, full, ".")
		}, 0, 20, BothLost, 1, 1, 0, 0, 0},
		{"next packet lost too: both models lose it", func() []Packet {
			return blk(blk(nil, 1, "x", "x"), 2, "x"+full[1:], ".")
		}, 2, 20, BothLost, 1, 1, 0, 1, 120},
		{"last packet delivered, next lost: both-lost saves, a late data packet doesn't count toward repair", func() []Packet {
			return blk(blk(nil, 1, "Lx.", "."), 2, "x"+full[1:], ".")
		}, 3, 20, BothLost, 0, 0, 1, 1, 240}, // block 1: 2 of 3 in time, 2 added → saved; block 2: 20 of 20
		{"N 0: a late data packet was forwarded, so only the lost one is unrecovered", func() []Packet {
			return blk(nil, 1, "Lx.", "x")
		}, 0, 20, BothLost, 1, 1, 0, 0, 0},
		{"N 0: a stale data packet was not forwarded", func() []Packet {
			return blk(nil, 1, "Sx.", "x")
		}, 0, 20, BothLost, 1, 2, 0, 0, 0},
		{"next unknown: prev alone decides", func() []Packet {
			return blk(blk(nil, 1, "x", "."), 2, "u", "")
		}, 2, 20, EitherLost, 0, 0, 0, 1, 120},
		{"capped by mmax", func() []Packet {
			return blk(nil, 1, "x", "x")
		}, 2, 1, BothLost, 1, 1, 0, 0, 0},
		{"m 0 (target 0): no floor", func() []Packet {
			return blk(blk(nil, 1, "x", ""), 2, full, "")
		}, 2, 20, BothLost, 1, 1, 0, 0, 0},
		{"full blocks are never raised", func() []Packet {
			return blk(blk(nil, 1, "xx"+full[2:], "x"), 2, full, ".")
		}, 3, 20, BothLost, 1, 2, 0, 0, 0},
	} {
		ps := tc.build()
		// The block judged unknown is not judged.
		for i := range ps {
			if ps[i].Outcome == Unknown {
				for j := range ps {
					if ps[j].Seq == ps[i].Seq {
						ps[j].Judged = false
					}
				}
			}
		}
		f := Floor(&Result{Packets: ps}, Setting{BK: 20, Max: tc.mmax, N: tc.n}, tc.model)
		if f.BlocksLost != tc.lost || f.Unrecovered != tc.unrec || f.Saved != tc.saved || f.Raised != tc.raised || f.AddedBytes != tc.added {
			t.Errorf("%s: lost %v unrecovered %v saved %v raised %d added %d, want %v %v %v %d %d", tc.name,
				f.BlocksLost, f.Unrecovered, f.Saved, f.Raised, f.AddedBytes, tc.lost, tc.unrec, tc.saved, tc.raised, tc.added)
		}
	}
}

// The chain model: hand-computed probabilities, and a fit measured from the trace.
func TestFloorChain(t *testing.T) {
	f := ChainFit{AfterLost: 0.5, AfterOK: 0.1}
	near := func(a, b float64) bool { return a-b < 1e-12 && b-a < 1e-12 }
	// After a loss, 1 of 1: 0.5. 2 of 2: 0.5*0.9. At least 1 of 2: 1 - 0.5*0.5.
	for _, c := range []struct {
		add, need int
		prev      bool
		want      float64
	}{{1, 1, true, 0.5}, {2, 2, true, 0.45}, {2, 1, true, 0.75}, {1, 1, false, 0.9}, {3, 0, true, 1}, {1, 2, false, 0}} {
		if got := f.pDeliver(c.add, c.need, c.prev); !near(got, c.want) {
			t.Errorf("%+v: %v", c, got)
		}
	}
	// A quarter of the blocks are lost singletons (data and parity), the rest delivered, all
	// back to back: half the transitions out of a loss are losses, so each added packet gets
	// through with 0.5.
	var ps []Packet
	for b := uint32(0); b < 1200; b++ {
		if b%4 == 1 {
			ps = blk(ps, b, "x", "x")
		} else {
			ps = blk(ps, b, ".", ".")
		}
	}
	r := &Result{Packets: ps}
	got := Floor(r, Setting{BK: 20, Max: 20, N: 2}, Chain)
	if !near(got.Fit.AfterLost, 0.5) || !near(got.BlocksLost, 150) || !near(got.Saved, 150) || !near(got.Unrecovered, 150) || got.Fallback != 0 {
		t.Errorf("chain: %+v", got)
	}
	if n0 := Floor(r, Setting{BK: 20, Max: 20}, Chain); n0.BlocksLost != 300 || n0.Saved != 0 {
		t.Errorf("chain N 0: %+v", n0)
	}
}

// A state the trace has no transitions out of has no estimate: not zero loss (review of #19).
// A failed singleton whose data and parity went out 4 ms apart leaves no lost-state transition.
func TestFloorChainMissingState(t *testing.T) {
	near := func(a, b float64) bool { return a-b < 1e-12 && b-a < 1e-12 }
	// Minute 0: 1,000 delivered back-to-back blocks, then the failed singleton.
	var ps []Packet
	for b := uint32(0); b < 1000; b++ {
		ps = blk(ps, b, ".", ".")
	}
	ps = blkAt(ps, 1000, "x", "x", 50_000, 4000)
	ps = blkAt(ps, 1001, ".", ".", 60_000, 0)
	// Nowhere else: no estimate for the lost state, so the added packet counts as lost.
	f := Floor(&Result{Packets: ps}, Setting{BK: 20, Max: 20, N: 2}, Chain)
	if f.Fit.LostN != 0 || f.Fallback != 1 || f.BlocksLost != 1 || f.Saved != 0 {
		t.Errorf("session without lost-state transitions: %+v", f)
	}
	// Minute 1 has lost-state transitions (a quarter of its blocks lost, back to back): minute 0
	// borrows the session's estimate, 0.5.
	for b := uint32(2000); b < 3200; b++ {
		tx := int64(60_000_000 + b)
		if b%4 == 1 {
			ps = blkAt(ps, b, "x", "x", tx, 0)
		} else {
			ps = blkAt(ps, b, ".", ".", tx, 0)
		}
	}
	f = Floor(&Result{Packets: ps}, Setting{BK: 20, Max: 20, N: 2}, Chain)
	// 301 failed singletons: minute 1's 300 at 0.5 each, and minute 0's at the session's 0.5.
	if f.Fallback != 0 || !near(f.Saved, 150.5) || !near(f.BlocksLost, 150.5) {
		t.Errorf("window without lost-state transitions: %+v", f)
	}
}

// A minimum target raises every block to ⌈Min·k/bk⌉, blocks without parity included; the
// floor then applies to every short block.
func TestFloorMinTarget(t *testing.T) {
	full := "...................."
	// Block 1: a singleton recorded with m 0 (target 0), lost. Block 2: full, m 0, two data lost.
	// Block 3: full, m 3. Block 4: 11 data, m 1 recorded (lost 2: unrecovered).
	ps := blk(nil, 1, "x", "")
	ps = blk(ps, 2, "xx"+full[2:], "")
	ps = blk(ps, 3, full, "...")
	ps = blk(ps, 4, "xx"+full[:9], ".")
	ps = blk(ps, 5, full, "...")
	r := &Result{Packets: ps}
	for _, c := range []struct {
		min, n      int
		raised      int
		added       int64 // parity is 120 bytes where recorded, else data (100) + 2
		lost, saved float64
	}{
		{0, 0, 0, 0, 3, 0},
		{2, 0, 3, 102 + 2*102 + 120, 1, 2},   // 1: +1 (lost after a loss); 2: +2, saved; 4: ⌈22/20⌉ = 2, +1, saved
		{2, 2, 3, 2*102 + 2*102 + 120, 1, 2}, // 1: +2, both lost after the loss
		{0, 2, 1, 120, 2, 1},                 // only block 4 has a target: +1
	} {
		f := Floor(r, Setting{BK: 20, Max: 20, Min: c.min, N: c.n}, BothLost)
		if f.Raised != c.raised || f.AddedBytes != c.added || f.BlocksLost != c.lost || f.Saved != c.saved {
			t.Errorf("min %d N %d: raised %d added %d lost %v saved %v, want %d %d %v %v", c.min, c.n,
				f.Raised, f.AddedBytes, f.BlocksLost, f.Saved, c.raised, c.added, c.lost, c.saved)
		}
	}
}

// Under -min, runs of zero-target blocks (one data packet each) are re-formed the encoder's
// way: up to bk packets, closed by the timeout (review of #19).
func TestFloorMinReforms(t *testing.T) {
	singles := func(gap int64, lost map[int]bool) []Packet {
		var ps []Packet
		for i := 0; i < 20; i++ {
			o := "."
			if lost[i] {
				o = "x"
			}
			ps = blkAt(ps, uint32(i), o, "", int64(i)*gap, 0)
		}
		return blkAt(ps, 20, "....................", "..", 20*gap+5000, 0) // what follows: full, at target 2 already
	}
	for _, c := range []struct {
		name          string
		gap           int64
		lost          map[int]bool
		n             int
		blocks, added int64 // replayed blocks (with the trailing one), parity bytes added
		failed, saved float64
	}{
		{"back to back: one block of 20, 2 parity", 1, nil, 0, 2, 2 * 102, 0, 0},
		{"same with the floor: full, still 2", 1, nil, 2, 2, 2 * 102, 0, 0},
		{"1 ms apart: 5 blocks of 4, 1 parity each", 1000, nil, 0, 6, 5 * 102, 0, 0},
		{"same with floor 2: 2 each", 1000, nil, 2, 6, 10 * 102, 0, 0},
		{"two lost of 20, 2 parity: recovered", 1, map[int]bool{3: true, 9: true}, 0, 2, 2 * 102, 0, 2},
		{"three lost of 20, 2 parity: one failed block of 3", 1, map[int]bool{3: true, 9: true, 12: true}, 0, 2, 2 * 102, 1, 2},
	} {
		f := Floor(&Result{Packets: singles(c.gap, c.lost)}, Setting{BK: 20, Max: 20, Min: 2, N: c.n}, BothLost)
		if int64(f.Blocks) != c.blocks || f.AddedBytes != c.added || f.BlocksLost != c.failed || f.Saved != c.saved {
			t.Errorf("%s: blocks %d added %d failed %v saved %v, want %d %d %v %v", c.name, f.Blocks, f.AddedBytes,
				f.BlocksLost, f.Saved, c.blocks, c.added, c.failed, c.saved)
		}
	}
}

func TestParseFEC(t *testing.T) {
	for in, want := range map[string][2]int{"20:1": {20, 1}, "20:0:20": {20, 20}, "10:2:6": {10, 6}} {
		bk, mm, err := ParseFEC(in)
		if err != nil || bk != want[0] || mm != want[1] {
			t.Errorf("%s: %d %d %v", in, bk, mm, err)
		}
	}
	for _, in := range []string{"", "20", "a:1", "1:2:3:4"} {
		if _, _, err := ParseFEC(in); err == nil {
			t.Errorf("%q accepted", in)
		}
	}
}

// -shorteps replay (issue #31): only blocks closed with a valid, fresh estimate get the bound.
func TestFloorShortEps(t *testing.T) {
	const ms = 1000 // µs
	full := "...................."
	var ps []Packet
	ps = blkAt(ps, 1, "x", "xx", 40*ms, 0)   // closes before the first loss sample
	ps = blkAt(ps, 2, "x", "xx", 190*ms, 0)  // fresh estimate: raised to mε(1) = 3
	ps = blkAt(ps, 3, ".", "..", 2400*ms, 0) // more than ReportsLost after the last report
	ps = blkAt(ps, 4, full, ".", 2500*ms, 0) // full: never raised
	r := &Result{Packets: ps, Closes: map[uint32]int64{1: 50 * ms, 2: 200 * ms, 3: 2400 * ms, 4: 2500 * ms}}
	r.ReportLog = []ReportRx{{At: 0, E: 1000, L: 0}, {At: 100 * ms, E: 2000, L: 170}}
	s := Setting{BK: 20, Max: 20, N: 2, Eps: 0.001, Est0: 0.17}
	f := Floor(r, s, BothLost)
	if f.Raised != 1 || f.ByK[1].Raised != 1 || f.AddedBytes != 120 {
		t.Fatalf("raised %d (k=1: %d), added %d bytes; want block 2 alone, +1 parity", f.Raised, f.ByK[1].Raised, f.AddedBytes)
	}
	if f.ByK[1].Blocks != 3 || f.ByK[1].Estimated != 1 || f.ByK[20].Blocks != 1 || f.ByK[20].Estimated != 0 {
		t.Fatalf("by k: %+v / %+v", f.ByK[1], f.ByK[20])
	}
	// Block 2's added packet sits between a lost parity packet and a delivered one: both-lost
	// keeps it, so the block is saved. Block 1 stays lost.
	if f.BlocksLost != 1 || f.Saved != 1 {
		t.Fatalf("lost %v saved %v, want 1 and 1", f.BlocksLost, f.Saved)
	}
	// Expected failure at the estimate (0.17) with 1+3: p⁴.
	if want := 0.17 * 0.17 * 0.17 * 0.17; math.Abs(f.ByK[1].ExpFailed-want) > 1e-12 {
		t.Fatalf("expected failed %g, want %g", f.ByK[1].ExpFailed, want)
	}
	// Eps 0 is the floor alone.
	s.Eps = 0
	if f := Floor(r, s, BothLost); f.Raised != 0 {
		t.Fatalf("eps 0: raised %d", f.Raised)
	}
	// The sum of two replays sums by k.
	if g := f.Add(f); g.ByK[1].Blocks != 6 || g.ByK[20].Blocks != 2 {
		t.Fatalf("Add by k: %+v", g.ByK[1])
	}
}

func TestStartEstimate(t *testing.T) {
	if e, err := StartEstimate("20:0:20", "0.1"); err != nil || e < 0.1 || e > 0.3 {
		t.Fatalf("20:0:20 at 0.1%%: %v %v", e, err)
	}
	if e, err := StartEstimate("20:5", "0.1"); err != nil || e != 0 {
		t.Fatalf("fixed: %v %v", e, err)
	}
}

// Under Min, a re-formed block closes where the encoder would close it: at the timeout after
// its first packet (short), not at its last data send or the recorded zero-target close. The
// -eps bound reads the estimate there (PR #32 review).
func TestFloorShortEpsReformedClose(t *testing.T) {
	const ms = 1000
	reports := []ReportRx{{At: 0, E: 1000, L: 0}, {At: 3 * ms, E: 2000, L: 170}} // valid from 3 ms
	s := Setting{BK: 20, Max: 20, Min: 2, N: 2, Eps: 0.001, Est0: 0.17, Timeout: 4 * ms}

	// Two zero-target singletons at 1 and 2 ms, re-formed into one block of 2 closing at 5 ms.
	var ps []Packet
	ps = blkAt(ps, 1, ".", "", 1*ms, 0)
	ps = blkAt(ps, 2, ".", "", 2*ms, 0)
	r := &Result{Packets: ps, ReportLog: reports, Closes: map[uint32]int64{1: 1 * ms, 2: 2 * ms}}
	f := Floor(r, s, BothLost)
	if f.Blocks != 1 || f.ByK[2].Estimated != 1 || f.ByK[2].Raised != 1 {
		t.Fatalf("pair: blocks %d, k=2 %+v; want one block of 2 closed at 5 ms with the estimate", f.Blocks, f.ByK[2])
	}
	// mε(2) at 17% for 0.1% is 4, above the floor's 2: 4 parity of 102 bytes added.
	if f.AddedBytes != 4*102 {
		t.Fatalf("pair: added %d bytes, want %d", f.AddedBytes, 4*102)
	}

	// A lone zero-target singleton at 2 ms: re-formed as a short block of 1, closing at 6 ms.
	r = &Result{Packets: blkAt(nil, 1, ".", "", 2*ms, 0), ReportLog: reports, Closes: map[uint32]int64{1: 2 * ms}}
	if f := Floor(r, s, BothLost); f.ByK[1].Estimated != 1 {
		t.Fatalf("singleton: %+v, want closed at its timeout with the estimate", f.ByK[1])
	}

	// A re-formed block that fills to bk closes at its 20th packet, before the report.
	ps = nil
	for i := 0; i < 20; i++ {
		ps = blkAt(ps, uint32(i), ".", "", 100+int64(i), 0)
	}
	r = &Result{Packets: ps, ReportLog: reports}
	if f := Floor(r, s, BothLost); f.Blocks != 1 || f.ByK[20].Blocks != 1 || f.ByK[20].Estimated != 0 {
		t.Fatalf("full: blocks %d, k=20 %+v; want closed at its last packet, before any estimate", f.Blocks, f.ByK[20])
	}
}

// The model's expectation and the replayed losses it is compared with cover the same blocks:
// those with an estimate (PR #32 review).
func TestFloorShortEpsCohort(t *testing.T) {
	const ms = 1000
	var ps []Packet
	ps = blkAt(ps, 1, "x", "xx", 40*ms, 0)  // before the estimate: lost, outside the cohort
	ps = blkAt(ps, 2, ".", "..", 190*ms, 0) // with it: delivered
	r := &Result{Packets: ps, Closes: map[uint32]int64{1: 50 * ms, 2: 200 * ms},
		ReportLog: []ReportRx{{At: 0, E: 1000}, {At: 100 * ms, E: 2000, L: 170}}}
	k := Floor(r, Setting{BK: 20, Max: 20, N: 2, Est0: 0.17}, BothLost).ByK[1]
	if k.Blocks != 2 || k.Data != 2 || k.BlocksLost != 1 || k.Estimated != 1 || k.EstData != 1 || k.EstBlocksLost != 0 || k.EstUnrec != 0 {
		t.Fatalf("%+v", k)
	}
	// 1 data + 2 parity at 17%: the model expects p³ for the one estimated block.
	if want := 0.17 * 0.17 * 0.17; math.Abs(k.ExpFailed-want) > 1e-12 || math.Abs(k.ExpUnrec-want) > 1e-12 {
		t.Fatalf("exp %v %v, want %v", k.ExpFailed, k.ExpUnrec, want)
	}
}
