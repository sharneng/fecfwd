package tracejoin

import "testing"

// blk appends one judged block to ps: outcomes of its data packets, then of its parity.
func blk(ps []Packet, seq uint32, data, par string) []Packet {
	out := func(c byte) Outcome {
		switch c {
		case '.':
			return Delivered
		case 'L':
			return Late
		case 'u':
			return Unknown
		}
		return Lost
	}
	t := int64(len(ps))
	for i := 0; i < len(data); i++ {
		ps = append(ps, Packet{Seq: seq, Idx: byte(i), Len: 100, TX: t, Outcome: out(data[i]), Judged: true})
	}
	for i := 0; i < len(par); i++ {
		ps = append(ps, Packet{Seq: seq, Idx: byte(len(data) + i), Parity: true, Len: 120, TX: t, Outcome: out(par[i])})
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
		{"last packet delivered, next lost: both-lost saves, a late data packet counts as lost", func() []Packet {
			return blk(blk(nil, 1, "Lx.", "."), 2, "x"+full[1:], ".")
		}, 3, 20, BothLost, 0, 0, 1, 1, 240}, // block 1: 2 of 3 in time, 2 added → saved; block 2: 20 of 20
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
	// Two lost singletons (data and parity), each followed by a delivered block, all back to back:
	// half the losses follow a loss, so each gets through with 0.5: one block lost, one saved.
	var ps []Packet
	for b := uint32(0); b < 600; b++ {
		if b == 300 {
			ps = blk(ps, b, "x", "x")
		} else {
			ps = blk(ps, b, ".", ".")
		}
	}
	ps = blk(ps, 600, "x", "x")
	ps = blk(ps, 601, ".", ".")
	r := &Result{Packets: ps}
	got := Floor(r, Setting{BK: 20, Max: 20, N: 2}, Chain)
	if !near(got.Fit.AfterLost, 0.5) || !near(got.BlocksLost, 1) || !near(got.Saved, 1) || !near(got.Unrecovered, 1) {
		t.Errorf("chain: %+v", got)
	}
	if n0 := Floor(r, Setting{BK: 20, Max: 20}, Chain); n0.BlocksLost != 2 || n0.Saved != 0 {
		t.Errorf("chain N 0: %+v", n0)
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
