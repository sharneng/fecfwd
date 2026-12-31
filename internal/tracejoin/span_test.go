package tracejoin

import (
	"bytes"
	"math"
	"math/rand/v2"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	tf "github.com/sharneng/fecfwd/internal/tracefmt"
)

// spread is a result of n packets in send order with random outcomes, in bursts separated by
// gaps of up to gap µs.
func spread(n int, gap int64, seed uint64) *Result {
	rng := rand.New(rand.NewPCG(seed, 1))
	r := &Result{}
	t := int64(1_700_000_000_000_000)
	for i := 0; i < n; i++ {
		if rng.IntN(50) == 0 {
			t += rng.Int64N(gap)
		}
		t += rng.Int64N(3000)
		o := Outcome(rng.IntN(5))
		r.Packets = append(r.Packets, Packet{Seq: uint32(i / 10), TX: t, Outcome: o, Parity: i%10 >= 8,
			Judged: i%10 < 8 && o <= Lost, Unrecovered: o == Lost && rng.IntN(2) == 0})
	}
	return r
}

// denseWindows is the former dense Windows: the reference for windows that hold packets.
func denseWindows(r *Result, w int64) []Window {
	t0 := r.Packets[0].TX
	out := make([]Window, (r.Packets[len(r.Packets)-1].TX-t0)/w+1)
	for i := range out {
		out[i].From = t0 + int64(i)*w
	}
	run, runW := 0, 0
	for i := range r.Packets {
		pk := &r.Packets[i]
		j := int((pk.TX - t0) / w)
		x := &out[j]
		x.Count[pk.Outcome]++
		if !pk.Parity {
			x.Data[pk.Outcome]++
		}
		if pk.Judged {
			x.DataJudged++
			if pk.Unrecovered {
				x.DataUnrecov++
			}
		}
		if pk.Outcome == Lost {
			if run == 0 {
				runW = j
			}
			run++
			out[runW].MaxRun = max(out[runW].MaxRun, run)
		} else {
			run = 0
		}
	}
	var kept []Window
	for _, x := range out {
		if x.Count != [5]int{} {
			kept = append(kept, x)
		}
	}
	return kept
}

// Windows over a set with long gaps gives the dense figures for every window with packets.
func TestWindowsSparseMatchesDense(t *testing.T) {
	for seed := uint64(0); seed < 20; seed++ {
		r := spread(5000, 60_000_000, seed) // gaps up to a minute (the dense reference pays for them)
		for _, w := range []int64{10_000, 1_000_000, 60_000_000} {
			got, want := mustWindows(t, r, w), denseWindows(r, w)
			if len(got) != len(want) {
				t.Fatalf("seed %d window %d: %d windows, want %d", seed, w, len(got), len(want))
			}
			for i := range got {
				if got[i] != want[i] {
					t.Fatalf("seed %d window %d #%d: %+v, want %+v", seed, w, i, got[i], want[i])
				}
			}
		}
	}
}

// A run of losses across many new windows keeps its MaxRun in the window it started in.
func TestWindowsRunAcrossWindows(t *testing.T) {
	r := &Result{}
	for i := 0; i < 100; i++ {
		r.Packets = append(r.Packets, Packet{TX: int64(i) * 10, Outcome: Lost})
	}
	ws := mustWindows(t, r, 10)
	if len(ws) != 100 || ws[0].MaxRun != 100 {
		t.Fatalf("%d windows, first MaxRun %d", len(ws), ws[0].MaxRun)
	}
}

// Timestamps far apart, as a malformed trace can give, cost memory in proportion to packets.
func TestSpanAllocationBounded(t *testing.T) {
	r := &Result{Packets: []Packet{
		{TX: -1 << 52, Outcome: Lost, Judged: true},
		{TX: 0, Outcome: Delivered, Judged: true},
		{TX: 1 << 52, Outcome: Lost, Judged: true},
	}}
	start := time.Now()
	if ws := mustWindows(t, r, 1); len(ws) != 3 || ws[1].From != 0 || ws[2].Count[Lost] != 1 {
		t.Fatalf("windows %+v", ws)
	}
	if ws, err := r.Windows(0); ws != nil || err == nil {
		t.Fatalf("window 0: %+v", ws)
	}
	b := mustLossBins(t, r)
	if l, n := b.Loss(-1<<53, 1<<53); n != 3 || l != 2.0/3 {
		t.Fatalf("loss over all: %v of %d", l, n)
	}
	if l, n := b.Loss(-2*binUS, 2*binUS); n != 1 || l != 0 {
		t.Fatalf("loss around 0: %v of %d", l, n)
	}
	if ep := (Episode{From: 1 << 52, To: 1<<52 + 2_000_000}); b.Onset(ep, 0, OnsetRule{Base: 1_000_000, Pkts: 1}) != 0 {
		t.Fatal("onset without a base")
	}
	if d := time.Since(start); d > 5*time.Second {
		t.Fatalf("took %v", d)
	}
}

// The sparse loss bins give the dense bins' loss over any range.
func TestLossBinsSparseMatchesDense(t *testing.T) {
	for seed := uint64(0); seed < 10; seed++ {
		r := spread(4000, 120_000_000, seed)
		b := mustLossBins(t, r)
		// Dense reference, as before.
		nb := int((r.Packets[len(r.Packets)-1].TX-b.From)/binUS) + 1
		n, lost := make([]int64, nb+1), make([]int64, nb+1)
		for i := range r.Packets {
			p := &r.Packets[i]
			if p.Outcome == Delivered || p.Outcome == Late || p.Outcome == Lost {
				j := (p.TX-b.From)/binUS + 1
				n[j]++
				if p.Outcome == Lost {
					lost[j]++
				}
			}
		}
		for j := 1; j <= nb; j++ {
			n[j] += n[j-1]
			lost[j] += lost[j-1]
		}
		rng := rand.New(rand.NewPCG(seed, 2))
		span := r.Packets[len(r.Packets)-1].TX - b.From
		for q := 0; q < 2000; q++ {
			from := b.From - 50_000 + rng.Int64N(span+100_000)
			to := from + rng.Int64N(span/4+1)
			i := max(0, min(int((from-b.From)/binUS), nb))
			if from < b.From {
				i = 0
			}
			j := max(0, min(int((to-b.From)/binUS), nb))
			wantN := int64(0)
			wantL := 0.0
			if j > i {
				wantN = n[j] - n[i]
				if wantN > 0 {
					wantL = float64(lost[j]-lost[i]) / float64(wantN)
				}
			}
			if l, c := b.Loss(from, to); int64(c) != wantN || l != wantL {
				t.Fatalf("seed %d [%d, %d): %v of %d, want %v of %d", seed, from, to, l, c, wantL, wantN)
			}
		}
	}
	if l, n := mustLossBins(t, &Result{}).Loss(0, 1); l != 0 || n != 0 {
		t.Fatal("empty bins")
	}
}

// Replay's dense wire bins are refused past their memory limit, with a clear error.
func TestBinsForLimit(t *testing.T) {
	const day = int64(86_400_000_000)
	if from, n, err := BinsFor(12_345, day, 5); err != nil || from != 10_000 || n != int((day-10_000)/binUS)+1 {
		t.Fatalf("one day: %d %d %v", from, n, err)
	}
	for _, c := range []struct {
		from, to int64
		arrays   int
	}{
		{0, 30 * day, 1},
		{0, 2 * day, 10},
		{-1 << 52, 1 << 52, 1},
		{10, 5, 1},
		{0, 1000, 0},
	} {
		if _, n, err := BinsFor(c.from, c.to, c.arrays); err == nil || n != 0 {
			t.Errorf("%+v: %d bins, %v", c, n, err)
		}
	}
	if _, _, err := BinsFor(0, 30*day, 1); err == nil || !strings.Contains(err.Error(), "limit") {
		t.Errorf("error %v does not name the limit", err)
	}
}

// Parts of one stream with different wire overhead or obfs cannot be joined.
func TestLoadInconsistentParts(t *testing.T) {
	dir := t.TempDir()
	write := func(name string, h tf.Header) string {
		var buf bytes.Buffer
		buf.Write(tf.EncodeHeader(&h))
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, buf.Bytes(), 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	h := tf.Header{Version: tf.Version, Role: "client", Leg: "x", Dir: "up", Stream: "tx", Host: "h", PID: 1}
	p0 := write("p0", h)
	h.Part = 1
	if _, err := Load([]string{p0, write("p1", h)}); err != nil {
		t.Fatal(err)
	}
	h.FixedWireOverhead = tf.TunWireOverhead
	if _, err := Load([]string{p0, write("p1b", h)}); err == nil || !strings.Contains(err.Error(), "fixed_wire_overhead") {
		t.Fatalf("mixed overhead: %v", err)
	}
	h.FixedWireOverhead, h.PeerMax = 0, 25 // one receiver, one max (issue #22)
	if _, err := Load([]string{p0, write("p1d", h)}); err == nil || !strings.Contains(err.Error(), "peer_max 25") {
		t.Fatalf("peer_max: %v", err)
	}
	h.PeerMax, h.Obfs = 0, true
	if _, err := Load([]string{p0, write("p1c", h)}); err == nil {
		t.Fatal("mixed obfs accepted")
	}
	h.Obfs, h.Steer = false, true
	if _, err := Load([]string{p0, write("p1d", h)}); err == nil || !strings.Contains(err.Error(), "steer") {
		t.Fatalf("mixed steering: %v", err)
	}
}

func mustLossBins(t *testing.T, r *Result) *Bins {
	t.Helper()
	b, err := LossBins(r)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func mustWindows(t *testing.T, r *Result, w int64) []Window {
	t.Helper()
	ws, err := r.Windows(w)
	if err != nil {
		t.Fatal(err)
	}
	return ws
}

func mustAligned(t *testing.T, bs []RBlock, fail []float64, win int64) []float64 {
	t.Helper()
	w, err := AlignedUnrec(bs, fail, win)
	if err != nil {
		t.Fatal(err)
	}
	return w
}

// Span arithmetic is exact over the whole int64 range, and reports what it cannot represent.
func TestSpanArithmeticBoundaries(t *testing.T) {
	const lo, hi = math.MinInt64, math.MaxInt64
	for _, c := range []struct{ a, u, want int64 }{
		{lo, 1, lo}, {hi, 1, hi}, {lo, 10, -922337203685477581}, {hi, 10, 922337203685477580},
		{-1, 10, -1}, {-10, 10, -1}, {-11, 10, -2}, {0, 10, 0}, {lo, hi, -2},
	} {
		if got := floorDiv(c.a, c.u); got != c.want {
			t.Errorf("floorDiv(%d, %d) = %d, want %d", c.a, c.u, got, c.want)
		}
	}
	for _, c := range []struct {
		t, from, unit int64
		want          int64
		ok            bool
	}{
		{hi, lo, 1, 0, false},         // 2^64-1 apart
		{hi, lo, 2, hi, true},         // ⌊(2^64-1)/2⌋ = 2^63-1
		{lo, hi, 1, 0, false},         // -(2^64-1)
		{lo, hi, 2, lo, true},         // ⌈(2^64-1)/2⌉ = 2^63
		{lo + 1, hi, 2, lo + 1, true}, // -(2^63-1)
		{lo, 0, 1, lo, true},
		{-1, 0, 10, -1, true}, {-10, 0, 10, -1, true}, {-11, 0, 10, -2, true}, {9, 0, 10, 0, true},
		{hi, hi, 1, 0, true},
	} {
		got, ok := relIndex(c.t, c.from, c.unit)
		if ok != c.ok || ok && got != c.want {
			t.Errorf("relIndex(%d, %d, %d) = %d, %v; want %d, %v", c.t, c.from, c.unit, got, ok, c.want, c.ok)
		}
	}
	for _, c := range []struct {
		t, from, unit int64
		n, want       int
		ok            bool
	}{
		{hi, lo, 1, math.MaxInt, 0, false}, // 2^64-1 bins on: past any int
		{lo, hi, 1, math.MaxInt, 0, false}, // before the first bin
		{0, 0, 10, 0, 0, false},
		{29, 0, 10, 3, 2, true}, {30, 0, 10, 3, 0, false},
		{hi, hi - 29, 10, 3, 2, true}, {lo + 29, lo, 10, 3, 2, true},
	} {
		got, ok := binAt(c.t, c.from, c.unit, c.n)
		if ok != c.ok || ok && got != c.want {
			t.Errorf("binAt(%d, %d, %d, %d) = %d, %v; want %d, %v", c.t, c.from, c.unit, c.n, got, ok, c.want, c.ok)
		}
	}
	for _, c := range []struct {
		from, last, unit int64
		start            int64
		n                uint64
		ok               bool
	}{
		{lo, lo, 1, lo, 1, true},
		{lo, hi, 1, 0, 0, false},       // 2^64 intervals
		{lo, hi, 2, lo, 1 << 63, true}, // the most that fits
		{lo, lo, 10, 0, 0, false},      // aligned down below the range
		{lo + 8, lo + 8, 10, lo + 8, 1, true},
		{hi, hi, 10, hi - 7, 1, true},
		{12_345, 30_000, 10_000, 10_000, 3, true},
		{-1, 0, 10_000, -10_000, 2, true},
		{5, 4, 1, 0, 0, false},
		{0, 1, 0, 0, 0, false},
		{0, 1, -1, 0, 0, false},
	} {
		start, n, err := Span(c.from, c.last, c.unit)
		if (err == nil) != c.ok || c.ok && (start != c.start || n != c.n) {
			t.Errorf("Span(%d, %d, %d) = %d, %d, %v; want %d, %d, ok %v", c.from, c.last, c.unit, start, n, err, c.start, c.n, c.ok)
		}
	}
	for _, c := range []struct {
		t, t0, w int64
		want     int64
		ok       bool
	}{
		{hi, lo, 3, hi, true},      // (2^64-1) mod 3 = 0
		{lo, lo + 5, 10, 0, false}, // would start 5 µs below the range
		{lo + 5, lo + 10, 10, lo, true},
		{lo, 0, 8, lo, true},
		{lo, 0, 10, 0, false},
		{hi, 0, 10, hi - 7, true},
		{-1, 0, 10, -10, true}, {-10, 0, 10, -10, true},
	} {
		got, ok := windowStart(c.t, c.t0, c.w)
		if ok != c.ok || ok && got != c.want {
			t.Errorf("windowStart(%d, %d, %d) = %d, %v; want %d, %v", c.t, c.t0, c.w, got, ok, c.want, c.ok)
		}
	}
}

// Windows and LossBins take any timestamps, and refuse what they cannot represent.
func TestSpanExtremeTimestamps(t *testing.T) {
	const lo, hi = math.MinInt64, math.MaxInt64
	r := &Result{Packets: []Packet{{TX: 0}, {TX: lo, Outcome: Lost}, {TX: hi}}}
	ws := mustWindows(t, r, 8)
	if len(ws) != 3 || ws[0].From != lo || ws[1].From != 0 || ws[2].From != hi-7 || ws[0].Count[Lost] != 1 {
		t.Fatalf("windows %+v", ws)
	}
	if _, err := r.Windows(10); err == nil { // the first window would start below the range
		t.Error("window start below the range accepted")
	}
	if _, err := (&Result{Packets: []Packet{{TX: hi}, {TX: lo}}}).Windows(1); err == nil {
		t.Error("window number past the range accepted")
	}
	if _, err := LossBins(&Result{Packets: []Packet{{TX: lo}}}); err == nil {
		t.Error("loss bins aligned below the range accepted")
	}
	if b := mustLossBins(t, &Result{Packets: []Packet{{TX: hi, Outcome: Lost}}}); b.From != hi-hi%binUS {
		t.Errorf("loss bins from %d", b.From)
	}
	bs := []RBlock{{Close: lo}, {Close: hi}}
	if _, err := AlignedUnrec(bs, []float64{1, 1}, 1); err == nil {
		t.Error("windows over the whole range accepted")
	}
}

// The dense budget counts every array a replay holds, Rates' scratch included, exactly at its
// limit, without allocating anything.
func TestDenseBudgetBoundary(t *testing.T) {
	const entries = MaxBinBytes / 8
	var d DenseBudget
	if n, err := d.Reserve(entries/4, 4, "x"); err != nil || n != entries/4 {
		t.Fatalf("at the limit: %d %v", n, err)
	}
	if _, err := d.Reserve(1, 1, "x"); err == nil {
		t.Fatal("one entry past the limit accepted")
	}
	for _, c := range []struct {
		n      uint64
		arrays int
	}{{entries/4 + 1, 4}, {math.MaxUint64, 1}, {1 << 62, 1 << 30}, {1, 0}, {1, -1}} {
		var d DenseBudget
		if _, err := d.Reserve(c.n, c.arrays, "x"); err == nil {
			t.Errorf("%d × %d accepted", c.n, c.arrays)
		}
	}
	// Bins counts the arrays asked for plus Rates' scratch.
	for _, arrays := range []int{1, 2, 7} {
		per := int64(entries / uint64(arrays+RatesScratch))
		if from, n, err := BinsFor(0, (per-1)*binUS, arrays); err != nil || from != 0 || int64(n) != per {
			t.Errorf("%d arrays at the limit: %d %d %v", arrays, from, n, err)
		}
		if _, _, err := BinsFor(0, per*binUS, arrays); err == nil || !strings.Contains(err.Error(), "limit") {
			t.Errorf("%d arrays one bin past the limit: %v", arrays, err)
		}
	}
	// Windows and bins share one budget.
	bs := []RBlock{{Close: 0}, {Close: 999_999}} // ten 100 ms windows
	var s DenseBudget
	if err := s.Windows(bs, 100_000, 1); err != nil {
		t.Fatal(err)
	}
	per := int64((entries - 10*(1+RatesScratch)) / 3)
	if _, n, err := s.Bins(0, (per-1)*binUS, 2); err != nil || int64(n) != per {
		t.Fatalf("bins after windows at the limit: %d %v", n, err)
	}
	s = DenseBudget{}
	_ = s.Windows(bs, 100_000, 1)
	if _, _, err := s.Bins(0, per*binUS, 2); err == nil {
		t.Fatal("bins after windows past the limit accepted")
	}
	if err := (&DenseBudget{}).Windows(bs, 0, 1); err == nil {
		t.Error("0 µs windows accepted")
	}
	if err := (&DenseBudget{}).Windows([]RBlock{{Close: 0}, {Close: entries / 2 * 1000}}, 1000, 1); err == nil {
		t.Error("windows past the limit with their scratch accepted")
	}
	if err := (&DenseBudget{}).Windows([]RBlock{{Close: 0}, {Close: (entries/2 - 1) * 1000}}, 1000, 1); err != nil {
		t.Errorf("windows at the limit with their scratch: %v", err)
	}
}
