package tracejoin

import (
	"bytes"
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
			got, want := r.Windows(w), denseWindows(r, w)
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
	ws := r.Windows(10)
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
	if ws := r.Windows(1); len(ws) != 3 || ws[1].From != 0 || ws[2].Count[Lost] != 1 {
		t.Fatalf("windows %+v", ws)
	}
	if ws := r.Windows(0); ws != nil {
		t.Fatalf("window 0: %+v", ws)
	}
	b := LossBins(r)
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
		b := LossBins(r)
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
	if l, n := LossBins(&Result{}).Loss(0, 1); l != 0 || n != 0 {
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

// Parts of one stream with different wire overhead or -k cannot be joined.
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
	h.FixedWireOverhead, h.Obfs = 0, true
	if _, err := Load([]string{p0, write("p1c", h)}); err == nil {
		t.Fatal("mixed -k accepted")
	}
}
