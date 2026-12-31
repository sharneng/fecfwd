package main

import (
	"testing"

	"github.com/sharneng/fecfwd/internal/tracejoin"
)

// Per-leg totals sum rows by setting and model, whatever each session replayed: a fixed-FEC
// session skips -eps rows, so its list is shorter (PR #32 review).
func TestLegTotalBySetting(t *testing.T) {
	row := func(bk, n int, eps float64, m tracejoin.Model, unrec float64) tracejoin.FloorResult {
		return tracejoin.FloorResult{Setting: tracejoin.Setting{BK: bk, Max: 20, N: n, Eps: eps, Est0: float64(bk) / 100},
			Model: m, Unrecovered: unrec, Blocks: 1}
	}
	fixed := []tracejoin.FloorResult{row(20, 2, 0, tracejoin.Chain, 1), row(20, 4, 0, tracejoin.Chain, 2)}
	adaptive := []tracejoin.FloorResult{row(20, 2, 0, tracejoin.Chain, 10), row(20, 2, 0.001, tracejoin.Chain, 20),
		row(20, 4, 0, tracejoin.Chain, 30), row(20, 4, 0.001, tracejoin.Chain, 40)}
	for _, order := range [][][]tracejoin.FloorResult{{fixed, adaptive}, {adaptive, fixed}} {
		lt := &legTotal{}
		for _, fs := range order {
			lt.add(fs)
		}
		want := map[[2]float64]float64{{2, 0}: 11, {2, 0.001}: 20, {4, 0}: 32, {4, 0.001}: 40}
		if len(lt.keys) != len(want) {
			t.Fatalf("%d rows, want %d", len(lt.keys), len(want))
		}
		for _, k := range lt.keys {
			if got := lt.rows[k].Unrecovered; got != want[[2]float64{float64(k.N), k.Eps}] {
				t.Errorf("N %d eps %v: %v", k.N, k.Eps, got)
			}
			if wantSeen := map[bool]int{true: 1, false: 2}[k.Eps > 0]; lt.seen[k] != wantSeen {
				t.Errorf("N %d eps %v: seen in %d sessions, want %d", k.N, k.Eps, lt.seen[k], wantSeen)
			}
		}
		if lt.sessions != 2 || lt.mixedFEC() {
			t.Fatalf("sessions %d mixed %v", lt.sessions, lt.mixedFEC())
		}
	}
	// Different block sizes are different rows.
	lt := &legTotal{}
	lt.add([]tracejoin.FloorResult{row(20, 2, 0, tracejoin.Chain, 1)})
	lt.add([]tracejoin.FloorResult{row(10, 2, 0, tracejoin.Chain, 1)})
	if len(lt.keys) != 2 || !lt.mixedFEC() {
		t.Fatalf("mixed fec: %d rows, mixed %v", len(lt.keys), lt.mixedFEC())
	}
}
