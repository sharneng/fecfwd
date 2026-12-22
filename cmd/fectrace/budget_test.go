package main

import (
	"testing"

	"github.com/sharneng/fecfwd/internal/tracejoin"
)

const testBinUS = 10_000

// cap and target count every dense array they hold at once, percentile scratch included,
// against the one limit: exact at the boundary, and without allocating the arrays.
func TestReplayBudgets(t *testing.T) {
	const entries = tracejoin.MaxBinBytes / 8
	// cap: each leg's recorded bins, a both-legs total, a candidate, its total, and the scratch.
	for _, legs := range []int{1, 2, 5} {
		per := int64(entries / (legs + 4))
		if _, n, err := capBins(0, (per-1)*testBinUS, legs); err != nil || int64(n) != per {
			t.Errorf("cap, %d legs, at the limit: %d %v", legs, n, err)
		}
		if _, _, err := capBins(0, per*testBinUS, legs); err == nil {
			t.Errorf("cap, %d legs, one bin past the limit accepted", legs)
		}
	}
	// target: the 100 ms windows and their scratch, then the recorded bins, a candidate's and
	// the scratch.
	bs := []tracejoin.RBlock{{Close: 0}, {Close: 1_999_999}} // twenty 100 ms windows
	per := int64((entries - 20*2) / 3)
	if _, n, err := targetBins(bs, 0, (per-1)*testBinUS); err != nil || int64(n) != per {
		t.Errorf("target at the limit: %d %v", n, err)
	}
	if _, _, err := targetBins(bs, 0, per*testBinUS); err == nil {
		t.Error("target one bin past the limit accepted")
	}
	// Windows alone over the limit are refused before any bins are planned.
	far := []tracejoin.RBlock{{Close: 0}, {Close: entries / 2 * 100_000}}
	if _, _, err := targetBins(far, 0, 1); err == nil {
		t.Error("target windows past the limit accepted")
	}
}
