package tracejoin

import (
	"fmt"
	"math"
)

// Span arithmetic over trace timestamps. Timestamps come from the files, so any int64 is
// possible: these helpers are exact over the whole int64 domain, never overflow, and report a
// range they cannot represent instead of wrapping.

// floorDiv returns ⌊a/u⌋ for u ≥ 1.
func floorDiv(a, u int64) int64 {
	q := a / u
	if a%u != 0 && a < 0 {
		q--
	}
	return q
}

// relIndex returns ⌊(t-from)/unit⌋ for unit ≥ 1, and false if it is not an int64 (possible
// only for unit 1 and timestamps more than 2^63 apart).
func relIndex(t, from, unit int64) (int64, bool) {
	u := uint64(unit)
	if t >= from {
		q := (uint64(t) - uint64(from)) / u // the true distance: it fits a uint64
		return int64(q), q <= math.MaxInt64
	}
	q := (uint64(from)-uint64(t)-1)/u + 1 // ⌈distance/unit⌉ ≥ 1
	if q > 1<<63 {
		return 0, false
	}
	return -int64(q-1) - 1, true // -q without overflow at q = 2^63
}

// binAt returns the index of t's bin among n bins of unit from from, and false if t is outside
// them.
func binAt(t, from, unit int64, n int) (int, bool) {
	if t < from || n <= 0 {
		return 0, false
	}
	q := (uint64(t) - uint64(from)) / uint64(unit)
	if q >= uint64(n) {
		return 0, false
	}
	return int(q), true
}

// Span returns the start of the unit interval holding from (a multiple of unit) and the number
// of unit intervals from it through the one holding last. It is an error if unit < 1, last <
// from, or that start is below the int64 range.
func Span(from, last, unit int64) (int64, uint64, error) {
	if unit < 1 {
		return 0, 0, fmt.Errorf("span: interval %d µs, want at least 1", unit)
	}
	if last < from {
		return 0, 0, fmt.Errorf("span ends (%d µs) before it starts (%d µs)", last, from)
	}
	fq, lq := floorDiv(from, unit), floorDiv(last, unit)
	if fq < math.MinInt64/unit { // Go's division truncates, so this is the least q with q*unit in range
		return 0, 0, fmt.Errorf("span: start %d µs aligned to %d µs is out of range", from, unit)
	}
	d := uint64(lq) - uint64(fq) // lq ≥ fq: the true difference
	if d == math.MaxUint64 {
		return 0, 0, fmt.Errorf("span from %d to %d µs has more than 2^64 intervals", from, last)
	}
	return fq * unit, d + 1, nil
}

// windowStart returns the start of t's window of w from t0, t0 + ⌊(t-t0)/w⌋·w, and false if
// that is outside the int64 range.
func windowStart(t, t0, w int64) (int64, bool) {
	if t >= t0 {
		return t - int64((uint64(t)-uint64(t0))%uint64(w)), true // in [t0, t]
	}
	r := (uint64(t0) - uint64(t)) % uint64(w)
	if r == 0 {
		return t, true
	}
	back := uint64(w) - r       // the window starts back µs before t
	if uint64(t)+1<<63 < back { // t - MinInt64, the room below t
		return 0, false
	}
	return t - int64(back), true
}

// MaxBinBytes bounds the dense arrays a replay allocates at once (all its arrays, scratch
// included): 8-byte entries, one per fixed interval of trace time. Trace timestamps come from the
// files: a set whose packets lie far apart is refused rather than binned. 1 GiB holds, for
// instance, six arrays of 10 ms bins over 37 hours.
const MaxBinBytes = 1 << 30

// RatesScratch is the scratch Rates and WindowStats take, in arrays of their input's length
// (each sorts a copy of its windows).
const RatesScratch = 1

// DenseBudget totals the dense arrays a replay holds at once against MaxBinBytes. Plan every
// array before allocating any; the zero value is an empty budget.
type DenseBudget struct{ used uint64 }

// Reserve adds arrays arrays of n 8-byte entries for what, and returns n as an int.
func (d *DenseBudget) Reserve(n uint64, arrays int, what string) (int, error) {
	if arrays < 1 {
		return 0, fmt.Errorf("%s: %d arrays, want at least 1", what, arrays)
	}
	left := (MaxBinBytes - d.used) / 8 / uint64(arrays)
	if n > left {
		return 0, fmt.Errorf("%s: %d arrays of %d entries, with the %d MiB already planned, are over the %d MiB limit; replay fewer or shorter traces",
			what, arrays, n, d.used>>20, MaxBinBytes>>20)
	}
	d.used += n * 8 * uint64(arrays) // ≤ MaxBinBytes, and n fits an int (2^27 at most)
	return int(n), nil
}

// Bins plans arrays arrays of 10 ms wire bins over [from, last], plus RatesScratch, and returns
// the first bin's start and the bin count.
func (d *DenseBudget) Bins(from, last int64, arrays int) (int64, int, error) {
	if arrays < 1 {
		return 0, 0, fmt.Errorf("wire bins: %d arrays, want at least 1", arrays)
	}
	start, n, err := Span(from, last, binUS)
	if err != nil {
		return 0, 0, fmt.Errorf("wire bins: %v", err)
	}
	nb, err := d.Reserve(n, arrays+RatesScratch, fmt.Sprintf("wire bins over %.1f h", float64(n)*binUS/3.6e9))
	if err != nil {
		return 0, 0, err
	}
	return start, nb, nil
}

// Windows plans arrays arrays of the windows AlignedUnrec makes of win over bs, plus
// RatesScratch.
func (d *DenseBudget) Windows(bs []RBlock, win int64, arrays int) error {
	if arrays < 1 {
		return fmt.Errorf("%d µs windows: %d arrays, want at least 1", win, arrays)
	}
	if len(bs) == 0 {
		return nil
	}
	lo, hi := closes(bs)
	_, n, err := Span(lo, hi, win)
	if err != nil {
		return fmt.Errorf("%d µs windows: %v", win, err)
	}
	_, err = d.Reserve(n, arrays+RatesScratch, fmt.Sprintf("%d µs windows", win))
	return err
}

// BinsFor plans the wire bins of a replay that holds arrays arrays of them at once, on its own
// budget; see DenseBudget.Bins.
func BinsFor(from, last int64, arrays int) (int64, int, error) {
	var d DenseBudget
	return d.Bins(from, last, arrays)
}

// closes returns the earliest and latest block close; bs is not empty.
func closes(bs []RBlock) (lo, hi int64) {
	lo, hi = bs[0].Close, bs[0].Close
	for i := range bs {
		lo, hi = min(lo, bs[i].Close), max(hi, bs[i].Close)
	}
	return lo, hi
}
