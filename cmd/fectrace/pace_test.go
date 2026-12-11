package main

import (
	"flag"
	"io"
	"testing"
	"time"
)

// fectrace pace takes rates as fecfwd's -pace does (review of #28).
func TestRateFlag(t *testing.T) {
	for in, want := range map[string]float64{"500M": 500e6, "1.5G": 1.5e9, "800k": 800e3, "500000000": 500e6} {
		fs := flag.NewFlagSet("pace", flag.ContinueOnError)
		r := &rateFlag{}
		fs.Var(r, "pace", "")
		if err := fs.Parse([]string{"-pace", in}); err != nil || r.v != want || !r.set {
			t.Errorf("-pace %s: %v %v", in, r.v, err)
		}
	}
	for _, in := range []string{"", "0", "-5M", "fast", "NaN", "Inf", "1e308G"} {
		fs := flag.NewFlagSet("pace", flag.ContinueOnError)
		fs.SetOutput(io.Discard)
		fs.Var(&rateFlag{}, "pace", "")
		if err := fs.Parse([]string{"-pace", in}); err == nil {
			t.Errorf("-pace %q accepted", in)
		}
	}
}

func TestPaceConfigChecked(t *testing.T) {
	if _, err := paceConfig(500e6, 100*time.Millisecond, 16<<10, 8<<20); err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		rate        float64
		delay       time.Duration
		burst, size int
	}{
		{500e6, 0, 16 << 10, 8 << 20},
		{500e6, -time.Millisecond, 16 << 10, 8 << 20},
		{500e6, 100 * time.Millisecond, 0, 8 << 20},
		{500e6, 100 * time.Millisecond, 16 << 10, 1000},
		{0, 100 * time.Millisecond, 16 << 10, 8 << 20},
	} {
		if _, err := paceConfig(c.rate, c.delay, c.burst, c.size); err == nil {
			t.Errorf("%+v accepted", c)
		}
	}
}

// Two legs each within its own ceiling can together exceed it: the combined report shows what
// the per-leg figures hide.
func TestCombinedPeak(t *testing.T) {
	leg := func(off int64) series {
		var s series
		for j := int64(0); j < 100; j++ { // 100 × 1250 B within 10 ms: 100 Mbit/s
			s.t = append(s.t, off+j*100_000)
			s.sz = append(s.sz, 1250)
		}
		return s
	}
	a, b := leg(0), leg(50_000)
	if got := mbit(slidePeak(a, 10e6), 10e6); got != 100 {
		t.Fatalf("one leg %v Mbit/s", got)
	}
	m := merge([]series{a, b})
	if got := mbit(slidePeak(m, 10e6), 10e6); got != 200 {
		t.Fatalf("combined %v Mbit/s", got)
	}
	if got := overTime(m, 10e6, 150e6); got != 10e6 {
		t.Fatalf("above 150M for %d ns", got)
	}
}
