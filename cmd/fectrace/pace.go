package main

import (
	"fmt"
	"sort"
	"time"

	"github.com/sharneng/fecfwd/internal/pace"
	tf "github.com/sharneng/fecfwd/internal/tracefmt"
	"github.com/sharneng/fecfwd/internal/tracejoin"
)

// rateFlag is a rate in bit/s, written as fecfwd's key pace takes it (500M, 1.5G, 800k, 500000000).
type rateFlag struct {
	v   float64
	set bool
}

func (r *rateFlag) String() string {
	if !r.set {
		return ""
	}
	return fmt.Sprintf("%gM", r.v/1e6)
}

func (r *rateFlag) Set(s string) error {
	v, err := pace.ParseRate(s)
	if err != nil {
		return err
	}
	r.v, r.set = v, true
	return nil
}

// paceConfig is the pacer setting fectrace pace replays, checked as fecfwd checks pace.
func paceConfig(rate float64, delay time.Duration, burst, maxBytes int) (pace.Config, error) {
	c := pace.Config{Rate: rate / 8, Burst: float64(burst), MaxAge: int64(delay), MaxBytes: maxBytes}
	if err := c.Check(); err != nil {
		return c, fmt.Errorf("pace: %w", err)
	}
	return c, nil
}

// series is one leg's packets: wall-clock times (ns) and wire bytes.
type series struct {
	t  []int64
	sz []int
}

// slidePeak is the most bytes in any window of w ns (sliding, not binned); t sorted.
func slidePeak(s series, w int64) int {
	best, sum, lo := 0, 0, 0
	for hi := range s.t {
		sum += s.sz[hi]
		for s.t[hi]-s.t[lo] >= w {
			sum -= s.sz[lo]
			lo++
		}
		best = max(best, sum)
	}
	return best
}

// overTime is how long the binned rate (bins of w ns) is above limit bit/s, in ns.
func overTime(s series, w int64, limit float64) int64 {
	m := map[int64]int{}
	for j, t := range s.t {
		m[t/w] += s.sz[j]
	}
	var n int64
	for _, b := range m {
		if float64(b)*8/(float64(w)/1e9) > limit {
			n++
		}
	}
	return n * w
}

// merge joins legs by wall clock, as if they met at one link with equal transit delay.
func merge(legs []series) series {
	var m series
	type ev struct {
		t  int64
		sz int
	}
	var all []ev
	for _, l := range legs {
		for j := range l.t {
			all = append(all, ev{l.t[j], l.sz[j]})
		}
	}
	sort.SliceStable(all, func(a, b int) bool { return all[a].t < all[b].t })
	for _, e := range all {
		m.t, m.sz = append(m.t, e.t), append(m.sz, e.sz)
	}
	return m
}

func mbit(bytes int, w int64) float64 { return float64(bytes) * 8 / (float64(w) / 1e9) / 1e6 }

// paceReplay (fectrace pace, issue #24) runs the packets of TX trace files through the pace
// pacer and compares their sends with what was recorded: bytes per 10 ms (fixed bins and a
// sliding window), how long packets wait, and escapes. Each stream is one leg with its own pacer,
// as each fecfwd session has: the rotated parts of a stream, and its series, are joined on
// the stream's monotonic clock and run through one pacer, so a part boundary neither resets the
// bucket nor adds a leg. With more than one stream it also merges the legs on the wall clock
// and reports their combined peaks, against spoke if set: what independent per-leg ceilings
// add up to at a link they share.
//
// The recorded send times stand in for when the encoder emitted the packets (fecfwd without
// pace sends what a read batch produced right away). pace.Replay wakes at each recorded send
// call and when the pacer next has something due, like the encode loop, and charges each packet
// pace.Charge of the trace's Len, as the live sender does. The rates reported are of wire
// bytes: the UDP payload (with obfs, its salt, padding and length byte) + 28 (IPv4 + UDP).
func paceReplay(files []string, c pace.Config, limit, spoke float64) error {
	var recLegs, pacedLegs []series
	sets, err := tracejoin.Load(files)
	if err != nil {
		return err
	}
	for _, set := range tracejoin.JoinSeries(sets) {
		at, charge, wire, inBytes, wallBase, err := paceInput(set)
		if err != nil {
			return err
		}
		path := set.ID
		if n := len(set.Parts); n > 1 {
			path += fmt.Sprintf(" (%d parts)", n)
		}
		if len(at) == 0 {
			fmt.Printf("%s: no packets\n", path)
			continue
		}
		// Records are written per send call in order; the sort only guards against a disordered file.
		idx := make([]int, len(at))
		for j := range idx {
			idx[j] = j
		}
		sort.SliceStable(idx, func(a, b int) bool { return at[idx[a]] < at[idx[b]] })
		tsIn, szIn, ch := make([]int64, len(at)), make([]int, len(at)), make([]int, len(at))
		for j, x := range idx {
			tsIn[j], szIn[j], ch[j] = at[x], wire[x], charge[x]
		}
		rel, p := pace.Replay(c, tsIn, ch)
		waits := make([]int64, len(rel))
		for j := range rel {
			waits[j] = rel[j] - tsIn[j]
		}
		wall := func(ts []int64) []int64 {
			w := make([]int64, len(ts))
			for j, t := range ts {
				w[j] = wallBase + t
			}
			return w
		}
		rec, paced := series{wall(tsIn), szIn}, series{wall(rel), szIn}
		recLegs, pacedLegs = append(recLegs, rec), append(pacedLegs, paced)

		bins := func(ts []int64, sz []int) []float64 { // Mbit/s per 10 ms bin, bins with traffic
			m := map[int64]int{}
			for j, t := range ts {
				m[t/10e6] += sz[j]
			}
			v := make([]float64, 0, len(m))
			for _, b := range m {
				v = append(v, float64(b)*8/0.010/1e6)
			}
			sort.Float64s(v)
			return v
		}
		over := func(v []float64) int {
			n := 0
			for _, x := range v {
				if x > limit/1e6 {
					n++
				}
			}
			return n
		}
		pc := func(v []float64, q float64) float64 { return v[min(len(v)-1, int(q*float64(len(v))))] }
		bi, bo := bins(tsIn, szIn), bins(rel, szIn)
		sort.Slice(waits, func(a, b int) bool { return waits[a] < waits[b] })
		wq := func(q float64) float64 { return float64(waits[min(len(waits)-1, int(q*float64(len(waits))))]) / 1e6 }
		span := time.Duration(tsIn[len(tsIn)-1] - tsIn[0])

		fmt.Printf("%s\n  %d packets, %d wire bytes, over %v (%.0f Mbit/s average)\n", path, len(tsIn), inBytes, span.Round(time.Second),
			float64(inBytes)*8/span.Seconds()/1e6)
		fmt.Printf("  10 ms bins, Mbit/s     p50 %6.0f  p99 %6.0f  p99.9 %6.0f  max %6.0f  over %.0fM: %d of %d   sliding 10 ms max %6.0f\n",
			pc(bi, .5), pc(bi, .99), pc(bi, .999), bi[len(bi)-1], limit/1e6, over(bi), len(bi), mbit(slidePeak(rec, 10e6), 10e6))
		fmt.Printf("  paced                  p50 %6.0f  p99 %6.0f  p99.9 %6.0f  max %6.0f  over %.0fM: %d of %d   sliding 10 ms max %6.0f\n",
			pc(bo, .5), pc(bo, .99), pc(bo, .999), bo[len(bo)-1], limit/1e6, over(bo), len(bo), mbit(slidePeak(paced, 10e6), 10e6))
		fmt.Printf("  wait ms (to release)   p50 %6.2f  p99 %6.2f  p99.9 %6.2f  max %6.2f   (target %v)\n",
			wq(.5), wq(.99), wq(.999), float64(waits[len(waits)-1])/1e6, time.Duration(c.MaxAge))
		fmt.Printf("  escapes %d (age %d, size %d), excess %d packets %d bytes; max queue %d packets %d bytes\n",
			p.S.Escapes, p.S.AgeEscapes, p.S.Escapes-p.S.AgeEscapes, p.S.ExcessPkts, p.S.ExcessBytes, p.S.MaxQueuePkts, p.S.MaxQueueBytes)
	}
	if len(pacedLegs) > 1 {
		fmt.Printf("combined, %d legs merged on the wall clock (each with its own %.0fM ceiling: up to %.0fM together; assumes equal transit to a shared link)\n",
			len(pacedLegs), c.Rate*8/1e6, c.Rate*8/1e6*float64(len(pacedLegs)))
		for _, x := range []struct {
			name string
			s    series
		}{{"recorded", merge(recLegs)}, {"paced", merge(pacedLegs)}} {
			fmt.Printf("  %-9s sliding max: 10 ms %6.0f  100 ms %6.0f  1 s %6.0f Mbit/s", x.name,
				mbit(slidePeak(x.s, 10e6), 10e6), mbit(slidePeak(x.s, 100e6), 100e6), mbit(slidePeak(x.s, 1e9), 1e9))
			if spoke > 0 {
				fmt.Printf("   above spoke %.0fM: %.2f s in 10 ms bins, %.1f s in 100 ms bins", spoke/1e6,
					float64(overTime(x.s, 10e6, spoke))/1e9, float64(overTime(x.s, 100e6, spoke))/1e9)
			}
			fmt.Println()
		}
	}
	return nil
}

// paceInput is one stream's sent packets, all parts in order: send-call times in ns on the
// stream's monotonic clock from its first part's base (wallBase is that base's Unix ns), what the
// live sender charges each, and wire bytes. Two copies of one part, or parts whose records
// overlap in time, are an error: they would replay packets twice or out of order.
func paceInput(set *tracejoin.Set) (at []int64, charge, wire []int, inBytes int64, wallBase int64, err error) {
	p0 := set.Parts[0].Header
	wallBase = p0.BaseWallNS
	last := int64(-1 << 62)
	for i, f := range set.Parts {
		h := &f.Header
		if h.Stream != "tx" {
			return nil, nil, nil, 0, 0, fmt.Errorf("%s: not a TX trace", set.ID)
		}
		if i > 0 && h.Part == set.Parts[i-1].Header.Part && h.Series == set.Parts[i-1].Header.Series {
			return nil, nil, nil, 0, 0, fmt.Errorf("%s: part %d given twice", set.ID, h.Part)
		}
		ovh := h.FixedWireOverhead
		if h.Obfs {
			ovh += tf.WrapMaxOvh
		}
		off := (h.BaseMonoUS - p0.BaseMonoUS) * 1000
		first := true
		for _, r := range f.Records {
			if r.Kind != tf.KTxData && r.Kind != tf.KTxParity {
				continue
			}
			t := off + int64(r.Time)*1000
			if first && t < last {
				return nil, nil, nil, 0, 0, fmt.Errorf("%s: part %d starts at %v, before part %d's last packet", set.ID, h.Part,
					time.Duration(t), set.Parts[i-1].Header.Part)
			}
			first = false
			last = max(last, t)
			at = append(at, t)
			charge = append(charge, pace.Charge(int(r.Len), ovh))
			wire = append(wire, h.WireLen(&r)+pace.IPUDP)
			inBytes += int64(h.WireLen(&r) + pace.IPUDP)
		}
	}
	return
}
