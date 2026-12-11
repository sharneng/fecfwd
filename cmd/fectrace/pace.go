package main

import (
	"fmt"
	"sort"
	"time"

	"github.com/sharneng/fecfwd/internal/pace"
	tf "github.com/sharneng/fecfwd/internal/tracefmt"
)

// paceReplay (fectrace pace, issue #24) runs the packets of TX trace files through the -pace
// pacer and compares their sends with what was recorded: bytes per 10 ms (fixed bins and a
// sliding window), how long packets wait, and escapes.
//
// The recorded send times stand in for when the encoder emitted the packets (fecfwd without
// -pace sends what a read batch produced right away). pace.Replay wakes at each recorded send
// call and when the pacer next has something due, like the encode loop, and charges each packet
// pace.Charge of the trace's Len, as the live sender does. The rates reported are of wire
// bytes: the UDP payload (with -k, its salt, padding and length byte) + 28 (IPv4 + UDP).
func paceReplay(files []string, c pace.Config, limit float64) error {
	for _, path := range files {
		f, err := tf.ReadFile(path)
		if err != nil {
			return err
		}
		if f.Header.Stream != "tx" {
			return fmt.Errorf("%s: not a TX trace", path)
		}
		var at []int64
		var charge, wire []int
		var inBytes int64
		for _, r := range f.Records {
			if r.Kind == tf.KTxData || r.Kind == tf.KTxParity {
				at = append(at, int64(r.Time)*1000)
				ovh := 0
				if f.Header.Obfs {
					ovh = tf.WrapMaxOvh
				}
				charge = append(charge, pace.Charge(int(r.Len), ovh))
				wire = append(wire, f.Header.WireLen(&r)+28)
				inBytes += int64(f.Header.WireLen(&r) + 28)
			}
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
		slide := func(ts []int64, sz []int) (best int) {
			sum, lo := 0, 0
			for hi := range ts {
				sum += sz[hi]
				for ts[hi]-ts[lo] >= 10e6 {
					sum -= sz[lo]
					lo++
				}
				best = max(best, sum)
			}
			return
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
		tsOut, szOut := rel, szIn
		bi, bo := bins(tsIn, szIn), bins(tsOut, szOut)
		sort.Slice(waits, func(a, b int) bool { return waits[a] < waits[b] })
		wq := func(q float64) float64 { return float64(waits[min(len(waits)-1, int(q*float64(len(waits))))]) / 1e6 }
		span := time.Duration(tsIn[len(tsIn)-1] - tsIn[0])

		fmt.Printf("%s\n  %d packets, %d wire bytes, over %v (%.0f Mbit/s average)\n", path, len(tsIn), inBytes, span.Round(time.Second),
			float64(inBytes)*8/span.Seconds()/1e6)
		fmt.Printf("  10 ms bins, Mbit/s     p50 %6.0f  p99 %6.0f  p99.9 %6.0f  max %6.0f  over %.0fM: %d of %d   sliding 10 ms max %6.0f\n",
			pc(bi, .5), pc(bi, .99), pc(bi, .999), bi[len(bi)-1], limit/1e6, over(bi), len(bi), float64(slide(tsIn, szIn))*8/0.010/1e6)
		fmt.Printf("  paced                  p50 %6.0f  p99 %6.0f  p99.9 %6.0f  max %6.0f  over %.0fM: %d of %d   sliding 10 ms max %6.0f\n",
			pc(bo, .5), pc(bo, .99), pc(bo, .999), bo[len(bo)-1], limit/1e6, over(bo), len(bo), float64(slide(tsOut, szOut))*8/0.010/1e6)
		fmt.Printf("  wait ms (to release)   p50 %6.2f  p99 %6.2f  p99.9 %6.2f  max %6.2f   (target %v)\n",
			wq(.5), wq(.99), wq(.999), float64(waits[len(waits)-1])/1e6, time.Duration(c.MaxAge))
		fmt.Printf("  escapes %d (age %d, size %d), excess %d packets %d bytes; max queue %d packets %d bytes\n",
			p.S.Escapes, p.S.AgeEscapes, p.S.Escapes-p.S.AgeEscapes, p.S.ExcessPkts, p.S.ExcessBytes, p.S.MaxQueuePkts, p.S.MaxQueueBytes)
	}
	return nil
}
