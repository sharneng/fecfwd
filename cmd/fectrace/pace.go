package main

import (
	"fmt"
	"math"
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
// -pace sends what a read batch produced right away); the pacer wakes at each recorded send call
// and when it next has something due, like the encode loop. Bytes are wire bytes less any -k
// overhead: inner length + padding + 28 (IPv4 + UDP).
func paceReplay(files []string, c pace.Config, limit float64) error {
	for _, path := range files {
		f, err := tf.ReadFile(path)
		if err != nil {
			return err
		}
		if f.Header.Stream != "tx" {
			return fmt.Errorf("%s: not a TX trace", path)
		}
		type pk struct {
			t    int64 // ns since the file's base
			size int
		}
		var in []pk
		for _, r := range f.Records {
			if r.Kind == tf.KTxData || r.Kind == tf.KTxParity {
				in = append(in, pk{int64(r.Time) * 1000, int(r.Len) + int(r.Pad) + 28})
			}
		}
		sort.SliceStable(in, func(i, j int) bool { return in[i].t < in[j].t })
		if len(in) == 0 {
			fmt.Printf("%s: no packets\n", path)
			continue
		}

		p := pace.New(c)
		type out struct {
			t    int64
			size int
		}
		sent := make([]out, 0, len(in))
		waits := make([]int64, 0, len(in))
		i, qh := 0, 0
		now := in[0].t
		for i < len(in) || p.Len() > 0 {
			next := int64(math.MaxInt64)
			if i < len(in) {
				next = in[i].t
			}
			if at, ok := p.Next(now); ok && at < next {
				next = max(at, now)
			}
			now = next
			for i < len(in) && in[i].t <= now {
				p.Push(in[i].size, now)
				i++
			}
			k := p.Release(now)
			for j := 0; j < k; j++ {
				sent = append(sent, out{now, in[qh].size})
				waits = append(waits, now-in[qh].t)
				qh++
			}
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
		tsIn, szIn := make([]int64, len(in)), make([]int, len(in))
		for j, x := range in {
			tsIn[j], szIn[j] = x.t, x.size
		}
		tsOut, szOut := make([]int64, len(sent)), make([]int, len(sent))
		for j, x := range sent {
			tsOut[j], szOut[j] = x.t, x.size
		}
		bi, bo := bins(tsIn, szIn), bins(tsOut, szOut)
		sort.Slice(waits, func(a, b int) bool { return waits[a] < waits[b] })
		wq := func(q float64) float64 { return float64(waits[min(len(waits)-1, int(q*float64(len(waits))))]) / 1e6 }
		span := time.Duration(in[len(in)-1].t - in[0].t)

		fmt.Printf("%s\n  %d packets, %d bytes, over %v (%.0f Mbit/s average)\n", path, len(in), p.S.InBytes, span.Round(time.Second),
			float64(p.S.InBytes)*8/span.Seconds()/1e6)
		fmt.Printf("  10 ms bins, Mbit/s     p50 %6.0f  p99 %6.0f  p99.9 %6.0f  max %6.0f  over %.0fM: %d of %d   sliding 10 ms max %6.0f\n",
			pc(bi, .5), pc(bi, .99), pc(bi, .999), bi[len(bi)-1], limit/1e6, over(bi), len(bi), float64(slide(tsIn, szIn))*8/0.010/1e6)
		fmt.Printf("  paced                  p50 %6.0f  p99 %6.0f  p99.9 %6.0f  max %6.0f  over %.0fM: %d of %d   sliding 10 ms max %6.0f\n",
			pc(bo, .5), pc(bo, .99), pc(bo, .999), bo[len(bo)-1], limit/1e6, over(bo), len(bo), float64(slide(tsOut, szOut))*8/0.010/1e6)
		fmt.Printf("  wait ms                p50 %6.2f  p99 %6.2f  p99.9 %6.2f  max %6.2f   (target %v)\n",
			wq(.5), wq(.99), wq(.999), float64(waits[len(waits)-1])/1e6, time.Duration(c.MaxAge))
		fmt.Printf("  escapes %d (age %d, size %d), excess %d packets %d bytes; max queue %d packets %d bytes\n",
			p.S.Escapes, p.S.AgeEscapes, p.S.Escapes-p.S.AgeEscapes, p.S.ExcessPkts, p.S.ExcessBytes, p.S.MaxQueuePkts, p.S.MaxQueueBytes)
	}
	return nil
}
