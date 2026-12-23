package main

// report turns a bench/ab.sh results directory into one Markdown table per scenario, A vs B.
// Layout: DIR/<scenario>/<case>/<label>/run<N>/ holding
//
//	meta            key=value: hub and spoke versions, seconds, ...
//	hub.<i>.log     one per hub process (a restart starts the next), with -stats lines
//	spoke.<i>.log   the same for the spoke
//	traffic.json    iperf3 --json, or flow-client's result
//	hub.samples     abtool sample: unix-ns pid rss-KiB cpu-ticks
//	spoke.samples
//
// Labels A and B are the two versions; mixed-version runs have their own labels.

import (
	"bufio"
	"encoding/json"
	"flag"
	"fmt"
	"math"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
)

// run is one run's figures. A counter that a version's stats line lacks is NaN.
type run struct {
	meta        map[string]string
	mbps        float64 // traffic throughput
	appLoss     float64 // traffic loss in percent (UDP); NaN for TCP
	gapMs       float64 // flow: longest time with nothing received; NaN otherwise
	trafficErr  string  // the traffic tool's error, if any
	hub, spoke  map[string]float64
	rssH, rssS  float64 // peak MiB
	cpuH, cpuS  float64 // percent of one CPU
	rssTrend    [2]float64
	trendWindow float64 // hours of samples the trend covers
}

func report(args []string) {
	fs := flag.NewFlagSet("report", flag.ExitOnError)
	check(fs.Parse(args))
	if fs.NArg() != 1 {
		fmt.Fprintln(os.Stderr, "usage: abtool report DIR")
		os.Exit(2)
	}
	dir := fs.Arg(0)
	metas, err := filepath.Glob(filepath.Join(dir, "*", "*", "*", "run*", "meta"))
	check(err)
	// scenario → case → label → runs
	all := map[string]map[string]map[string][]run{}
	for _, m := range metas {
		rd := filepath.Dir(m)
		rel, _ := filepath.Rel(dir, rd)
		p := strings.Split(rel, string(filepath.Separator))
		sc, cs, lb := p[0], p[1], p[2]
		if all[sc] == nil {
			all[sc] = map[string]map[string][]run{}
		}
		if all[sc][cs] == nil {
			all[sc][cs] = map[string][]run{}
		}
		all[sc][cs][lb] = append(all[sc][cs][lb], readRun(rd))
	}
	w := bufio.NewWriter(os.Stdout)
	defer w.Flush()
	fmt.Fprintf(w, "# A/B report: %s\n\n", dir)
	fmt.Fprintln(w, "Each figure is the median over runs, with [min–max] when there is more than one run. h/s: hub/spoke.")
	fmt.Fprintln(w, "unrecovered, lost and rebuilt are the spoke's (the downstream direction, which carries the parity), in percent of the wire packets it expected: runs carry different amounts of traffic.")
	fmt.Fprintln(w)
	for _, sc := range sortedKeys(all) {
		fmt.Fprintf(w, "## %s\n\n", sc)
		fmt.Fprintln(w, "| case | label | runs | Mbit/s | app loss % | longest gap ms | unrecovered % | lost % | rebuilt % | codec-limited h/s | rx-limited h/s | session-limited | session-rate-limited | bad h/s | peak RSS MiB h/s | CPU % h/s | check |")
		fmt.Fprintln(w, "|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|")
		for _, cs := range sortedKeys(all[sc]) {
			labels := all[sc][cs]
			for _, lb := range sortedKeys(labels) {
				rs := labels[lb]
				fmt.Fprintf(w, "| %s | %s | %d | %s | %s | %s | %s | %s | %s | %s | %s | %s | %s | %s | %s | %s | %s |\n",
					cs, lb, len(rs),
					stat(rs, func(r run) float64 { return r.mbps }, "%.1f"),
					stat(rs, func(r run) float64 { return r.appLoss }, "%.2f"),
					stat(rs, func(r run) float64 { return r.gapMs }, "%.0f"),
					stat(rs, spokeRate("unrecovered"), "%.3f"),
					stat(rs, spokeRate("lost"), "%.3f"),
					stat(rs, spokeRate("rebuilt"), "%.3f"),
					pair(rs, "codec-limited"),
					pair(rs, "rx-limited"),
					stat(rs, hub("session-limited"), "%.0f"),
					stat(rs, hub("session-rate-limited"), "%.0f"),
					pair(rs, "bad"),
					stat(rs, func(r run) float64 { return r.rssH }, "%.1f")+" / "+stat(rs, func(r run) float64 { return r.rssS }, "%.1f"),
					stat(rs, func(r run) float64 { return r.cpuH }, "%.1f")+" / "+stat(rs, func(r run) float64 { return r.cpuS }, "%.1f"),
					verdict(all, sc, cs, lb))
			}
		}
		if errs := trafficErrors(all[sc]); errs != "" {
			fmt.Fprintf(w, "\nTraffic errors: %s\n", errs)
		}
		fmt.Fprintln(w)
	}
}

func readRun(rd string) run {
	r := run{meta: map[string]string{}, appLoss: math.NaN(), gapMs: math.NaN()}
	if b, err := os.ReadFile(filepath.Join(rd, "meta")); err == nil {
		for _, l := range strings.Split(string(b), "\n") {
			if k, v, ok := strings.Cut(l, "="); ok {
				r.meta[k] = v
			}
		}
	}
	r.hub = sumLogs(filepath.Join(rd, "hub.*.log"))
	r.spoke = sumLogs(filepath.Join(rd, "spoke.*.log"))
	r.mbps, r.appLoss, r.gapMs, r.trafficErr = readTraffic(filepath.Join(rd, "traffic.json"))
	r.rssH, r.cpuH, r.rssTrend[0], r.trendWindow = readSamples(filepath.Join(rd, "hub.samples"))
	r.rssS, r.cpuS, r.rssTrend[1], _ = readSamples(filepath.Join(rd, "spoke.samples"))
	return r
}

// sumLogs adds up the last stats line of each process's log: the counters are per process.
func sumLogs(glob string) map[string]float64 {
	files, _ := filepath.Glob(glob)
	tot := map[string]float64{}
	for _, f := range files {
		b, err := os.ReadFile(f)
		if err != nil {
			continue
		}
		var last string
		for _, l := range strings.Split(string(b), "\n") {
			if strings.Contains(l, " delivered ") && strings.Contains(l, "wire expected") {
				last = l
			}
		}
		for k, v := range parseStats(last) {
			tot[k] += v
		}
	}
	return tot
}

// parseStats takes every "name number" pair of a stats line; the first of a name wins.
func parseStats(line string) map[string]float64 {
	m := map[string]float64{}
	f := strings.Fields(line)
	for i := 0; i+1 < len(f); i++ {
		name := strings.TrimLeft(f[i], "(")
		if name == "" || (name[0] >= '0' && name[0] <= '9') {
			continue
		}
		v, err := strconv.ParseFloat(strings.TrimRight(f[i+1], ")"), 64)
		if err != nil {
			continue
		}
		if _, ok := m[name]; !ok {
			m[name] = v
		}
	}
	return m
}

func readTraffic(path string) (mbps, loss, gap float64, errMsg string) {
	loss, gap = math.NaN(), math.NaN()
	b, err := os.ReadFile(path)
	if err != nil {
		return 0, loss, gap, "no traffic result"
	}
	var j struct {
		Error string `json:"error"`
		End   *struct {
			SumReceived *struct {
				Bps float64 `json:"bits_per_second"`
			} `json:"sum_received"`
			Sum *struct {
				Bps         float64 `json:"bits_per_second"`
				LostPercent float64 `json:"lost_percent"`
				Packets     float64 `json:"packets"`
			} `json:"sum"`
		} `json:"end"`
		// flow-client
		Bps      *float64 `json:"bits_per_second"`
		Expected float64  `json:"expected"`
		Lost     float64  `json:"lost"`
		Gap      float64  `json:"longest_gap_ms"`
	}
	if err := json.Unmarshal(b, &j); err != nil {
		return 0, loss, gap, "unreadable traffic result"
	}
	switch {
	case j.Bps != nil:
		mbps = *j.Bps / 1e6
		gap = j.Gap
		if j.Expected > 0 {
			loss = 100 * j.Lost / j.Expected
		} else {
			errMsg = "flow: nothing received"
		}
	case j.End != nil && j.End.Sum != nil && j.End.Sum.Packets > 0: // UDP
		mbps = j.End.Sum.Bps / 1e6
		loss = j.End.Sum.LostPercent
	case j.End != nil && j.End.SumReceived != nil: // TCP
		mbps = j.End.SumReceived.Bps / 1e6
	}
	if j.Error != "" {
		errMsg = j.Error
	}
	return mbps, loss, gap, errMsg
}

// readSamples gives the peak RSS (MiB), the CPU use (percent of one CPU, summed over the
// processes sampled) and the RSS trend: the change, in MiB, from the mean of the samples'
// second quarter to the mean of the last quarter (the first quarter is warm-up), and the
// hours the samples span.
func readSamples(path string) (peak, cpu, trend, hours float64) {
	f, err := os.Open(path)
	if err != nil {
		return math.NaN(), math.NaN(), math.NaN(), 0
	}
	defer f.Close()
	type span struct{ t0, t1, c0, c1 float64 }
	pids := map[string]*span{}
	var t0, t1 float64
	first := true
	var ts, rss []float64 // total RSS over the processes alive at each sample time
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		fl := strings.Fields(sc.Text())
		if len(fl) != 4 {
			continue
		}
		t, _ := strconv.ParseFloat(fl[0], 64)
		t /= 1e9
		kb, _ := strconv.ParseFloat(fl[2], 64)
		ticks, _ := strconv.ParseFloat(fl[3], 64)
		if first {
			t0, first = t, false
		}
		t1 = t
		peak = max(peak, kb/1024)
		s := pids[fl[1]]
		if s == nil {
			s = &span{t0: t, c0: ticks}
			pids[fl[1]] = s
		}
		s.t1, s.c1 = t, ticks
		if n := len(ts); n > 0 && ts[n-1] == t {
			rss[n-1] += kb / 1024
		} else {
			ts = append(ts, t)
			rss = append(rss, kb/1024)
		}
	}
	if t1 > t0 {
		var ticks float64
		for _, s := range pids {
			ticks += s.c1 - s.c0
		}
		cpu = ticks / (t1 - t0) // USER_HZ 100: ticks per second = percent
	}
	trend = math.NaN()
	if n := len(rss); n >= 8 {
		trend = mean(rss[3*n/4:]) - mean(rss[n/4:n/2])
	}
	return peak, cpu, trend, (t1 - t0) / 3600
}

func mean(v []float64) float64 {
	var s float64
	for _, x := range v {
		s += x
	}
	return s / float64(len(v))
}

func spoke(k string) func(run) float64 { return func(r run) float64 { return get(r.spoke, k) } }
func hub(k string) func(run) float64   { return func(r run) float64 { return get(r.hub, k) } }

// spokeRate is a spoke counter in percent of the wire packets the spoke expected.
func spokeRate(k string) func(run) float64 {
	return func(r run) float64 {
		e := get(r.spoke, "expected")
		if !(e > 0) {
			return math.NaN()
		}
		return 100 * get(r.spoke, k) / e
	}
}

func get(m map[string]float64, k string) float64 {
	if v, ok := m[k]; ok {
		return v
	}
	return math.NaN()
}

// med returns the median, min and max of the runs' values, NaN ones left out.
func med(rs []run, f func(run) float64) (md, lo, hi float64, n int) {
	var v []float64
	for _, r := range rs {
		if x := f(r); !math.IsNaN(x) {
			v = append(v, x)
		}
	}
	if len(v) == 0 {
		return math.NaN(), math.NaN(), math.NaN(), 0
	}
	sort.Float64s(v)
	md = v[len(v)/2]
	if len(v)%2 == 0 {
		md = (v[len(v)/2-1] + v[len(v)/2]) / 2
	}
	return md, v[0], v[len(v)-1], len(v)
}

func stat(rs []run, f func(run) float64, format string) string {
	md, lo, hi, n := med(rs, f)
	switch {
	case n == 0:
		return "–"
	case n == 1 || lo == hi:
		return fmt.Sprintf(format, md)
	}
	return fmt.Sprintf(format+" ["+format+"–"+format+"]", md, lo, hi)
}

func pair(rs []run, k string) string {
	return stat(rs, hub(k), "%.0f") + " / " + stat(rs, spoke(k), "%.0f")
}

// verdict applies the pass criteria of issue #73 to label B of a case (and to the soak).
func verdict(all map[string]map[string]map[string][]run, sc, cs, lb string) string {
	labels := all[sc][cs]
	rs := labels[lb]
	var fails []string
	if sc == "soak" {
		for side, i := range map[string]int{"hub": 0, "spoke": 1} {
			md, _, _, n := med(rs, func(r run) float64 { return r.rssTrend[i] })
			if n > 0 {
				pk, _, _, _ := med(rs, func(r run) float64 { return []float64{r.rssH, r.rssS}[i] })
				if md > 1+0.05*pk {
					fails = append(fails, fmt.Sprintf("%s RSS grew %.1f MiB", side, md))
				}
			}
		}
		return outcome(fails)
	}
	if lb != "B" {
		return ""
	}
	hostile := sc == "hostile"
	// legitimate traffic only: every limit counter 0 (under hostile load, the hub's count the attacker)
	for _, k := range []string{"codec-limited", "rx-limited", "session-limited", "session-rate-limited"} {
		sides := []func(string) func(run) float64{hub, spoke}
		if hostile {
			sides = sides[1:]
		}
		for _, side := range sides {
			if _, hi, _, n := med(rs, side(k)); n > 0 && hi > 0 {
				fails = append(fails, k+" > 0")
				break
			}
		}
	}
	a, ok := labels["A"]
	if ok {
		bt, _, _, nb := med(rs, func(r run) float64 { return r.mbps })
		at, _, _, na := med(a, func(r run) float64 { return r.mbps })
		if nb > 0 && na > 0 && bt < 0.95*at {
			fails = append(fails, fmt.Sprintf("throughput %.0f%% of A", 100*bt/at))
		}
		bu, blo, bhi, nb := med(rs, spokeRate("unrecovered"))
		au, alo, ahi, na := med(a, spokeRate("unrecovered"))
		if nb > 0 && na > 0 && bu > au+max(ahi-alo, bhi-blo) {
			fails = append(fails, "unrecovered above A")
		}
	}
	if hostile {
		// B within 5 % of its own steady state under the same loss profile (meta baseline)
		if st, ok := all[rs[0].meta["baseline"]][cs]["B"]; ok {
			bt, _, _, nb := med(rs, func(r run) float64 { return r.mbps })
			sb, _, _, ns := med(st, func(r run) float64 { return r.mbps })
			if nb > 0 && ns > 0 && bt < 0.95*sb {
				fails = append(fails, fmt.Sprintf("throughput %.0f%% of steady", 100*bt/sb))
			}
		}
	}
	for _, r := range rs {
		if r.trafficErr != "" {
			fails = append(fails, "traffic error")
			break
		}
	}
	return outcome(fails)
}

func outcome(fails []string) string {
	if len(fails) == 0 {
		return "pass"
	}
	return "**FAIL**: " + strings.Join(fails, "; ")
}

func trafficErrors(cases map[string]map[string][]run) string {
	var out []string
	for _, cs := range sortedKeys(cases) {
		for _, lb := range sortedKeys(cases[cs]) {
			for i, r := range cases[cs][lb] {
				if r.trafficErr != "" {
					out = append(out, fmt.Sprintf("%s/%s run %d: %s", cs, lb, i+1, r.trafficErr))
				}
			}
		}
	}
	return strings.Join(out, "; ")
}

func sortedKeys[V any](m map[string]V) []string {
	k := make([]string, 0, len(m))
	for s := range m {
		k = append(k, s)
	}
	sort.Strings(k)
	return k
}
