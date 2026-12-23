package main

// report turns a bench/ab.sh results directory into one Markdown table per scenario, A vs B,
// with the pass criteria of issue #73 in a check column.
// Layout: DIR/<scenario>/<case>/<label>/run<N>/ holding
//
//	meta            key=value: mode, runs expected, versions, leg, action and its time, ...
//	hub.<i>.log     one per hub process (a restart starts the next), with -stats lines
//	spoke.<i>.log   the same for the spoke
//	traffic.json    iperf3 --json, or flow-client's result
//	traffic.status  the traffic client's exit status
//	hub.samples     abtool sample: unix-ns pid rss-KiB cpu-ticks
//	spoke.samples
//
// Labels A and B are the two versions; mixed-version runs have their own labels. A check is
// one of pass, FAIL (a criterion not met) or INCOMPLETE (the evidence the criterion needs is
// missing: a run, a traffic result, a counter, samples). In MODE=quick it is a smoke check.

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
	meta       map[string]string
	mbps       float64 // traffic throughput over the measurement window
	appLoss    float64 // traffic loss in percent (UDP); NaN for TCP
	gapMs      float64 // flow: longest time with nothing received between packets
	leadMs     float64 // flow: start to first packet
	trailMs    float64 // flow: last packet to end
	resumeMs   float64 // restart/redial: from the action to the first delivery after it; NaN if none
	resumed    bool    // restart/redial: delivery resumed and lasted to the end of the run
	trafficErr string  // the traffic tool's error or exit status, if any
	hub, spoke map[string]float64
	rssH, rssS float64 // peak MiB
	cpuH, cpuS float64 // percent of one CPU
	rssTrend   [2]float64
	samples    [2]int     // sample times, hub and spoke
	sampleH    [2]float64 // hours the samples span, hub and spoke
}

func report(args []string) {
	fs := flag.NewFlagSet("report", flag.ExitOnError)
	check(fs.Parse(args))
	if fs.NArg() != 1 {
		fmt.Fprintln(os.Stderr, "usage: abtool report DIR")
		os.Exit(2)
	}
	dir := fs.Arg(0)
	all := load(dir)
	quick := false
	for _, cases := range all {
		for _, labels := range cases {
			for _, rs := range labels {
				for _, r := range rs {
					quick = quick || r.meta["mode"] == "quick"
				}
			}
		}
	}
	// checks first, for the summary
	checks := map[string]string{}
	count := map[string]int{}
	for _, sc := range sortedKeys(all) {
		for _, cs := range sortedKeys(all[sc]) {
			for _, lb := range sortedKeys(all[sc][cs]) {
				v := verdict(all, sc, cs, lb)
				checks[sc+"/"+cs+"/"+lb] = v
				switch {
				case v == "":
				case v == "pass":
					count["pass"]++
				case strings.HasPrefix(v, "**INCOMPLETE"):
					count["incomplete"]++
				default:
					count["fail"]++
				}
			}
		}
	}
	w := bufio.NewWriter(os.Stdout)
	defer w.Flush()
	fmt.Fprintf(w, "# A/B report: %s\n\n", dir)
	if quick {
		fmt.Fprintln(w, "**MODE=quick: a smoke check of the harness, not the release gate.** One run per case has no run-to-run spread, so a check here is a signal only.")
		fmt.Fprintln(w)
	}
	fmt.Fprintf(w, "Checks: %d pass, %d FAIL, %d INCOMPLETE.\n\n", count["pass"], count["fail"], count["incomplete"])
	fmt.Fprintln(w, "Each figure is the median over runs, with [min–max] when there is more than one run. h/s: hub/spoke.")
	fmt.Fprintln(w, "unrecovered and rebuilt are the spoke's (the downstream direction, which carries the parity), in percent of the data packets it should have delivered (delivered + rebuilt + unrecovered); lost is in percent of the wire packets (data and parity) it expected, a diagnostic. resume: from the restart or redial to the first delivery after it.")
	fmt.Fprintln(w)
	for _, sc := range sortedKeys(all) {
		fmt.Fprintf(w, "## %s\n\n", sc)
		fmt.Fprintln(w, "| case | label | runs | Mbit/s | app loss % | longest gap ms | resume ms | unrecovered % data | rebuilt % data | lost % wire | codec-limited h/s | rx-limited h/s | session-limited | session-rate-limited | bad h/s | reports h/s | peak RSS MiB h/s | CPU % h/s | check |")
		fmt.Fprintln(w, "|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|")
		for _, cs := range sortedKeys(all[sc]) {
			labels := all[sc][cs]
			for _, lb := range sortedKeys(labels) {
				rs := labels[lb]
				v := checks[sc+"/"+cs+"/"+lb]
				if quick && v != "" {
					v = "smoke " + v
				}
				fmt.Fprintf(w, "| %s | %s | %d | %s | %s | %s | %s | %s | %s | %s | %s | %s | %s | %s | %s | %s | %s | %s | %s |\n",
					cs, lb, len(rs),
					stat(rs, func(r run) float64 { return r.mbps }, "%.1f"),
					stat(rs, func(r run) float64 { return r.appLoss }, "%.2f"),
					stat(rs, func(r run) float64 { return r.gapMs }, "%.0f"),
					stat(rs, func(r run) float64 { return r.resumeMs }, "%.0f"),
					stat(rs, dataRate("unrecovered"), "%.3f"),
					stat(rs, dataRate("rebuilt"), "%.3f"),
					stat(rs, wireRate("lost"), "%.3f"),
					pair(rs, "codec-limited"),
					pair(rs, "rx-limited"),
					stat(rs, hub("session-limited"), "%.0f"),
					stat(rs, hub("session-rate-limited"), "%.0f"),
					pair(rs, "bad"),
					pair(rs, "reports"),
					stat(rs, func(r run) float64 { return r.rssH }, "%.1f")+" / "+stat(rs, func(r run) float64 { return r.rssS }, "%.1f"),
					stat(rs, func(r run) float64 { return r.cpuH }, "%.1f")+" / "+stat(rs, func(r run) float64 { return r.cpuS }, "%.1f"),
					v)
			}
		}
		if errs := trafficErrors(all[sc]); errs != "" {
			fmt.Fprintf(w, "\nTraffic errors: %s\n", errs)
		}
		fmt.Fprintln(w)
	}
}

// load reads every run: scenario → case → label → runs.
func load(dir string) map[string]map[string]map[string][]run {
	metas, err := filepath.Glob(filepath.Join(dir, "*", "*", "*", "run*", "meta"))
	check(err)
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
	return all
}

func readRun(rd string) run {
	r := run{meta: map[string]string{}}
	if b, err := os.ReadFile(filepath.Join(rd, "meta")); err == nil {
		for _, l := range strings.Split(string(b), "\n") {
			if k, v, ok := strings.Cut(l, "="); ok {
				r.meta[k] = v
			}
		}
	}
	r.hub = sumLogs(filepath.Join(rd, "hub.*.log"))
	r.spoke = sumLogs(filepath.Join(rd, "spoke.*.log"))
	t := readTraffic(filepath.Join(rd, "traffic.json"))
	r.mbps, r.appLoss, r.gapMs, r.leadMs, r.trailMs, r.trafficErr = t.mbps, t.loss, t.gap, t.lead, t.trail, t.err
	if b, err := os.ReadFile(filepath.Join(rd, "traffic.status")); err != nil {
		if r.trafficErr == "" {
			r.trafficErr = "no traffic exit status"
		}
	} else if st := strings.TrimSpace(string(b)); st != "0" && r.trafficErr == "" {
		r.trafficErr = "traffic client exited with status " + st
	}
	r.resumeMs, r.resumed = math.NaN(), false
	if at, err := strconv.ParseInt(r.meta["action_at_ns"], 10, 64); err == nil {
		r.resumeMs, r.resumed = t.resume(at, r.meta)
	}
	r.rssH, r.cpuH, r.rssTrend[0], r.sampleH[0], r.samples[0] = readSamples(filepath.Join(rd, "hub.samples"))
	r.rssS, r.cpuS, r.rssTrend[1], r.sampleH[1], r.samples[1] = readSamples(filepath.Join(rd, "spoke.samples"))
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

// traffic is a traffic result: flow-client's, or iperf3's.
type traffic struct {
	mbps, loss, gap, lead, trail float64
	err                          string
	// flow: packets per bucket from startNs; iperf: bytes per interval from the traffic start
	startNs   int64
	bucketMs  float64
	timeline  []float64
	intervals []iperfInterval
}

type iperfInterval struct{ start, end, bytes float64 }

func readTraffic(path string) traffic {
	t := traffic{loss: math.NaN(), gap: math.NaN(), lead: math.NaN(), trail: math.NaN()}
	b, err := os.ReadFile(path)
	if err != nil {
		t.err = "no traffic result"
		return t
	}
	var j struct {
		Error string `json:"error"`
		End   *struct {
			SumReceived *struct {
				Bps *float64 `json:"bits_per_second"`
			} `json:"sum_received"`
		} `json:"end"`
		Intervals []struct {
			Sum struct {
				Start float64 `json:"start"`
				End   float64 `json:"end"`
				Bytes float64 `json:"bytes"`
			} `json:"sum"`
		} `json:"intervals"`
		// flow-client
		Bps        *float64  `json:"bits_per_second"`
		Expected   float64   `json:"expected"`
		Lost       float64   `json:"lost"`
		Gap        float64   `json:"longest_gap_ms"`
		Lead       float64   `json:"leading_gap_ms"`
		Trail      float64   `json:"trailing_gap_ms"`
		StartNs    int64     `json:"start_ns"`
		TimelineMs float64   `json:"timeline_ms"`
		Timeline   []float64 `json:"timeline"`
	}
	if err := json.Unmarshal(b, &j); err != nil {
		t.err = "unreadable traffic result"
		return t
	}
	switch {
	case j.Bps != nil:
		t.mbps, t.gap, t.lead, t.trail = *j.Bps/1e6, j.Gap, j.Lead, j.Trail
		t.startNs, t.bucketMs, t.timeline = j.StartNs, j.TimelineMs, j.Timeline
		if j.Expected > 0 {
			t.loss = 100 * j.Lost / j.Expected
		} else {
			t.err = "flow: nothing received"
		}
	case j.End != nil && j.End.SumReceived != nil && j.End.SumReceived.Bps != nil: // TCP
		t.mbps = *j.End.SumReceived.Bps / 1e6
		for _, iv := range j.Intervals {
			t.intervals = append(t.intervals, iperfInterval{iv.Sum.Start, iv.Sum.End, iv.Sum.Bytes})
		}
	default:
		t.err = "no throughput in the traffic result"
	}
	if j.Error != "" {
		t.err = j.Error
	}
	return t
}

// resume finds when delivery came back after an action at atNs (unix ns, the containers'
// clock): the time to the first delivery after it, and whether delivery then lasted to the end
// (flow: the trailing gap under 2 s; iperf: bytes in the run's last quarter). iperf's intervals
// are placed from meta traffic_start_ns, the moment the client was launched (within its connect
// time of iperf's own start).
func (t traffic) resume(atNs int64, meta map[string]string) (ms float64, ok bool) {
	switch {
	case t.timeline != nil && t.bucketMs > 0:
		off := float64(atNs-t.startNs) / 1e6
		for i, n := range t.timeline {
			// the first bucket that starts after the action (the one it fell in may hold packets
			// from before it), so the figure is up to one bucket late
			if b := float64(i) * t.bucketMs; b >= off && n > 0 {
				return b - off, t.trail < 2000
			}
		}
	case t.intervals != nil:
		start, err := strconv.ParseInt(meta["traffic_start_ns"], 10, 64)
		if err != nil {
			return math.NaN(), false
		}
		off := float64(atNs-start) / 1e9
		end := t.intervals[len(t.intervals)-1].end
		var lastQ float64
		for _, iv := range t.intervals {
			if iv.start >= 0.75*end {
				lastQ += iv.bytes
			}
		}
		for _, iv := range t.intervals {
			if iv.start >= off && iv.bytes > 0 {
				return (iv.start - off) * 1000, lastQ > 0
			}
		}
	}
	return math.NaN(), false
}

// readSamples gives the peak RSS (MiB), the CPU use (percent of one CPU, summed over the
// processes sampled), the RSS trend (the change, in MiB, from the mean of the samples' second
// quarter to the mean of the last quarter; the first quarter is warm-up), the hours the samples
// span and the number of sample times.
func readSamples(path string) (peak, cpu, trend, hours float64, n int) {
	f, err := os.Open(path)
	if err != nil {
		return math.NaN(), math.NaN(), math.NaN(), 0, 0
	}
	defer f.Close()
	type span struct{ c0, c1 float64 }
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
			s = &span{c0: ticks}
			pids[fl[1]] = s
		}
		s.c1 = ticks
		if k := len(ts); k > 0 && ts[k-1] == t {
			rss[k-1] += kb / 1024
		} else {
			ts = append(ts, t)
			rss = append(rss, kb/1024)
		}
	}
	if first {
		return math.NaN(), math.NaN(), math.NaN(), 0, 0
	}
	cpu = math.NaN()
	if t1 > t0 {
		var ticks float64
		for _, s := range pids {
			ticks += s.c1 - s.c0
		}
		cpu = ticks / (t1 - t0) // USER_HZ 100: ticks per second = percent
	}
	trend = math.NaN()
	if k := len(rss); k >= 8 {
		trend = mean(rss[3*k/4:]) - mean(rss[k/4:k/2])
	}
	return peak, cpu, trend, (t1 - t0) / 3600, len(ts)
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

// dataRate is a spoke counter in percent of the data packets the spoke should have delivered:
// delivered + rebuilt + unrecovered. Parity is not in it, so sending more parity does not lower
// the rate.
func dataRate(k string) func(run) float64 {
	return func(r run) float64 {
		d := get(r.spoke, "delivered") + get(r.spoke, "rebuilt") + get(r.spoke, "unrecovered")
		if !(d > 0) {
			return math.NaN()
		}
		return 100 * get(r.spoke, k) / d
	}
}

// wireRate is a spoke counter in percent of the wire packets (data and parity) it expected.
func wireRate(k string) func(run) float64 {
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

// evidence collects what a check needs but lacks.
type evidence []string

func (e *evidence) need(ok bool, what string) {
	if !ok {
		*e = append(*e, what)
	}
}

// runsOK requires the expected number of runs (meta runs_expected), each with a valid traffic
// result and the counters every version logs.
func (e *evidence) runsOK(lb string, rs []run) {
	want, _ := strconv.Atoi(firstMeta(rs, "runs_expected"))
	e.need(len(rs) > 0 && len(rs) >= want, fmt.Sprintf("%s: %d of %d runs", lb, len(rs), want))
	for i, r := range rs {
		e.need(r.trafficErr == "", fmt.Sprintf("%s run %d traffic", lb, i+1))
		for _, k := range []string{"expected", "delivered", "rebuilt", "unrecovered", "bad", "reports"} {
			e.need(!math.IsNaN(get(r.spoke, k)), fmt.Sprintf("%s run %d spoke %s", lb, i+1, k))
		}
		for _, k := range []string{"delivered", "bad", "reports"} {
			e.need(!math.IsNaN(get(r.hub, k)), fmt.Sprintf("%s run %d hub %s", lb, i+1, k))
		}
	}
}

func firstMeta(rs []run, k string) string {
	for _, r := range rs {
		if v := r.meta[k]; v != "" {
			return v
		}
	}
	return ""
}

// allRuns reports whether f holds for every run.
func allRuns(rs []run, f func(run) bool) bool {
	for _, r := range rs {
		if !f(r) {
			return false
		}
	}
	return true
}

// verdict applies the pass criteria of issue #73: to label B of an A/B case, to every mixed-
// version label, and to every soak label. Other rows (A) have none.
func verdict(all map[string]map[string]map[string][]run, sc, cs, lb string) string {
	labels := all[sc][cs]
	rs := labels[lb]
	var miss evidence
	var fails []string
	switch {
	case sc == "soak":
		miss.runsOK(lb, rs)
		secs, _ := strconv.ParseFloat(firstMeta(rs, "seconds"), 64)
		for i, side := range []string{"hub", "spoke"} {
			for k, r := range rs {
				miss.need(r.samples[i] >= 8 && r.sampleH[i]*3600 >= 0.9*secs-120 && !math.IsNaN(r.rssTrend[i]),
					fmt.Sprintf("run %d %s samples (%d over %.0f of %.0f s)", k+1, side, r.samples[i], r.sampleH[i]*3600, secs))
				pk := []float64{r.rssH, r.rssS}[i]
				if g := r.rssTrend[i]; g > 1+0.05*pk {
					fails = append(fails, fmt.Sprintf("%s RSS grew %.1f MiB", side, g))
				}
			}
		}
		return outcome(miss, fails)
	case sc == "mixed":
		return mixedVerdict(lb, rs)
	case lb != "B":
		return ""
	}
	a := labels["A"]
	miss.runsOK("A", a)
	miss.runsOK("B", rs)
	udp := strings.HasPrefix(strings.TrimPrefix(strings.TrimPrefix(cs, "hub-"), "spoke-"), "udp")
	limits := []string{"codec-limited", "rx-limited"}
	for i, r := range rs {
		for _, k := range limits {
			miss.need(!math.IsNaN(get(r.hub, k)) && !math.IsNaN(get(r.spoke, k)), fmt.Sprintf("B run %d %s", i+1, k))
		}
		if udp {
			for _, k := range []string{"session-limited", "session-rate-limited"} {
				miss.need(!math.IsNaN(get(r.hub, k)), fmt.Sprintf("B run %d hub %s", i+1, k))
			}
		}
	}
	hostile := sc == "hostile"
	// legitimate traffic only: every limit counter 0 in every run (under hostile load the hub's
	// count the attacker, so only the spoke's are checked)
	for _, k := range append(limits, "session-limited", "session-rate-limited") {
		sides := []func(string) func(run) float64{hub, spoke}
		if hostile {
			sides = sides[1:]
		}
		for _, side := range sides {
			if _, _, hi, n := med(rs, side(k)); n > 0 && hi > 0 {
				fails = append(fails, k+" > 0")
				break
			}
		}
	}
	bt, _, _, nb := med(rs, func(r run) float64 { return r.mbps })
	at, _, _, na := med(a, func(r run) float64 { return r.mbps })
	if nb > 0 && na > 0 && bt < 0.95*at {
		fails = append(fails, fmt.Sprintf("throughput %.0f%% of A", 100*bt/at))
	}
	bu, blo, bhi, nb := med(rs, dataRate("unrecovered"))
	au, alo, ahi, na := med(a, dataRate("unrecovered"))
	if nb > 0 && na > 0 && bu > au+max(ahi-alo, bhi-blo) {
		fails = append(fails, "unrecovered above A")
	}
	if hostile {
		// B within 5 % of its own steady state under the same loss profile (meta baseline)
		st := all[firstMeta(rs, "baseline")][cs]["B"]
		sb, _, _, ns := med(st, func(r run) float64 { return r.mbps })
		miss.need(ns > 0, "B steady baseline "+firstMeta(rs, "baseline")+"/"+cs)
		if nb > 0 && ns > 0 && bt < 0.95*sb {
			fails = append(fails, fmt.Sprintf("throughput %.0f%% of steady", 100*bt/sb))
		}
	}
	if sc == "restart" || sc == "redial" {
		for i, r := range rs {
			miss.need(r.meta["action_at_ns"] != "", fmt.Sprintf("B run %d action time", i+1))
		}
		if !allRuns(rs, func(r run) bool { return r.resumed }) {
			fails = append(fails, "delivery did not resume to the end")
		}
	}
	return outcome(miss, fails)
}

// mixedVerdict checks a mixed-version run: the transfer works, and the reports behave as the
// README says. The B side always takes A's 7-byte reports. Without -report-target, A takes B's
// too. With it, A drops every one (reports stays 0): over TUN it counts each as bad; in UDP
// mode with -k the unwrap rejects it and bad stays 0.
func mixedVerdict(lb string, rs []run) string {
	var miss evidence
	miss.runsOK(lb, rs)
	var fails []string
	aSide, bSide := spoke, hub
	if strings.HasPrefix(lb, "hubA") {
		aSide, bSide = hub, spoke
	}
	rt := strings.HasSuffix(lb, "-rt")
	tun := firstMeta(rs, "leg") == "tun"
	if !allRuns(rs, func(r run) bool { return r.mbps > 0 }) {
		fails = append(fails, "no throughput")
	}
	if !allRuns(rs, func(r run) bool { return bSide("reports")(r) > 0 && bSide("bad")(r) == 0 }) {
		fails = append(fails, "B side: reports not taken")
	}
	switch {
	case !rt:
		if !allRuns(rs, func(r run) bool { return aSide("reports")(r) > 0 && aSide("bad")(r) == 0 }) {
			fails = append(fails, "A side: reports not taken")
		}
	case tun:
		if !allRuns(rs, func(r run) bool { return aSide("reports")(r) == 0 && aSide("bad")(r) > 0 }) {
			fails = append(fails, "A side: tReportT not counted as bad (TUN)")
		}
	default:
		if !allRuns(rs, func(r run) bool { return aSide("reports")(r) == 0 && aSide("bad")(r) == 0 }) {
			fails = append(fails, "A side: tReportT not dropped uncounted (UDP, -k)")
		}
	}
	return outcome(miss, fails)
}

func outcome(miss evidence, fails []string) string {
	var out []string
	if len(miss) > 0 {
		const most = 4
		m := miss
		more := ""
		if len(m) > most {
			m, more = m[:most], fmt.Sprintf(" (+%d more)", len(miss)-most)
		}
		out = append(out, "**INCOMPLETE**: "+strings.Join(m, ", ")+more)
	}
	if len(fails) > 0 {
		out = append(out, "**FAIL**: "+strings.Join(fails, "; "))
	}
	if len(out) == 0 {
		return "pass"
	}
	return strings.Join(out, " ")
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
