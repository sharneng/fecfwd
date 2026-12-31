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
	"cmp"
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
	pl := loadPlan(dir)
	all := rows(load(dir), pl)
	quick := pl.mode == "quick"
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
				v := verdict(all, pl, sc, cs, lb)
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
	if !pl.ok {
		count["incomplete"]++ // the plan itself: without it, nothing shows what is missing
	}
	w := bufio.NewWriter(os.Stdout)
	defer w.Flush()
	fmt.Fprintf(w, "# A/B report: %s\n\n", dir)
	if quick {
		fmt.Fprintln(w, "**MODE=quick: a smoke check of the harness, not the release gate.** With the quick default of one run per case there is no run-to-run spread, so a check here is a signal only.")
		fmt.Fprintln(w)
	}
	found := 0
	for _, cases := range all {
		for _, labels := range cases {
			for _, rs := range labels {
				found += len(rs)
			}
		}
	}
	switch {
	case !pl.ok:
		fmt.Fprintf(w, "**%s (OUT/plan): every check is INCOMPLETE,** and missing rows can't be listed. Runs found: %d.\n\n", pl.why, found)
	case pl.subset != "":
		fmt.Fprintf(w, "**Subset run:** %s. Runs planned: %d; found: %d.\n\n", pl.subset, pl.total, found)
	default:
		fmt.Fprintf(w, "Runs planned: %d (MODE=%s defaults); found: %d.\n\n", pl.total, pl.mode, found)
	}
	if t := optionTable(all); t != "" {
		fmt.Fprintln(w, t)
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

// plan is what the harness set out to run (OUT/plan): an ID that every run's meta carries, the
// mode, and each run with its window. It is ok only when complete: an id, a mode, at least one
// run, no duplicate, and the closing "end N" with N the number of runs.
type plan struct {
	ok               bool
	why              string // when not ok
	id, mode, subset string
	runs             map[string]int    // "scenario/case/label" → runs
	secs             map[string]string // "scenario/case/label/N" → seconds
	total            int
}

func loadPlan(dir string) plan {
	p := plan{runs: map[string]int{}, secs: map[string]string{}}
	b, err := os.ReadFile(filepath.Join(dir, "plan"))
	if err != nil {
		p.why = "no run plan"
		return p
	}
	end := -1
	for _, l := range strings.Split(string(b), "\n") {
		f := strings.Fields(l)
		switch {
		case strings.HasPrefix(l, "id="):
			p.id = strings.TrimPrefix(l, "id=")
		case strings.HasPrefix(l, "mode="):
			p.mode = strings.TrimPrefix(l, "mode=")
		case strings.HasPrefix(l, "subset="):
			p.subset = strings.TrimPrefix(l, "subset=")
		case len(f) == 6 && f[0] == "run": // run SCENARIO CASE LABEL N SECONDS
			k := f[1] + "/" + f[2] + "/" + f[3]
			if _, dup := p.secs[k+"/"+f[4]]; dup {
				p.why = "duplicate run in the plan: " + k + " run " + f[4]
				return p
			}
			p.secs[k+"/"+f[4]] = f[5]
			p.runs[k]++
			p.total++
		case len(f) == 2 && f[0] == "end":
			end, _ = strconv.Atoi(f[1])
		}
	}
	switch {
	case p.id == "" || p.mode == "":
		p.why = "run plan without id or mode"
	case p.total == 0:
		p.why = "run plan lists no runs"
	case end != p.total:
		p.why = fmt.Sprintf("run plan incomplete (end %d, %d runs)", end, p.total)
	default:
		p.ok = true
	}
	return p
}

// rows lists every scenario → case → label that is planned or has runs, so a planned row with no
// runs still gets a row and a check.
func rows(all map[string]map[string]map[string][]run, pl plan) map[string]map[string]map[string][]run {
	out := map[string]map[string]map[string][]run{}
	add := func(sc, cs, lb string, rs []run) {
		if out[sc] == nil {
			out[sc] = map[string]map[string][]run{}
		}
		if out[sc][cs] == nil {
			out[sc][cs] = map[string][]run{}
		}
		out[sc][cs][lb] = rs
	}
	for k := range pl.runs {
		p := strings.SplitN(k, "/", 3)
		add(p[0], p[1], p[2], nil)
	}
	for sc, cases := range all {
		for cs, labels := range cases {
			for lb, rs := range labels {
				add(sc, cs, lb, rs)
			}
		}
	}
	return out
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

// optionTable lists which option form (old: up to v0.4.1, new) each label's hub and spoke took, their
// options and the settings in effect; labels with the same ones share a row. It is empty for results
// from before issue #94, whose meta doesn't say.
func optionTable(all map[string]map[string]map[string][]run) string {
	rows := map[string]map[string]bool{} // the row's text around the labels
	for _, cases := range all {
		for _, labels := range cases {
			for lb, rs := range labels {
				for _, r := range rs {
					for _, side := range []string{"hub", "spoke"} {
						f := r.meta[side+"_form"]
						if f == "" {
							continue
						}
						k := fmt.Sprintf("| %s | %s | %s (%s) | `%s` | %s | ", r.meta["leg"], side, r.meta[side], f,
							strings.Join(strings.Fields(r.meta[side+"_flags"]), " "), cmp.Or(r.meta[side+"_settings"], "?"))
						if rows[k] == nil {
							rows[k] = map[string]bool{}
						}
						rows[k][lb] = true
					}
				}
			}
		}
	}
	if len(rows) == 0 {
		return ""
	}
	var b strings.Builder
	b.WriteString("| leg | side | version (option form) | options | settings in effect | labels |\n|---|---|---|---|---|---|\n")
	for _, k := range sortedKeys(rows) {
		b.WriteString(k + strings.Join(sortedKeys(rows[k]), ", ") + " |\n")
	}
	return b.String()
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
	// the traffic must have covered the run's window (meta seconds), within timing tolerance
	if secs, err := strconv.ParseFloat(r.meta["seconds"], 64); err != nil || secs <= 0 {
		r.trafficErr = cmp.Or(r.trafficErr, "no valid seconds in meta")
	} else if r.trafficErr == "" && t.secs < secs-max(1, 0.02*secs) {
		r.trafficErr = fmt.Sprintf("traffic ran %.1f of %.0f s", t.secs, secs)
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
	secs                         float64 // elapsed: flow seconds, iperf's receiver seconds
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
				Bps     *float64 `json:"bits_per_second"`
				Seconds float64  `json:"seconds"`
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
		Seconds    float64   `json:"seconds"`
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
		t.mbps, t.gap, t.lead, t.trail, t.secs = *j.Bps/1e6, j.Gap, j.Lead, j.Trail, j.Seconds
		t.startNs, t.bucketMs, t.timeline = j.StartNs, j.TimelineMs, j.Timeline
		if j.Expected > 0 {
			t.loss = 100 * j.Lost / j.Expected
		} else {
			t.err = "flow: nothing received"
		}
	case j.End != nil && j.End.SumReceived != nil && j.End.SumReceived.Bps != nil: // TCP
		t.mbps, t.secs = *j.End.SumReceived.Bps/1e6, j.End.SumReceived.Seconds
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

// runsOK requires every planned run, each one the plan lists (by run number, plan id, mode and
// window), with a valid traffic result over that window and the counters every version logs.
func (e *evidence) runsOK(pl plan, sc, cs, lb string, rs []run) {
	k := sc + "/" + cs + "/" + lb
	want := pl.runs[k]
	switch {
	case !pl.ok:
		e.need(false, pl.why)
	case want == 0:
		e.need(false, lb+": not in the plan")
	}
	good, seen := 0, map[string]bool{}
	for i, r := range rs {
		id := fmt.Sprintf("%s run %s", lb, cmp.Or(r.meta["run"], strconv.Itoa(i+1)))
		secs, planned := pl.secs[k+"/"+r.meta["run"]]
		ok := pl.ok && planned && r.meta["plan_id"] == pl.id && r.meta["mode"] == pl.mode &&
			r.meta["seconds"] == secs && r.meta["runs_expected"] == strconv.Itoa(want) && !seen[r.meta["run"]]
		seen[r.meta["run"]] = true
		e.need(!pl.ok || ok, id+" does not match the plan")
		if ok {
			good++
		}
		e.need(r.trafficErr == "", id+" traffic")
		for _, k := range []string{"expected", "delivered", "rebuilt", "unrecovered", "bad", "reports"} {
			e.need(!math.IsNaN(get(r.spoke, k)), fmt.Sprintf("%s run %d spoke %s", lb, i+1, k))
		}
		for _, k := range []string{"delivered", "bad", "reports"} {
			e.need(!math.IsNaN(get(r.hub, k)), fmt.Sprintf("%s run %d hub %s", lb, i+1, k))
		}
	}
	if pl.ok && want > 0 {
		e.need(good == want, fmt.Sprintf("%s: %d of %d runs", lb, good, want))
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
func verdict(all map[string]map[string]map[string][]run, pl plan, sc, cs, lb string) string {
	labels := all[sc][cs]
	rs := labels[lb]
	var miss evidence
	var fails []string
	switch {
	case sc == "soak":
		miss.runsOK(pl, sc, cs, lb, rs)
		if lb == "B" {
			both := []string{"hub", "spoke"}
			limitsOK(&miss, &fails, rs, "B", both, both, udpCase(cs), udpCase(cs))
		}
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
		return mixedVerdict(pl, cs, lb, rs)
	case strings.HasPrefix(sc, "reports-"):
		return "" // see reports.go
	case lb != "B":
		return ""
	}
	a := labels["A"]
	miss.runsOK(pl, sc, cs, "A", a)
	miss.runsOK(pl, sc, cs, "B", rs)
	hostile := sc == "hostile"
	// legitimate traffic only: under hostile load the hub's limit counters count the attacker, so
	// only the spoke's are checked
	both, checked := []string{"hub", "spoke"}, []string{"hub", "spoke"}
	if hostile {
		checked = []string{"spoke"}
	}
	limitsOK(&miss, &fails, rs, "B", both, checked, udpCase(cs), udpCase(cs) && !hostile)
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

func udpCase(cs string) bool {
	return strings.HasPrefix(strings.TrimPrefix(strings.TrimPrefix(cs, "hub-"), "spoke-"), "udp")
}

// limitsOK requires a main (B) end's limit counters and checks that each is 0 in every run.
// need: the ends whose codec-limited and rx-limited must be logged; check: the ends whose must be
// 0 (hostile: the spoke only, since the hub counts the attacker). needSession and checkSession
// do the same for the hub's session-limited and session-rate-limited (UDP mode only).
func limitsOK(miss *evidence, fails *[]string, rs []run, who string, need, check []string, needSession, checkSession bool) {
	end := map[string]func(string) func(run) float64{"hub": hub, "spoke": spoke}
	for i, r := range rs {
		for _, k := range []string{"codec-limited", "rx-limited"} {
			for _, e := range need {
				miss.need(!math.IsNaN(end[e](k)(r)), fmt.Sprintf("%s run %d %s %s", who, i+1, e, k))
			}
		}
		if needSession {
			for _, k := range []string{"session-limited", "session-rate-limited"} {
				miss.need(!math.IsNaN(hub(k)(r)), fmt.Sprintf("%s run %d hub %s", who, i+1, k))
			}
		}
	}
	zero := func(k string, ends []string) {
		for _, e := range ends {
			if _, _, hi, n := med(rs, end[e](k)); n > 0 && hi > 0 {
				*fails = append(*fails, k+" > 0")
				return
			}
		}
	}
	zero("codec-limited", check)
	zero("rx-limited", check)
	if checkSession {
		zero("session-limited", []string{"hub"})
		zero("session-rate-limited", []string{"hub"})
	}
}

// mixedVerdict checks a mixed-version run: the transfer works, and the reports behave as the
// README says: each side takes the other's. A is v0.4.0 or later. In an -opt run it tells B its k,
// and B adds its class reports. An A from before those counts them as bad over TUN, at most one
// per report; in UDP mode with obfs the unwrap rejects them, and bad stays 0.
func mixedVerdict(pl plan, cs, lb string, rs []run) string {
	var miss evidence
	miss.runsOK(pl, "mixed", cs, lb, rs)
	var fails []string
	aSide, bSide, bEnd := spoke, hub, "hub"
	if strings.HasPrefix(lb, "hubA") {
		aSide, bSide, bEnd = hub, spoke, "spoke"
	}
	opt := strings.HasSuffix(lb, "-opt")
	tun := !udpCase(cs)
	// where A sees a class report it doesn't know: not in UDP mode with obfs, which drops it unread
	seen := func(r run) bool { return tun || strings.Contains(r.meta["hub_settings"], "obfs=off") }
	// the B end's limit counters, as in an A/B case; the session counters only on a B hub in UDP mode
	sess := bEnd == "hub" && !tun
	limitsOK(&miss, &fails, rs, "B "+bEnd, []string{bEnd}, []string{bEnd}, sess, sess)
	if !allRuns(rs, func(r run) bool { return r.mbps > 0 }) {
		fails = append(fails, "no throughput")
	}
	if !allRuns(rs, func(r run) bool { return bSide("reports")(r) > 0 && bSide("bad")(r) == 0 }) {
		fails = append(fails, "B side: reports not taken")
	}
	switch {
	case !allRuns(rs, func(r run) bool { return aSide("reports")(r) > 0 }):
		fails = append(fails, "A side: reports not taken")
	case !allRuns(rs, func(r run) bool {
		return aSide("bad")(r) == 0 || opt && seen(r) && aSide("bad")(r) <= 1.05*aSide("reports")(r)+5
	}):
		fails = append(fails, "A side: bad packets")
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
