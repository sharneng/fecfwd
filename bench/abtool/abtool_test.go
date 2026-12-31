package main

import (
	"crypto/sha256"
	"encoding/binary"
	"fmt"
	"math"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

func TestParseStats(t *testing.T) {
	line := "2026/12/23 15:00:00 in 5 out 9 encoded 4 short-blocks 0 oversize 0 delivered 3531 rebuilt 104 dups 0 stale 0 bad 2 codec-limited 0 rx-limited 7 (evict 3 skip 4) | wire expected 5296 lost 607 late 0 unrecovered 481 reports 74 sessions 1 session-limited 9 | fec m 10.0 at-min 0% at-max 100%"
	m := parseStats(line)
	want := map[string]float64{"delivered": 3531, "rebuilt": 104, "bad": 2, "rx-limited": 7, "evict": 3, "skip": 4,
		"expected": 5296, "lost": 607, "unrecovered": 481, "session-limited": 9, "m": 10}
	for k, v := range want {
		if m[k] != v {
			t.Errorf("%s = %v, want %v", k, m[k], v)
		}
	}
	if _, ok := m["at-min"]; ok {
		t.Error("at-min 0% parsed as a number")
	}
}

func TestSumLogsLastLinePerProcess(t *testing.T) {
	d := t.TempDir()
	stat := func(lost int) string {
		return "in 1 delivered 1 rebuilt 0 dups 0 stale 0 bad 0 | wire expected 100 lost " + itoa(lost) + " late 0 unrecovered 1\n"
	}
	os.WriteFile(filepath.Join(d, "spoke.0.log"), []byte(stat(3)+"session x closed\n"+stat(5)), 0o644)
	os.WriteFile(filepath.Join(d, "spoke.1.log"), []byte(stat(7)), 0o644)
	m := sumLogs(filepath.Join(d, "spoke.*.log"))
	if m["lost"] != 12 || m["expected"] != 200 {
		t.Fatalf("lost %v expected %v, want 12 and 200 (last line of each process, summed)", m["lost"], m["expected"])
	}
}

func itoa(n int) string { return string(rune('0' + n)) }

func TestMed(t *testing.T) {
	rs := []run{{mbps: 3}, {mbps: 1}, {mbps: math.NaN()}, {mbps: 10}, {mbps: 2}}
	md, lo, hi, n := med(rs, func(r run) float64 { return r.mbps })
	if md != 2.5 || lo != 1 || hi != 10 || n != 4 {
		t.Fatalf("med = %v [%v %v] n %d", md, lo, hi, n)
	}
	if s := stat(rs[:1], func(r run) float64 { return r.mbps }, "%.1f"); s != "3.0" {
		t.Fatalf("one run: %q", s)
	}
}

func TestReadSamples(t *testing.T) {
	d := t.TempDir()
	p := filepath.Join(d, "x.samples")
	// two processes: pid 1 for 0..2 s (100 ticks), then pid 2 from 2 s to 4 s (300 ticks)
	data := "0 1 1024 0\n1000000000 1 2048 50\n2000000000 1 2048 100\n2000000000 2 1024 0\n3000000000 2 1024 150\n4000000000 2 3072 300\n"
	os.WriteFile(p, []byte(data), 0o644)
	peak, cpu, _, _, n := readSamples(p)
	if peak != 3 || cpu != 100 || n != 5 {
		t.Fatalf("peak %v MiB cpu %v%% times %d, want 3, 100 and 5", peak, cpu, n)
	}
	if peak, _, _, _, n := readSamples(filepath.Join(d, "missing")); !math.IsNaN(peak) || n != 0 {
		t.Fatal("missing samples should be NaN")
	}
}

func TestReadTraffic(t *testing.T) {
	d := t.TempDir()
	flow := filepath.Join(d, "f.json")
	os.WriteFile(flow, []byte(`{"bits_per_second": 4e7, "expected": 1000, "lost": 25, "longest_gap_ms": 12}`), 0o644)
	if r := readTraffic(flow); r.mbps != 40 || r.loss != 2.5 || r.gap != 12 || r.err != "" {
		t.Fatalf("flow: %+v", r)
	}
	tcp := filepath.Join(d, "t.json")
	os.WriteFile(tcp, []byte(`{"end": {"sum_sent": {"bits_per_second": 2e7}, "sum_received": {"bits_per_second": 1.8e7}}}`), 0o644)
	if r := readTraffic(tcp); r.mbps != 18 || !math.IsNaN(r.loss) || r.err != "" {
		t.Fatalf("tcp: %+v", r)
	}
	for name, body := range map[string]string{
		"error": `{"start": {}, "error": "control socket has closed unexpectedly"}`,
		"empty": `{}`, // a truncated run is not a zero-throughput success (#74 review)
		"flow0": `{"bits_per_second": 0, "expected": 0}`,
	} {
		p := filepath.Join(d, name+".json")
		os.WriteFile(p, []byte(body), 0o644)
		if r := readTraffic(p); r.err == "" {
			t.Errorf("%s: no error", name)
		}
	}
}

func TestResume(t *testing.T) {
	// flow: 250 ms buckets from start 0; the action at 1.1 s; nothing until the bucket at 2.0 s
	f := traffic{timeline: []float64{5, 5, 5, 5, 1, 0, 0, 0, 3, 5}, bucketMs: 250, trail: 10}
	ms, ok := f.resume(1_100_000_000, nil)
	if ms != 900 || !ok {
		t.Fatalf("flow resume %v %v, want 900 true", ms, ok)
	}
	f.trail = 5000 // a terminal outage
	if _, ok := f.resume(1_100_000_000, nil); ok {
		t.Fatal("terminal outage counted as resumed")
	}
	f.timeline = []float64{5, 5, 5, 5, 1, 0, 0, 0, 0, 0}
	if ms, ok := f.resume(1_100_000_000, nil); !math.IsNaN(ms) || ok {
		t.Fatal("never resumed")
	}
	// iperf: 1 s intervals from the traffic start; the action 3.5 s in
	ip := traffic{intervals: []iperfInterval{{0, 1, 9}, {1, 2, 9}, {2, 3, 9}, {3, 4, 9}, {4, 5, 0}, {5, 6, 9}, {6, 7, 9}, {7, 8, 9}}}
	meta := map[string]string{"traffic_start_ns": "1000000000"}
	if ms, ok := ip.resume(4_500_000_000, meta); ms != 1500 || !ok {
		t.Fatalf("iperf resume %v %v, want 1500 true", ms, ok)
	}
	ip.intervals[6].bytes, ip.intervals[7].bytes = 0, 0
	if _, ok := ip.resume(4_500_000_000, meta); ok {
		t.Fatal("iperf: nothing in the last quarter, counted as resumed")
	}
}

// TestWrapMatchesObfs unwraps attack's packets as fecfwd's obfs.unmask does.
func TestWrapMatchesObfs(t *testing.T) {
	key := "k"
	inner := make([]byte, 100)
	for i := range inner {
		inner[i] = byte(i)
	}
	for range 50 {
		w := wrap(make([]byte, 2048), inner, key)
		salt := binary.BigEndian.Uint16(w)
		h := sha256.Sum256(append([]byte(key), byte(salt>>8), byte(salt)))
		p := int(w[len(w)-1] ^ h[24])
		if p >= 16 || len(w)-2-p-1 != len(inner) {
			t.Fatalf("padding %d, inner %d", p, len(w)-2-p-1)
		}
		got := append([]byte(nil), w[2:2+len(inner)]...)
		for i := 0; i < 24; i++ {
			got[i] ^= h[i]
		}
		if string(got) != string(inner) {
			t.Fatal("inner differs after unmasking")
		}
	}
}

func TestBitset(t *testing.T) {
	var b bitset
	if b.testSet(130) || !b.testSet(130) || !b.has(130) || b.has(129) || b.has(1<<20) {
		t.Fatal("bitset")
	}
}

// good is a complete run: traffic, the counters every version logs, B's limit counters.
func good(mbps, unrec float64) run {
	return run{
		mbps: mbps,
		meta: map[string]string{"runs_expected": "1", "baseline": "steady-x", "leg": "udp", "seconds": "100",
			"run": "1", "mode": "full", "plan_id": "t"},
		spoke: map[string]float64{"expected": 1500, "delivered": 990 - unrec, "rebuilt": 10, "unrecovered": unrec,
			"bad": 0, "reports": 50, "codec-limited": 0, "rx-limited": 0},
		hub: map[string]float64{"delivered": 10, "bad": 0, "reports": 50, "codec-limited": 0, "rx-limited": 0,
			"session-limited": 0, "session-rate-limited": 0},
	}
}

func ab(a, b []run) map[string][]run { return map[string][]run{"A": a, "B": b} }

func TestVerdict(t *testing.T) {
	all := map[string]map[string]map[string][]run{
		"steady-x": {"udp-udp": ab([]run{good(100, 10)}, []run{good(96, 10)})},
		"slow":     {"udp-udp": ab([]run{good(100, 10)}, []run{good(90, 10)})},
		"lossy":    {"udp-udp": ab([]run{good(100, 10)}, []run{good(100, 11)})},
	}
	for sc, want := range map[string]string{"steady-x": "pass", "slow": "**FAIL**: throughput 90% of A",
		"lossy": "**FAIL**: unrecovered above A"} {
		if got := verdict(all, planFor(all), sc, "udp-udp", "B"); got != want {
			t.Errorf("%s: %q, want %q", sc, got, want)
		}
	}
	if v := verdict(all, planFor(all), "steady-x", "udp-udp", "A"); v != "" {
		t.Errorf("A row has a check: %q", v)
	}
}

// TestVerdictLimitAnyRun: one nonzero limit counter in five runs fails (#74 review: the check
// read the minimum).
func TestVerdictLimitAnyRun(t *testing.T) {
	var a, b []run
	for i := range 5 {
		ra, rb := good(100, 10), good(100, 10)
		ra.meta["runs_expected"], rb.meta["runs_expected"] = "5", "5"
		ra.meta["run"], rb.meta["run"] = strconv.Itoa(i+1), strconv.Itoa(i+1)
		if i == 4 {
			rb.spoke["rx-limited"] = 1
		}
		a, b = append(a, ra), append(b, rb)
	}
	all := map[string]map[string]map[string][]run{"steady-x": {"udp-udp": ab(a, b)}}
	if got := verdict(all, planFor(all), "steady-x", "udp-udp", "B"); got != "**FAIL**: rx-limited > 0" {
		t.Fatalf("got %q", got)
	}
}

// TestVerdictIncomplete: missing runs, versions, traffic and counters are INCOMPLETE, not pass
// (#74 review).
func TestVerdictIncomplete(t *testing.T) {
	noTraffic := good(100, 10)
	noTraffic.trafficErr = "no traffic result"
	noLimit := good(100, 10)
	delete(noLimit.hub, "rx-limited")
	noSession := good(100, 10)
	delete(noSession.hub, "session-limited")
	twoRuns := good(100, 10)
	twoRuns.meta["runs_expected"] = "2"
	for name, all := range map[string]map[string]map[string]map[string][]run{
		"B only":          {"s": {"udp-udp": {"B": {good(100, 10)}}}},
		"A traffic":       {"s": {"udp-udp": ab([]run{noTraffic}, []run{good(100, 10)})}},
		"B traffic":       {"s": {"udp-udp": ab([]run{good(100, 10)}, []run{noTraffic})}},
		"B limit":         {"s": {"udp-udp": ab([]run{good(100, 10)}, []run{noLimit})}},
		"B session":       {"s": {"udp-udp": ab([]run{good(100, 10)}, []run{noSession})}},
		"runs short":      {"s": {"udp-udp": ab([]run{good(100, 10)}, []run{twoRuns})}},
		"hostile no base": {"hostile": {"udp-udp": ab([]run{good(100, 10)}, []run{good(100, 10)})}},
	} {
		sc := "s"
		if name == "hostile no base" {
			sc = "hostile"
		}
		if got := verdict(all, planFor(all), sc, "udp-udp", "B"); !strings.HasPrefix(got, "**INCOMPLETE**") {
			t.Errorf("%s: %q", name, got)
		}
	}
	// a TUN case needs no session counters
	tun := good(100, 10)
	delete(tun.hub, "session-limited")
	all := map[string]map[string]map[string][]run{"s": {"tun-tcp": ab([]run{good(100, 10)}, []run{tun})}}
	if got := verdict(all, planFor(all), "s", "tun-tcp", "B"); got != "pass" {
		t.Errorf("tun: %q", got)
	}
}

// TestVerdictDataDenominator: more parity must not lower B's residual loss (#74 review). Same
// data volume; B sends half again as much parity and loses more data.
func TestVerdictDataDenominator(t *testing.T) {
	a, b := good(100, 10), good(100, 12)
	a.spoke["expected"], b.spoke["expected"] = 1000, 1500 // wire: 1.0 % vs 0.8 %
	all := map[string]map[string]map[string][]run{"s": {"udp-udp": ab([]run{a}, []run{b})}}
	if got := verdict(all, planFor(all), "s", "udp-udp", "B"); got != "**FAIL**: unrecovered above A" {
		t.Fatalf("got %q", got)
	}
}

func TestVerdictRestart(t *testing.T) {
	mk := func(resumed bool) run {
		r := good(100, 10)
		r.meta["action_at_ns"] = "1"
		r.resumed, r.resumeMs = resumed, 300
		return r
	}
	all := map[string]map[string]map[string][]run{"restart": {"hub-udp-udp": ab([]run{mk(true)}, []run{mk(true)})}}
	if got := verdict(all, planFor(all), "restart", "hub-udp-udp", "B"); got != "pass" {
		t.Errorf("resumed: %q", got)
	}
	all["restart"]["hub-udp-udp"]["B"] = []run{mk(false)}
	if got := verdict(all, planFor(all), "restart", "hub-udp-udp", "B"); got != "**FAIL**: delivery did not resume to the end" {
		t.Errorf("not resumed: %q", got)
	}
	noMark := mk(true)
	delete(noMark.meta, "action_at_ns")
	all["restart"]["hub-udp-udp"]["B"] = []run{noMark}
	if got := verdict(all, planFor(all), "restart", "hub-udp-udp", "B"); !strings.HasPrefix(got, "**INCOMPLETE**") {
		t.Errorf("no action time: %q", got)
	}
}

func TestMixedVerdict(t *testing.T) {
	mk := func(leg string, aBad, aReports float64) run {
		r := good(50, 10)
		r.meta["leg"] = leg
		r.hub["bad"], r.hub["reports"] = aBad, aReports // hubA: the A side is the hub
		return r
	}
	cases := []struct {
		lb, leg    string
		aBad, aRep float64
		pass       bool
	}{
		{"hubA-spokeB", "udp", 0, 50, true},
		{"hubA-spokeB", "udp", 3, 50, false},
		{"hubA-spokeB", "tun", 0, 50, true},
		{"hubA-spokeB", "tun", 106, 0, false},
		{"hubA-spokeB", "tun", 50, 50, false},
		{"hubA-spokeB-opt", "tun", 0, 50, true},
		{"hubA-spokeB-opt", "tun", 50, 50, true}, // the class reports
		{"hubA-spokeB-opt", "tun", 106, 50, false},
		{"hubA-spokeB-opt", "tun", 106, 0, false},
		{"hubA-spokeB-opt", "udp", 0, 40, true},
		{"hubA-spokeB-opt", "udp", 40, 40, false},
		{"hubA-spokeB-opt", "udp obfs=off", 40, 40, true},
		{"hubA-spokeB", "udp obfs=off", 40, 40, false},
	}
	for _, c := range cases {
		leg, set, _ := strings.Cut(c.leg, " ")
		cs := leg + "-tcp"
		rs := []run{mk(leg, c.aBad, c.aRep)}
		rs[0].meta["hub_settings"] = set
		got := mixedVerdict(onePlan("mixed", cs, c.lb, 1), cs, c.lb, rs)
		if (got == "pass") != c.pass {
			t.Errorf("%s %s bad %v reports %v: %q", c.lb, c.leg, c.aBad, c.aRep, got)
		}
	}
	r := mk("udp", 0, 50)
	r.trafficErr = "x"
	pl := onePlan("mixed", "udp-udp", "hubA-spokeB", 1)
	if got := mixedVerdict(pl, "udp-udp", "hubA-spokeB", []run{r}); !strings.HasPrefix(got, "**INCOMPLETE**") {
		t.Errorf("traffic error: %q", got)
	}
	// the B end's limit counters gate mixed runs too (#74 re-review)
	r = mk("udp", 0, 50)
	r.spoke["rx-limited"] = 1 // hubA-spokeB: B is the spoke
	if got := mixedVerdict(pl, "udp-udp", "hubA-spokeB", []run{r}); got != "**FAIL**: rx-limited > 0" {
		t.Errorf("B spoke rx-limited: %q", got)
	}
	r = mk("udp", 0, 50)
	r.hub["rx-limited"] = 1 // the A hub's are not B's, and v0.3.0 has none
	if got := mixedVerdict(pl, "udp-udp", "hubA-spokeB", []run{r}); got != "pass" {
		t.Errorf("A hub counter: %q", got)
	}
	r = mk("udp", 0, 50)
	delete(r.spoke, "codec-limited")
	if got := mixedVerdict(pl, "udp-udp", "hubA-spokeB", []run{r}); !strings.HasPrefix(got, "**INCOMPLETE**") {
		t.Errorf("B spoke counter missing: %q", got)
	}
	// hubB in UDP mode: the B hub's session counters are required and gated
	r = good(50, 10)
	r.hub["session-rate-limited"] = 2
	pl = onePlan("mixed", "udp-udp", "hubB-spokeA", 1)
	if got := mixedVerdict(pl, "udp-udp", "hubB-spokeA", []run{r}); got != "**FAIL**: session-rate-limited > 0" {
		t.Errorf("B hub session: %q", got)
	}
}

func TestSoakVerdict(t *testing.T) {
	mk := func(samples int, hours, trend float64) run {
		r := good(50, 10)
		r.meta["seconds"] = "7200"
		r.samples, r.sampleH, r.rssTrend = [2]int{samples, samples}, [2]float64{hours, hours}, [2]float64{trend, trend}
		r.rssH, r.rssS = 20, 20
		return r
	}
	for name, c := range map[string]struct {
		r    run
		want string
	}{
		"flat":     {mk(120, 2, 0.2), "pass"},
		"growing":  {mk(120, 2, 5), "**FAIL**"},
		"short":    {mk(30, 0.5, 0), "**INCOMPLETE**"},
		"no trend": {mk(120, 2, math.NaN()), "**INCOMPLETE**"},
	} {
		all := map[string]map[string]map[string][]run{"soak": {"tun-tcp": {"B": {c.r}}}}
		if got := verdict(all, planFor(all), "soak", "tun-tcp", "B"); !strings.HasPrefix(got, c.want) {
			t.Errorf("%s: %q", name, got)
		}
	}
	bad := mk(120, 2, 0)
	bad.trafficErr = "x"
	all := map[string]map[string]map[string][]run{"soak": {"tun-tcp": {"B": {bad}}}}
	if got := verdict(all, planFor(all), "soak", "tun-tcp", "B"); !strings.HasPrefix(got, "**INCOMPLETE**") {
		t.Errorf("soak traffic error: %q", got)
	}
}

// planFor is the plan the runs' metadata describes: each observed row with its runs_expected.
func planFor(all map[string]map[string]map[string][]run) plan {
	pl := plan{ok: true, id: "t", mode: "full", runs: map[string]int{}, secs: map[string]string{}}
	for sc, cases := range all {
		for cs, labels := range cases {
			for lb, rs := range labels {
				if len(rs) > 0 {
					k := sc + "/" + cs + "/" + lb
					n, _ := strconv.Atoi(rs[0].meta["runs_expected"])
					pl.runs[k] = n
					pl.total += n
					for i := 1; i <= n; i++ {
						pl.secs[k+"/"+strconv.Itoa(i)] = rs[0].meta["seconds"]
					}
				}
			}
		}
	}
	return pl
}

func onePlan(sc, cs, lb string, n int) plan {
	pl := plan{ok: true, id: "t", mode: "full", runs: map[string]int{sc + "/" + cs + "/" + lb: n}, secs: map[string]string{}, total: n}
	for i := 1; i <= n; i++ {
		pl.secs[sc+"/"+cs+"/"+lb+"/"+strconv.Itoa(i)] = "100"
	}
	return pl
}

// TestPlanRows: a planned row with no runs gets a check, and the check is INCOMPLETE (#74
// re-review: a missing B, label or case vanished from the summary).
func TestPlanRows(t *testing.T) {
	d := t.TempDir()
	os.WriteFile(filepath.Join(d, "plan"), []byte("id=t\nmode=full\nsubset=\nrun steady-clean udp-udp A 1 60\nrun steady-clean udp-udp B 1 60\n"+
		"run mixed tun-tcp hubA-spokeB 1 60\nrun soak tun-tcp A 1 7200\nrun soak tun-tcp B 1 7200\nend 5\n"), 0o644)
	pl := loadPlan(d)
	if !pl.ok || pl.total != 5 || pl.mode != "full" || pl.runs["soak/tun-tcp/B"] != 1 {
		t.Fatalf("plan %+v", pl)
	}
	a := good(100, 10)
	a.meta["seconds"] = "60"
	all := rows(map[string]map[string]map[string][]run{"steady-clean": {"udp-udp": {"A": {a}}}}, pl)
	for _, k := range [][3]string{{"steady-clean", "udp-udp", "B"}, {"mixed", "tun-tcp", "hubA-spokeB"}, {"soak", "tun-tcp", "B"}} {
		if _, ok := all[k[0]][k[1]][k[2]]; !ok {
			t.Fatalf("no row for %v", k)
		}
		if got := verdict(all, pl, k[0], k[1], k[2]); !strings.HasPrefix(got, "**INCOMPLETE**") {
			t.Errorf("%v: %q", k, got)
		}
	}
	// no plan: INCOMPLETE even when the runs are there
	full := map[string]map[string]map[string][]run{"s": {"udp-udp": ab([]run{good(100, 10)}, []run{good(100, 10)})}}
	if got := verdict(full, loadPlan(t.TempDir()), "s", "udp-udp", "B"); !strings.HasPrefix(got, "**INCOMPLETE**: no run plan") {
		t.Errorf("no plan: %q", got)
	}
	// metadata that disagrees with the plan, or is missing
	bad := good(100, 10)
	bad.meta["runs_expected"] = "x"
	full["s"]["udp-udp"]["B"] = []run{bad}
	if got := verdict(full, onePlan("s", "udp-udp", "B", 1), "s", "udp-udp", "B"); !strings.HasPrefix(got, "**INCOMPLETE**") {
		t.Errorf("bad runs_expected: %q", got)
	}
}

// TestSoakPlannedOnce: the full-mode soak runs once per label; with that plan a flat soak passes
// (#74 re-review: runs_expected was RUNS=5 and the soak was always INCOMPLETE).
func TestSoakPlannedOnce(t *testing.T) {
	r := good(50, 10)
	r.meta["seconds"], r.meta["runs_expected"] = "7200", "1"
	r.samples, r.sampleH, r.rssTrend = [2]int{120, 120}, [2]float64{2, 2}, [2]float64{0, 0}
	r.rssH, r.rssS = 20, 20
	all := map[string]map[string]map[string][]run{"soak": {"tun-tcp": {"B": {r}}}}
	pl := planFor(all)
	if got := verdict(all, pl, "soak", "tun-tcp", "B"); got != "pass" {
		t.Fatalf("flat soak: %q", got)
	}
	r.spoke["rx-limited"] = 1 // the limit gate applies to the B soak too
	if got := verdict(all, pl, "soak", "tun-tcp", "B"); got != "**FAIL**: rx-limited > 0" {
		t.Errorf("soak rx-limited: %q", got)
	}
}

// TestReadRunDuration: a traffic result shorter than the run's window, or a run without a valid
// window, is a traffic error (#74 re-review).
func TestReadRunDuration(t *testing.T) {
	mk := func(meta, traffic string) run {
		d := t.TempDir()
		os.WriteFile(filepath.Join(d, "meta"), []byte(meta), 0o644)
		os.WriteFile(filepath.Join(d, "traffic.json"), []byte(traffic), 0o644)
		os.WriteFile(filepath.Join(d, "traffic.status"), []byte("0\n"), 0o644)
		return readRun(d)
	}
	flow := func(secs float64) string {
		return fmt.Sprintf(`{"bits_per_second": 4e7, "expected": 1000, "lost": 1, "seconds": %g}`, secs)
	}
	iperf := func(secs float64) string {
		return fmt.Sprintf(`{"end": {"sum_received": {"bits_per_second": 1e7, "seconds": %g}}}`, secs)
	}
	for name, c := range map[string]struct {
		meta, traffic string
		ok            bool
	}{
		"flow full":   {"seconds=60\n", flow(60.0), true},
		"flow short":  {"seconds=60\n", flow(41.3), false},
		"iperf full":  {"seconds=60\n", iperf(59.6), true},
		"iperf short": {"seconds=60\n", iperf(30), false},
		"soak short":  {"seconds=7200\n", iperf(3600), false},
		"no seconds":  {"scenario=x\n", flow(60), false},
		"bad seconds": {"seconds=abc\n", flow(60), false},
		"flow error":  {"seconds=60\n", `{"bits_per_second": 4e7, "expected": 1000, "seconds": 60, "error": "read: connection refused"}`, false},
	} {
		if r := mk(c.meta, c.traffic); (r.trafficErr == "") != c.ok {
			t.Errorf("%s: traffic error %q", name, r.trafficErr)
		}
	}
}

// TestPlanIntegrity: an empty, unfinished or duplicated plan is not a plan, and a run must match
// its planned entry by number, window, mode and plan id (#74 re-review: 20 s runs passed a 60 s
// plan, and an empty plan passed).
func TestPlanIntegrity(t *testing.T) {
	for name, body := range map[string]string{
		"empty":      "mode=full\nsubset=\n",
		"no runs":    "id=t\nmode=full\nsubset=\nend 0\n",
		"unfinished": "id=t\nmode=full\nsubset=\nrun s udp-udp A 1 100\nrun s udp-udp B 1 100\n",
		"short end":  "id=t\nmode=full\nsubset=\nrun s udp-udp A 1 100\nrun s udp-udp B 1 100\nend 1\n",
		"duplicate":  "id=t\nmode=full\nsubset=\nrun s udp-udp A 1 100\nrun s udp-udp A 1 100\nend 2\n",
		"no id":      "mode=full\nsubset=\nrun s udp-udp A 1 100\nend 1\n",
	} {
		d := t.TempDir()
		os.WriteFile(filepath.Join(d, "plan"), []byte(body), 0o644)
		pl := loadPlan(d)
		if pl.ok || pl.why == "" {
			t.Errorf("%s: accepted (%+v)", name, pl)
			continue
		}
		all := map[string]map[string]map[string][]run{"s": {"udp-udp": ab([]run{good(100, 10)}, []run{good(100, 10)})}}
		if got := verdict(all, pl, "s", "udp-udp", "B"); !strings.HasPrefix(got, "**INCOMPLETE**: "+pl.why) {
			t.Errorf("%s: %q", name, got)
		}
	}
	d := t.TempDir()
	os.WriteFile(filepath.Join(d, "plan"), []byte("id=t\nmode=full\nsubset=\nrun s udp-udp A 1 100\nrun s udp-udp B 1 100\nend 2\n"), 0o644)
	pl := loadPlan(d)
	if !pl.ok {
		t.Fatalf("valid plan refused: %s", pl.why)
	}
	for name, change := range map[string]func(*run){
		"matches":      func(*run) {},
		"duration":     func(r *run) { r.meta["seconds"] = "20" }, // a 20 s run against the plan's 100 s
		"mode":         func(r *run) { r.meta["mode"] = "quick" },
		"plan id":      func(r *run) { r.meta["plan_id"] = "old" }, // a run left from another invocation
		"run number":   func(r *run) { r.meta["run"] = "2" },
		"runs planned": func(r *run) { r.meta["runs_expected"] = "5" },
	} {
		b := good(100, 10)
		change(&b)
		all := map[string]map[string]map[string][]run{"s": {"udp-udp": ab([]run{good(100, 10)}, []run{b})}}
		got := verdict(all, pl, "s", "udp-udp", "B")
		if (got == "pass") != (name == "matches") {
			t.Errorf("%s: %q", name, got)
		}
	}
	// two run directories that claim the same planned run
	all := map[string]map[string]map[string][]run{"s": {"udp-udp": ab([]run{good(100, 10)}, []run{good(100, 10), good(100, 10)})}}
	if got := verdict(all, pl, "s", "udp-udp", "B"); !strings.HasPrefix(got, "**INCOMPLETE**") {
		t.Errorf("duplicate run: %q", got)
	}
	// two planned runs, but both directories claim run 1: run 2 is missing
	a1, a2 := good(100, 10), good(100, 10)
	a2.meta["run"] = "2"
	for _, r := range []*run{&a1, &a2} {
		r.meta["runs_expected"] = "2"
	}
	b1, b2 := good(100, 10), good(100, 10)
	b1.meta["runs_expected"], b2.meta["runs_expected"] = "2", "2"
	all = map[string]map[string]map[string][]run{"s": {"udp-udp": ab([]run{a1, a2}, []run{b1, b2})}}
	if got := verdict(all, planFor(all), "s", "udp-udp", "B"); !strings.HasPrefix(got, "**INCOMPLETE**") {
		t.Errorf("run 1 twice for runs 1 and 2: %q", got)
	}
}
