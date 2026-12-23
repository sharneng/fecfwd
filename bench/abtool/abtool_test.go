package main

import (
	"crypto/sha256"
	"encoding/binary"
	"math"
	"os"
	"path/filepath"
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
		meta: map[string]string{"runs_expected": "1", "baseline": "steady-x", "leg": "udp", "seconds": "100"},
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
		if got := verdict(all, sc, "udp-udp", "B"); got != want {
			t.Errorf("%s: %q, want %q", sc, got, want)
		}
	}
	if v := verdict(all, "steady-x", "udp-udp", "A"); v != "" {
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
		if i == 4 {
			rb.spoke["rx-limited"] = 1
		}
		a, b = append(a, ra), append(b, rb)
	}
	all := map[string]map[string]map[string][]run{"steady-x": {"udp-udp": ab(a, b)}}
	if got := verdict(all, "steady-x", "udp-udp", "B"); got != "**FAIL**: rx-limited > 0" {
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
		if got := verdict(all, sc, "udp-udp", "B"); !strings.HasPrefix(got, "**INCOMPLETE**") {
			t.Errorf("%s: %q", name, got)
		}
	}
	// a TUN case needs no session counters
	tun := good(100, 10)
	delete(tun.hub, "session-limited")
	all := map[string]map[string]map[string][]run{"s": {"tun-tcp": ab([]run{good(100, 10)}, []run{tun})}}
	if got := verdict(all, "s", "tun-tcp", "B"); got != "pass" {
		t.Errorf("tun: %q", got)
	}
}

// TestVerdictDataDenominator: more parity must not lower B's residual loss (#74 review). Same
// data volume; B sends half again as much parity and loses more data.
func TestVerdictDataDenominator(t *testing.T) {
	a, b := good(100, 10), good(100, 12)
	a.spoke["expected"], b.spoke["expected"] = 1000, 1500 // wire: 1.0 % vs 0.8 %
	all := map[string]map[string]map[string][]run{"s": {"udp-udp": ab([]run{a}, []run{b})}}
	if got := verdict(all, "s", "udp-udp", "B"); got != "**FAIL**: unrecovered above A" {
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
	if got := verdict(all, "restart", "hub-udp-udp", "B"); got != "pass" {
		t.Errorf("resumed: %q", got)
	}
	all["restart"]["hub-udp-udp"]["B"] = []run{mk(false)}
	if got := verdict(all, "restart", "hub-udp-udp", "B"); got != "**FAIL**: delivery did not resume to the end" {
		t.Errorf("not resumed: %q", got)
	}
	noMark := mk(true)
	delete(noMark.meta, "action_at_ns")
	all["restart"]["hub-udp-udp"]["B"] = []run{noMark}
	if got := verdict(all, "restart", "hub-udp-udp", "B"); !strings.HasPrefix(got, "**INCOMPLETE**") {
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
		{"hubA-spokeB-rt", "tun", 106, 0, true},
		{"hubA-spokeB-rt", "tun", 0, 0, false},
		{"hubA-spokeB-rt", "tun", 106, 50, false},
		{"hubA-spokeB-rt", "udp", 0, 0, true},
		{"hubA-spokeB-rt", "udp", 0, 40, false},
	}
	for _, c := range cases {
		got := mixedVerdict(c.lb, []run{mk(c.leg, c.aBad, c.aRep)})
		if (got == "pass") != c.pass {
			t.Errorf("%s %s bad %v reports %v: %q", c.lb, c.leg, c.aBad, c.aRep, got)
		}
	}
	r := mk("udp", 0, 50)
	r.trafficErr = "x"
	if got := mixedVerdict("hubA-spokeB", []run{r}); !strings.HasPrefix(got, "**INCOMPLETE**") {
		t.Errorf("traffic error: %q", got)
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
		if got := verdict(all, "soak", "tun-tcp", "B"); !strings.HasPrefix(got, c.want) {
			t.Errorf("%s: %q", name, got)
		}
	}
	bad := mk(120, 2, 0)
	bad.trafficErr = "x"
	all := map[string]map[string]map[string][]run{"soak": {"tun-tcp": {"B": {bad}}}}
	if got := verdict(all, "soak", "tun-tcp", "B"); !strings.HasPrefix(got, "**INCOMPLETE**") {
		t.Errorf("soak traffic error: %q", got)
	}
}
