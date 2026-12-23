package main

import (
	"crypto/sha256"
	"encoding/binary"
	"math"
	"os"
	"path/filepath"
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
	peak, cpu, _, _ := readSamples(p)
	if peak != 3 || cpu != 100 {
		t.Fatalf("peak %v MiB cpu %v%%, want 3 and 100", peak, cpu)
	}
	if peak, _, _, _ := readSamples(filepath.Join(d, "missing")); !math.IsNaN(peak) {
		t.Fatal("missing samples should be NaN")
	}
}

func TestReadTraffic(t *testing.T) {
	d := t.TempDir()
	flow := filepath.Join(d, "f.json")
	os.WriteFile(flow, []byte(`{"bits_per_second": 4e7, "expected": 1000, "lost": 25, "longest_gap_ms": 12}`), 0o644)
	if mb, loss, gap, e := readTraffic(flow); mb != 40 || loss != 2.5 || gap != 12 || e != "" {
		t.Fatalf("flow: %v %v %v %q", mb, loss, gap, e)
	}
	tcp := filepath.Join(d, "t.json")
	os.WriteFile(tcp, []byte(`{"end": {"sum_sent": {"bits_per_second": 2e7}, "sum_received": {"bits_per_second": 1.8e7}}}`), 0o644)
	if mb, loss, _, e := readTraffic(tcp); mb != 18 || !math.IsNaN(loss) || e != "" {
		t.Fatalf("tcp: %v %v %q", mb, loss, e)
	}
	bad := filepath.Join(d, "e.json")
	os.WriteFile(bad, []byte(`{"start": {}, "error": "control socket has closed unexpectedly"}`), 0o644)
	if _, _, _, e := readTraffic(bad); e == "" {
		t.Fatal("iperf error not reported")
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

func TestVerdict(t *testing.T) {
	mk := func(mbps, unrec float64, hub, spoke map[string]float64) run {
		s := map[string]float64{"expected": 1000, "unrecovered": unrec}
		for k, v := range spoke {
			s[k] = v
		}
		return run{mbps: mbps, hub: hub, spoke: s, meta: map[string]string{"baseline": "steady-x"}}
	}
	all := map[string]map[string]map[string][]run{
		"steady-x": {"c": {
			"A": {mk(100, 10, nil, nil)},
			"B": {mk(96, 10, map[string]float64{"session-limited": 0}, nil)},
		}},
		"slow":    {"c": {"A": {mk(100, 10, nil, nil)}, "B": {mk(90, 10, nil, nil)}}},
		"lossy":   {"c": {"A": {mk(100, 10, nil, nil)}, "B": {mk(100, 11, nil, nil)}}},
		"limited": {"c": {"A": {mk(100, 10, nil, nil)}, "B": {mk(100, 10, map[string]float64{"session-limited": 3}, nil)}}},
		"hostile": {"c": {
			"A": {mk(80, 10, nil, nil)},
			"B": {mk(95, 10, map[string]float64{"session-limited": 500}, map[string]float64{"rx-limited": 0})},
		}},
	}
	for sc, want := range map[string]string{"steady-x": "pass", "slow": "**FAIL**: throughput 90% of A",
		"lossy": "**FAIL**: unrecovered above A", "limited": "**FAIL**: session-limited > 0", "hostile": "pass"} {
		if got := verdict(all, sc, "c", "B"); got != want {
			t.Errorf("%s: %q, want %q", sc, got, want)
		}
	}
	all["hostile"]["c"]["B"][0].mbps = 90 // below 95 % of its steady 96
	if got := verdict(all, "hostile", "c", "B"); got != "**FAIL**: throughput 94% of steady" {
		t.Errorf("hostile slow: %q", got)
	}
	all["hostile"]["c"]["B"][0].spoke["rx-limited"] = 1
	if got := verdict(all, "hostile", "c", "B"); got == "pass" {
		t.Error("spoke rx-limited under hostile load passed")
	}
}
