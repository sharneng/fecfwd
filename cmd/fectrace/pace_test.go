package main

import (
	"bytes"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/sharneng/fecfwd/internal/pace"
	tf "github.com/sharneng/fecfwd/internal/tracefmt"
	"github.com/sharneng/fecfwd/internal/tracejoin"
)

// fectrace pace takes rates as fecfwd's key pace does (review of #28).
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

// writePart writes one TX part of a stream: n packets of size bytes, all sent at µs t of the part.
func writePart(t *testing.T, dir string, part int, monoUS int64, at uint32, n int, size uint16) string {
	t.Helper()
	h := tf.Header{Version: tf.Version, Role: "server", Leg: "x", Dir: "down", Stream: "tx", Host: "h", Start: "s", PID: 1,
		Part: part, BaseWallNS: 1e18 + monoUS*1000, BaseMonoUS: monoUS}
	var buf bytes.Buffer
	buf.Write(tf.EncodeHeader(&h))
	var b [tf.RecordLen]byte
	for i := 0; i < n; i++ {
		(&tf.Record{Kind: tf.KTxData, Seq: uint32(part*n + i), Time: at, Len: size}).Put(b[:])
		buf.Write(b[:])
	}
	p := filepath.Join(dir, fmt.Sprintf("part%d-%d.bin", part, monoUS))
	if err := os.WriteFile(p, buf.Bytes(), 0o644); err != nil {
		t.Fatal(err)
	}
	return p
}

// stdout runs f and returns what it printed.
func stdout(t *testing.T, f func() error) (string, error) {
	t.Helper()
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	old := os.Stdout
	os.Stdout = w
	done := make(chan string)
	go func() { b, _ := io.ReadAll(r); done <- string(b) }()
	err = f()
	w.Close()
	os.Stdout = old
	return <-done, err
}

// Rotated parts of one stream are one leg with one pacer (review of #28): a backlog queued at the
// end of part 0 must hold back part 1's burst, not get a fresh bucket and a second ceiling.
func TestPacePartsOneLeg(t *testing.T) {
	dir := t.TempDir()
	// part 0 sends a 1,000-packet burst at 999 ms; part 1 starts at 1 s and bursts 1 ms in.
	p0 := writePart(t, dir, 0, 0, 999_000, 1000, 1400)
	p1 := writePart(t, dir, 1, 1_000_000, 0, 1000, 1400)
	c, err := paceConfig(500e6, 100*time.Millisecond, 16<<10, 8<<20)
	if err != nil {
		t.Fatal(err)
	}
	sets, err := tracejoin.Load([]string{p1, p0})
	if err != nil || len(sets) != 1 {
		t.Fatalf("%d sets, %v", len(sets), err)
	}
	at, ch, wire, _, _, err := paceInput(sets[0])
	if err != nil {
		t.Fatal(err)
	}
	if len(at) != 2000 || at[1000]-at[999] != 1e6 {
		t.Fatalf("%d packets, boundary gap %d ns", len(at), at[1000]-at[999])
	}
	rel, p := pace.Replay(c, at, ch)
	peak := mbit(slidePeak(series{rel, wire}, 10e6), 10e6)
	if peak > 500+float64(16<<10+1500)*8/0.01/1e6 || p.S.Escapes != 0 {
		t.Fatalf("one stream paced at %.0f Mbit/s over 10 ms, %d escapes", peak, p.S.Escapes)
	}
	out, err := stdout(t, func() error { return paceReplay([]string{p0, p1}, c, 500e6, 500e6) })
	if err != nil || strings.Contains(out, "combined") || !strings.Contains(out, "(2 parts)") {
		t.Fatalf("err %v, output:\n%s", err, out)
	}

	// The same part twice, or parts that overlap in time, are refused.
	dup := filepath.Join(dir, "dup.bin")
	if b, err := os.ReadFile(p0); err != nil || os.WriteFile(dup, b, 0o644) != nil {
		t.Fatal(err)
	}
	early := writePart(t, dir, 1, 500_000, 0, 10, 1400) // part 1 based before part 0's last packet
	for _, in := range [][]string{{p0, dup}, {p0, early}} {
		if _, err := stdout(t, func() error { return paceReplay(in, c, 500e6, 0) }); err == nil {
			t.Errorf("%v accepted", in)
		}
	}
}
