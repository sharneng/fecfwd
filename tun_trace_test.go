package main

import (
	"bytes"
	"errors"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

// traceSink is the trace file: it can block every write until released, or fail.
type traceSink struct {
	mu      sync.Mutex
	buf     bytes.Buffer
	gate    chan struct{} // non-nil: each Write waits for it to close
	err     error
	writes  int
	closed  bool
	started chan struct{} // closed at the first Write
	once    sync.Once
}

func newTraceSink() *traceSink { return &traceSink{started: make(chan struct{})} }

func (s *traceSink) Write(p []byte) (int, error) {
	s.once.Do(func() { close(s.started) })
	if s.gate != nil {
		<-s.gate
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.writes++
	if s.err != nil {
		return 0, s.err
	}
	return s.buf.Write(p)
}

func (s *traceSink) Close() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.closed = true
	return nil
}

func (s *traceSink) lines(t *testing.T) []string {
	t.Helper()
	s.mu.Lock()
	defer s.mu.Unlock()
	out := s.buf.String()
	if !strings.HasPrefix(out, tunTraceHeader) || !strings.HasSuffix(out, "\n") {
		t.Fatalf("not a whole CSV trace: %.200q", out)
	}
	return strings.Split(strings.TrimSuffix(out, "\n"), "\n")[1:]
}

// field returns column i (0-based) of a CSV trace line.
func field(t *testing.T, line string, i int) string {
	t.Helper()
	f := strings.Split(line, ",")
	if len(f) != 9 {
		t.Fatalf("line %q has %d fields", line, len(f))
	}
	return f[i]
}

func counter(t *testing.T, line string) uint64 {
	t.Helper()
	n, err := strconv.ParseUint(field(t, line, 4), 10, 64)
	if err != nil {
		t.Fatal(err)
	}
	return n
}

// Sustained invalid input from the network adds a few summary lines per
// flush, not one line per frame, and the valid records around it are kept.
func TestTunTraceRejectedFramesAggregated(t *testing.T) {
	h := setupTunHandshake(t, tunGMAC)
	h.finish(t)
	sink := newTraceSink()
	h.s.trace = newTunWireTrace(sink, 1<<20)
	payload := []byte("inner")
	good := tunTestFrame(h.c, 10, payload) // the confirmation used low counters
	if n := h.s.open(bytes.Clone(good), len(good), h.cAddr, h.now); n != len(payload) {
		t.Fatalf("valid frame: %d", n)
	}
	const flood = 50000
	unknown := bytes.Clone(good)
	unknown[8] ^= 0xff // another session ID
	forged := tunTestFrame(h.c, 11, payload)
	forged[len(forged)-1] ^= 1
	for i := 0; i < flood; i++ {
		for _, p := range [][]byte{unknown, forged, good} { // good is now a replay
			if n := h.s.open(bytes.Clone(p), len(p), h.cAddr, h.now); n != -1 {
				t.Fatalf("rejected frame accepted: %d", n)
			}
		}
		if i == flood/2 {
			h.s.trace.flush() // two summary intervals
		}
	}
	last := tunTestFrame(h.c, 12, payload)
	if n := h.s.open(bytes.Clone(last), len(last), h.cAddr, h.now); n != len(payload) {
		t.Fatalf("valid frame after the flood: %d", n)
	}
	h.s.trace.close()
	lines := sink.lines(t)
	if len(lines) > 8 {
		t.Fatalf("%d lines for %d rejected frames", len(lines), 3*flood)
	}
	totals := map[string]uint64{}
	accepted := 0
	for _, l := range lines {
		switch field(t, l, 0) {
		case "rx-rejected":
			if field(t, l, 5) != "summary" || field(t, l, 3) != "0" {
				t.Errorf("summary line %q", l)
			}
			totals[field(t, l, 8)] += counter(t, l)
		case "rx":
			if field(t, l, 8) != "accepted" {
				t.Errorf("per-frame line for a rejected frame: %q", l)
			}
			accepted++
		default:
			t.Errorf("unexpected line %q", l)
		}
	}
	if accepted != 2 {
		t.Errorf("%d accepted records, want 2", accepted)
	}
	for _, r := range tunTraceRejects {
		if totals[r] != flood {
			t.Errorf("%s: %d, want %d", r, totals[r], flood)
		}
	}
	if !sink.closed {
		t.Error("file not closed")
	}
}

// The file stops at its budget, keeps the earliest records, and says so.
func TestTunTraceBudget(t *testing.T) {
	const budget = 8 << 10
	sink := newTraceSink()
	tr := newTunWireTrace(sink, budget)
	inner := make([]byte, hdrLen+8)
	inner[0] = tData
	for i := 0; i < 10000; i++ {
		tr.record("tx", int64(i), int64(i), 7, uint64(i), inner, "sent")
		if i%100 == 0 {
			tr.flush()
		}
	}
	tr.close()
	sink.mu.Lock()
	size := sink.buf.Len()
	sink.mu.Unlock()
	if size > budget || size < budget-2*tunTraceTrailer {
		t.Fatalf("file %d bytes, budget %d", size, budget)
	}
	lines := sink.lines(t)
	end := lines[len(lines)-1]
	if field(t, end, 0) != "trace-budget" || field(t, end, 8) != "exhausted" || counter(t, end) != budget {
		t.Fatalf("last line %q", end)
	}
	for i, l := range lines[:len(lines)-1] {
		if field(t, l, 0) != "tx" || counter(t, l) != uint64(i) || field(t, l, 5) != "data" {
			t.Fatalf("line %d: %q, want tx counter %d", i, l, i)
		}
	}
}

// A blocked disk never blocks forwarding or session control: records go to a
// bounded queue, and those that do not fit are counted, not lost silently.
func TestTunTraceBlockedWriter(t *testing.T) {
	h := setupTunHandshake(t, tunGMAC)
	h.finish(t)
	sink := newTraceSink()
	sink.gate = make(chan struct{})
	tr := newTunWireTrace(sink, 1<<30)
	h.s.trace = tr
	tr.flush() // the header write blocks
	<-sink.started
	payload := []byte("inner")
	const frames = 20000
	done := make(chan struct{})
	go func() {
		defer close(done)
		for i := uint64(1); i <= frames; i++ {
			p := tunTestFrame(h.c, i+10, payload)
			if n := h.s.open(p, len(p), h.cAddr, h.now); n != len(payload) {
				t.Errorf("frame %d: %d", i, n)
				return
			}
			if i%1000 == 0 {
				tr.flush()
			}
		}
	}()
	select {
	case <-done:
	case <-time.After(10 * time.Second):
		t.Fatal("forwarding blocked behind the trace file")
	}
	// Session control also runs while the disk is stuck.
	h.s.mu.Lock()
	h.s.collect(h.now)
	h.s.mu.Unlock()
	tr.mu.Lock()
	queued, dropped := len(tr.pending), tr.dropped.n
	tr.mu.Unlock()
	if queued > tunTraceQueue || dropped == 0 {
		t.Fatalf("queue %d bytes, %d dropped", queued, dropped)
	}
	close(sink.gate)
	tr.close()
	var rx, lost uint64
	for _, l := range sink.lines(t) {
		switch field(t, l, 0) {
		case "rx":
			rx++
		case "trace-dropped":
			lost += counter(t, l)
		default:
			t.Errorf("unexpected line %q", l)
		}
	}
	if rx+lost != frames || rx == 0 {
		t.Fatalf("%d written + %d dropped, want %d", rx, lost, frames)
	}
}

// A summary that finds the queue full keeps its count and is retried later;
// it never adds to the count of dropped packet records.
func TestTunTraceSummaryRetry(t *testing.T) {
	sink := newTraceSink()
	sink.gate = make(chan struct{})
	tr := newTunWireTrace(sink, 1<<30)
	tr.flush() // the header write blocks
	<-sink.started
	// Short tx lines fill the queue; the summaries' lines are all longer, so
	// none of them fits in the room the last dropped record left.
	var sent uint64
	for {
		tr.record("tx", 1, 1, 7, sent, nil, "sent")
		sent++
		tr.mu.Lock()
		d := tr.dropped.n
		tr.mu.Unlock()
		if d >= 3 {
			break
		}
	}
	const late = int64(1) << 62
	for i := 0; i < 5; i++ {
		tr.record("rx", late, late, 0, 0, nil, "invalid-tag")
	}
	for i := 0; i < 7; i++ {
		tr.record("rx", late, late, 0, 0, nil, "unknown-session")
	}
	tr.mu.Lock()
	queued, dropped := len(tr.pending), tr.dropped
	tr.mu.Unlock()
	for i := 0; i < 3; i++ {
		tr.flush() // every summary is deferred
	}
	tr.mu.Lock()
	if len(tr.pending) != queued || tr.dropped != dropped ||
		tr.rejects[0].n != 7 || tr.rejects[1].n != 0 || tr.rejects[2].n != 5 {
		t.Fatalf("after deferred summaries: queue %d (was %d), dropped %+v (was %+v), rejects %+v",
			len(tr.pending), queued, tr.dropped, dropped, tr.rejects)
	}
	tr.mu.Unlock()
	close(sink.gate)
	tr.close()
	var tx, lost uint64
	rejected := map[string]uint64{}
	for _, l := range sink.lines(t) {
		switch field(t, l, 0) {
		case "tx":
			tx++
		case "trace-dropped":
			lost += counter(t, l)
		case "rx-rejected":
			rejected[field(t, l, 8)] += counter(t, l)
		default:
			t.Errorf("unexpected line %q", l)
		}
	}
	if lost != dropped.n || tx+lost != sent {
		t.Errorf("%d written + %d reported dropped (counted %d), want %d sent", tx, lost, dropped.n, sent)
	}
	if rejected["invalid-tag"] != 5 || rejected["unknown-session"] != 7 || len(rejected) != 2 {
		t.Errorf("rejected summaries %v", rejected)
	}
}

// Status logging never runs under a lock the forwarding path takes: with the
// log output stalled, forwarding, session control and the trace lock all
// carry on through budget exhaustion and a write error.
func TestTunTraceStalledLog(t *testing.T) {
	for _, tc := range []struct {
		name   string
		budget int64
		err    error
	}{
		{"budget", tunTraceMinBudget, nil},
		{"write error", 1 << 20, errors.New("disk full")},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := setupTunHandshake(t, tunGMAC)
			h.finish(t)
			gate := make(chan struct{})
			entered := make(chan string, 16)
			logf := func(format string, v ...any) {
				entered <- format
				<-gate
			}
			sink := newTraceSink()
			sink.err = tc.err
			tr := newTunWireTraceLog(sink, tc.budget, logf)
			h.s.trace = tr
			payload := []byte("inner")
			done := make(chan struct{})
			go func() {
				defer close(done)
				for i := uint64(1); i <= 2000; i++ {
					p := tunTestFrame(h.c, i+10, payload)
					if n := h.s.open(p, len(p), h.cAddr, h.now); n != len(payload) {
						t.Errorf("frame %d: %d", i, n)
						return
					}
					if i%100 == 0 {
						tr.flush()
					}
				}
			}()
			select {
			case <-entered:
			case <-time.After(10 * time.Second):
				t.Fatal("no status message logged")
			}
			select {
			case <-done:
			case <-time.After(10 * time.Second):
				t.Fatal("forwarding blocked behind the stalled log")
			}
			h.s.mu.Lock()
			h.s.collect(h.now)
			h.s.mu.Unlock()
			tr.mu.Lock()
			off := tr.off()
			tr.mu.Unlock()
			if !off {
				t.Fatal("tracing still on")
			}
			close(gate)
			tr.close()
			if !sink.closed {
				t.Error("file not closed")
			}
		})
	}
}

// After a write error tracing stops; forwarding and close carry on.
func TestTunTraceWriteError(t *testing.T) {
	h := setupTunHandshake(t, tunGMAC)
	h.finish(t)
	sink := newTraceSink()
	sink.err = errors.New("disk full")
	tr := newTunWireTrace(sink, 1<<20)
	h.s.trace = tr
	tr.flush()
	deadline := time.Now().Add(5 * time.Second)
	for {
		tr.mu.Lock()
		failed := tr.failed
		tr.mu.Unlock()
		if failed {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("write error not noticed")
		}
		time.Sleep(time.Millisecond)
	}
	payload := []byte("inner")
	for i := uint64(1); i <= 100; i++ {
		p := tunTestFrame(h.c, i+10, payload)
		if n := h.s.open(p, len(p), h.cAddr, h.now); n != len(payload) {
			t.Fatalf("frame %d: %d", i, n)
		}
	}
	tr.mu.Lock()
	queued := len(tr.pending)
	tr.mu.Unlock()
	if queued != 0 {
		t.Fatalf("%d bytes queued after the failure", queued)
	}
	tr.close()
	sink.mu.Lock()
	defer sink.mu.Unlock()
	if sink.writes != 1 || !sink.closed {
		t.Fatalf("%d writes, closed %v", sink.writes, sink.closed)
	}
}

// close does not hang on a disk that never returns.
func TestTunTraceCloseUnavailable(t *testing.T) {
	sink := newTraceSink()
	sink.gate = make(chan struct{})
	defer close(sink.gate)
	tr := newTunWireTrace(sink, 1<<20)
	tr.flush()
	<-sink.started
	start := time.Now()
	tr.close()
	if d := time.Since(start); d > tunTraceCloseWait+time.Second {
		t.Fatalf("close took %v", d)
	}
	tr.record("tx", 1, 1, 1, 1, nil, "sent") // a no-op after close
}

func TestTunTraceMaxFlag(t *testing.T) {
	defer func(tun string, max int64) { *fTun, *fTunTraceMax = tun, max }(*fTun, *fTunTraceMax)
	*fTun, *fTunTraceMax = "", 1<<20
	if err := tunSetup(); err == nil || !strings.Contains(err.Error(), "require -tun") {
		t.Errorf("-tun-wire-trace-max without -tun: %v", err)
	}
}
