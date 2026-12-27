package main

import (
	"encoding/binary"
	"io"
	"log"
	"os"
	"strconv"
	"sync"
	"time"
)

// Optional diagnostics for joining the clear wire session/counter with FEC
// records and captures on either side of a qdisc. Never record IP payloads.
// This is deliberately opt-in; measure throughput without this logging.
//
// The trace is bounded three ways:
//   - The file never grows past its byte budget (-tun-wire-trace-max). Records
//     stop there and one trace-budget line ends the file, which keeps the
//     earliest records.
//   - Rejected received frames, which anyone can send, are not written one by
//     one: each flush writes one rx-rejected line per reason, with the count in
//     the counter column and the first and last times.
//   - The forwarding path only appends to a bounded memory queue. One goroutine
//     does all file I/O, so a slow, full or failed disk never blocks forwarding
//     or holds a session lock. Records that find the queue full are dropped and
//     counted in a later trace-dropped line; after a write error tracing stops.
//     Status messages are logged by that goroutine too, never under a lock the
//     forwarding path takes, so a stalled log output cannot block forwarding.

const (
	tunTraceHeader     = "event,start_ns,end_ns,session,counter,kind,block,shard,result\n"
	tunTraceQueue      = 256 << 10 // bytes per queue buffer; two are allocated
	tunTraceTrailer    = 128       // bytes kept free for the trace-budget line
	tunTraceMinBudget  = 4 << 10
	tunTraceDefaultMax = 64 << 20
	tunTraceCloseWait  = 2 * time.Second
)

// Rejection reasons the receive path summarizes instead of recording per frame.
var tunTraceRejects = [...]string{"unknown-session", "replay-rejected", "invalid-tag"}

type tunTraceAgg struct {
	n           uint64
	first, last int64
}

func (a *tunTraceAgg) add(now int64) {
	if a.n == 0 {
		a.first = now
	}
	a.n++
	a.last = now
}

type tunWireTrace struct {
	mu       sync.Mutex
	pending  []byte // queued for the writer; never grows past tunTraceQueue
	spare    []byte // the writer's buffer, returned after each write
	line     []byte // scratch for formatting one record
	budget   int64  // file size limit, bytes
	reserved int64  // bytes queued so far, header included
	full     bool   // budget reached; the trace-budget line is queued
	noteFull bool   // the writer has yet to log that the budget was reached
	failed   bool   // the writer failed; tracing is off
	closed   bool
	rejects  [len(tunTraceRejects)]tunTraceAgg
	dropped  tunTraceAgg // records lost to a full queue
	kick     chan struct{}
	finished chan struct{}
	w        io.WriteCloser
	logf     func(format string, v ...any) // never called with t.mu held or by the forwarding path
}

// tunTraceQueued says what became of a line offered to the queue.
type tunTraceQueued int

const (
	tunTraceAdded     tunTraceQueued = iota
	tunTraceNoRoom                   // the queue is full; the caller decides what is lost
	tunTraceExhausted                // the file budget is reached; tracing has stopped
)

func openTunWireTrace(path string, budget int64) (*tunWireTrace, error) {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		return nil, err
	}
	return newTunWireTrace(f, budget), nil
}

// newTunWireTrace starts the writer goroutine for w. budget is raised to tunTraceMinBudget.
func newTunWireTrace(w io.WriteCloser, budget int64) *tunWireTrace {
	return newTunWireTraceLog(w, budget, log.Printf)
}

// newTunWireTraceLog is newTunWireTrace with status messages sent to logf.
func newTunWireTraceLog(w io.WriteCloser, budget int64, logf func(string, ...any)) *tunWireTrace {
	t := &tunWireTrace{
		pending:  make([]byte, 0, tunTraceQueue),
		spare:    make([]byte, 0, tunTraceQueue),
		budget:   max(budget, tunTraceMinBudget),
		kick:     make(chan struct{}, 1),
		finished: make(chan struct{}),
		w:        w,
		logf:     logf,
	}
	t.pending = append(t.pending, tunTraceHeader...)
	t.reserved = int64(len(tunTraceHeader))
	go t.writer()
	return t
}

func (t *tunWireTrace) record(event string, start, end int64, id, seq uint64, inner []byte, result string) {
	if t == nil {
		return
	}
	kind := "control"
	var block uint32
	var shard byte
	switch {
	case len(inner) == 0:
	case isReport(inner, len(inner)), isClassReport(inner, len(inner)):
		kind = "report"
	case len(inner) >= hdrLen && (inner[0] == tData || inner[0] == tParity):
		kind = "data"
		if inner[0] == tParity {
			kind = "parity"
		}
		block, shard = binary.BigEndian.Uint32(inner[1:5]), inner[5]
	default:
		kind = "other"
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.off() {
		return
	}
	if event == "rx" {
		for i, r := range tunTraceRejects {
			if r == result {
				t.rejects[i].add(start)
				return
			}
		}
	}
	if t.queueLine(event, start, end, id, seq, kind, uint64(block), uint64(shard), result) == tunTraceNoRoom {
		// Only packet records count as dropped; summaries keep their counts and retry.
		t.dropped.add(start)
	}
}

func (t *tunWireTrace) off() bool {
	return t.full || t.failed || t.closed
}

// queueLine offers one CSV record to the queue within the byte budget. It
// changes no counts: the caller accounts for a line that did not fit. t.mu is held.
func (t *tunWireTrace) queueLine(event string, start, end int64, id, seq uint64, kind string, block, shard uint64, result string) tunTraceQueued {
	b := append(t.line[:0], event...)
	b = append(b, ',')
	b = strconv.AppendInt(b, start, 10)
	b = append(b, ',')
	b = strconv.AppendInt(b, end, 10)
	b = append(b, ',')
	b = strconv.AppendUint(b, id, 10)
	b = append(b, ',')
	b = strconv.AppendUint(b, seq, 10)
	b = append(b, ',')
	b = append(b, kind...)
	b = append(b, ',')
	b = strconv.AppendUint(b, block, 10)
	b = append(b, ',')
	b = strconv.AppendUint(b, shard, 10)
	b = append(b, ',')
	b = append(b, result...)
	b = append(b, '\n')
	t.line = b
	// The queue and the file both keep room for the trace-budget line.
	if len(t.pending)+len(b)+tunTraceTrailer > cap(t.pending) {
		t.wake()
		return tunTraceNoRoom
	}
	if t.reserved+int64(len(b))+tunTraceTrailer > t.budget {
		t.exhaust(start)
		return tunTraceExhausted
	}
	t.pending = append(t.pending, b...)
	t.reserved += int64(len(b))
	if len(t.pending) >= cap(t.pending)/2 {
		t.wake()
	}
	return tunTraceAdded
}

// exhaust ends the trace at its budget with a trace-budget line. t.mu is held,
// and the queue has room for the line.
func (t *tunWireTrace) exhaust(now int64) {
	t.full = true
	b := append(t.line[:0], "trace-budget,"...)
	b = strconv.AppendInt(b, now, 10)
	b = append(b, ',')
	b = strconv.AppendInt(b, now, 10)
	b = append(b, ",0,"...)
	b = strconv.AppendInt(b, t.budget, 10)
	b = append(b, ",summary,0,0,exhausted\n"...)
	t.line = b
	t.pending = append(t.pending, b...)
	t.reserved += int64(len(b))
	t.noteFull = true // logged by the writer, outside t.mu
	t.wake()
}

// summarize queues the rejected-frame and dropped-record counts since the last
// summary. A summary that finds the queue full keeps its count unchanged and is
// retried at the next summary; it is never counted as a dropped record. t.mu is held.
func (t *tunWireTrace) summarize() {
	for i := range t.rejects {
		a := &t.rejects[i]
		if a.n != 0 && !t.full && t.queueLine("rx-rejected", a.first, a.last, 0, a.n, "summary", 0, 0, tunTraceRejects[i]) == tunTraceAdded {
			*a = tunTraceAgg{}
		}
	}
	if a := &t.dropped; a.n != 0 && !t.full && t.queueLine("trace-dropped", a.first, a.last, 0, a.n, "summary", 0, 0, "queue-full") == tunTraceAdded {
		*a = tunTraceAgg{}
	}
}

func (t *tunWireTrace) wake() {
	select {
	case t.kick <- struct{}{}:
	default:
	}
}

// writer does all file I/O and all logging, and never holds t.mu for either.
func (t *tunWireTrace) writer() {
	defer close(t.finished)
	for range t.kick {
		t.mu.Lock()
		buf := t.pending
		t.pending, t.spare = t.spare[:0], nil
		closing, failed := t.closed, t.failed
		noteFull := t.noteFull
		t.noteFull = false
		t.mu.Unlock()
		if noteFull {
			t.logf("TUN wire trace: reached its %d byte budget; tracing stopped", t.budget)
		}
		var err error
		if len(buf) > 0 && !failed {
			_, err = t.w.Write(buf)
		}
		t.mu.Lock()
		t.spare = buf[:0]
		failedNow := err != nil && !t.failed
		if failedNow {
			t.failed = true
		}
		more := false
		if closing && !t.failed {
			// Counts that found the queue full at close fit now that it is empty.
			if !t.full {
				t.summarize()
			}
			more = len(t.pending) > 0
		}
		t.mu.Unlock()
		if failedNow {
			t.logf("TUN wire trace: %v; tracing stopped", err)
		}
		if more {
			t.wake()
			continue
		}
		if closing {
			// Nothing else is queued after close, so this write was the last.
			if cerr := t.w.Close(); cerr != nil && err == nil && !failed {
				t.logf("TUN wire trace: %v", cerr)
			}
			return
		}
	}
}

// flush queues the current summaries and hands queued records to the writer.
func (t *tunWireTrace) flush() {
	if t == nil {
		return
	}
	t.mu.Lock()
	if !t.off() {
		t.summarize()
	}
	t.mu.Unlock()
	t.wake()
}

// close queues the last summaries, then lets the writer write them and close
// the file. It waits at most tunTraceCloseWait for an unavailable disk.
func (t *tunWireTrace) close() {
	if t == nil {
		return
	}
	t.mu.Lock()
	if t.closed {
		t.mu.Unlock()
		return
	}
	if !t.off() {
		t.summarize()
	}
	t.closed = true
	t.mu.Unlock()
	t.wake()
	select {
	case <-t.finished:
	case <-time.After(tunTraceCloseWait):
		// The writer may itself be stuck in logf; never wait on the log here.
		go t.logf("TUN wire trace: file still busy after %v; not waiting", tunTraceCloseWait)
	}
}
