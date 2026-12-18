package main

// -pipe-prof (test only, issue #46): where the client's decode direction spends its time, with
// or without -pipeline. Off, none of it runs: pm is nil and every stageProf method is a no-op
// on its nil receiver.
//
// Per stage (each locked to its OS thread, so the thread's CPU clock is the stage's):
//   - cpu: thread CPU time (where the platform has a thread clock; else n/a);
//   - in:  waiting for input (a read batch, or a message to send);
//   - out: waiting for a free slot or message, i.e. blocked by the next stage;
//   - io:  the read (including waiting for packets) or the send (including gathering).
//
// Pipeline-wide, since the last stats line:
//   - handoff: read->decoder pickup per batch, publish->writer pickup per message, each at its
//     own pickup (avg, max);
//   - high-water: read batches queued, messages queued (both seeded with the length at the
//     line, so a queue that stays full reads full); bytes, and retired buffers, in messages
//     published and not yet sent (the writer's flush included); buffers the decoder let go of
//     within a batch, before they're published with it; packets in the decoder's message at
//     publish and in the writer's flush. A retired buffer counts in dec-pending, then in
//     msg-retired until the writer gives it back;
//   - latency, read->settle per packet: from the read of the batch that released it (for a
//     rebuilt packet, the batch that completed its block) to the start of the send call that
//     settled it (sent or given up), p50/p99/max. The inline loop measures it the same way.
//
// The stats line only; -status doesn't carry these (deferred, see #47).

import (
	"flag"
	"fmt"
	"math/bits"
	"runtime"
	"sync"
	"sync/atomic"
	"time"
)

var (
	fPipeProf = flag.Bool("pipe-prof", false, "TEST ONLY: lock the client decode direction's goroutines to threads and add per-stage CPU and waits, handoff delays, queue high-water marks and read->settle latency to the stats line (issue #46)")
	pm        *pipeMetrics // set from -pipe-prof (nil: off)
)

func pipeProfSetup() {
	if *fPipeProf {
		pm = &pipeMetrics{}
	}
}

var monoBase = time.Now()

func mono() int64              { return int64(time.Since(monoBase)) }
func monoAt(t time.Time) int64 { return int64(t.Sub(monoBase)) }

const (
	phIn = iota
	phOut
	phIO
	nPhase
)

type stageProf struct {
	name string
	cpu  atomic.Int64
	ph   [nPhase]atomic.Int64
	n    atomic.Int64
	c0   int64         // thread CPU at the last done (the stage's goroutine only)
	lcpu int64         // at the last stats line (the stats goroutine only)
	lph  [nPhase]int64 //
	ln   int64         //
}

var (
	profMu     sync.Mutex
	profStages []*stageProf
	profLast   time.Time
	// profEpoch is the last stats line on the profiling clock (mono). A phase is charged when it
	// ends, from the later of its start and profEpoch: a wait that spans a line is cut there, so
	// no interval's share exceeds 100% (the part before the line goes uncounted).
	profEpoch atomic.Int64
)

// profStage locks the calling goroutine to its thread and starts measuring it as stage name
// (nil without -pipe-prof).
func profStage(name string) *stageProf {
	if pm == nil {
		return nil
	}
	runtime.LockOSThread()
	s := &stageProf{name: name, c0: threadCPU()}
	profMu.Lock()
	profStages = append(profStages, s)
	if profLast.IsZero() {
		profLast = time.Now()
		profEpoch.Store(monoAt(profLast))
	}
	profMu.Unlock()
	return s
}

func (s *stageProf) mark() int64 {
	if s == nil {
		return 0
	}
	return mono()
}

// add charges the time since t to phase ph and returns now.
func (s *stageProf) add(ph int, t int64) int64 {
	if s == nil {
		return 0
	}
	now := mono()
	s.ph[ph].Add(now - max(t, profEpoch.Load()))
	return now
}

func (s *stageProf) done(n int) {
	if s == nil {
		return
	}
	c := threadCPU()
	s.cpu.Add(c - s.c0)
	s.c0 = c
	s.n.Add(int64(n))
}

// dist is a running sum, count and max, taken and reset together by each stats line.
type dist struct {
	mu          sync.Mutex
	sum, n, max int64
}

func (d *dist) add(v int64) {
	d.mu.Lock()
	d.sum, d.n, d.max = d.sum+v, d.n+1, max(d.max, v)
	d.mu.Unlock()
}

func (d *dist) take() (avg, mx int64) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.n > 0 {
		avg = d.sum / d.n
	}
	mx = d.max
	d.sum, d.n, d.max = 0, 0, 0
	return avg, mx
}

// gauge is a level with its high-water mark since the last stats line.
type gauge struct{ cur, hw atomic.Int64 }

func (g *gauge) add(d int64) int64 { return g.cur.Add(d) }

// set records a level read directly (a queue's length).
func (g *gauge) set(v int64) {
	g.cur.Store(v)
	g.observe(v)
}
func (g *gauge) observe(v int64) {
	for m := g.hw.Load(); v > m && !g.hw.CompareAndSwap(m, v); m = g.hw.Load() {
	}
}

// take returns the high-water mark and restarts it at the current level.
func (g *gauge) take() int64 { return g.hw.Swap(g.cur.Load()) }

// hist counts durations in log buckets: 4 per power of two of ns.
type hist struct {
	b   [256]atomic.Int64
	max atomic.Int64
}

func histBucket(v int64) int {
	if v < 4 {
		return int(max(v, 0))
	}
	n := bits.Len64(uint64(v)) // 3..64
	return (n-2)*4 + int(uint64(v)>>(n-3))&3
}

// histLow is the smallest value in bucket i.
func histLow(i int) int64 {
	if i < 4 {
		return int64(i)
	}
	n := i/4 + 2
	return int64(4|i&3) << (n - 3)
}

func (h *hist) add(v int64) {
	h.b[histBucket(v)].Add(1)
	for m := h.max.Load(); v > m && !h.max.CompareAndSwap(m, v); m = h.max.Load() {
	}
}

// take returns the p50, p99 (lower bucket bounds), max and count, and resets.
func (h *hist) take() (p50, p99, mx, n int64) {
	var c [256]int64
	for i := range h.b {
		c[i] = h.b[i].Swap(0)
		n += c[i]
	}
	mx = h.max.Swap(0)
	if n == 0 {
		return
	}
	var acc int64
	for i, k := range c {
		acc += k
		if p50 == 0 && acc*2 >= n {
			p50 = histLow(i)
		}
		if acc*100 >= n*99 {
			p99 = histLow(i)
			break
		}
	}
	return
}

type pipeMetrics struct {
	slotAge, msgAge dist
	// slots, msgs: queue lengths (set). qbytes, retired: bytes and retired buffers in published
	// messages until the writer has sent them (add). dpend: buffers the decoder let go of in a
	// batch, before they're published with it. unpub, wrPkts: packets in the decoder's message
	// at publish, in the writer's flush (observe only).
	slots, msgs, qbytes, retired, dpend, unpub, wrPkts gauge
	lat                                                hist
}

// latency makes w measure read->settle: its packets are added with their read time (addAt),
// and each is settled at the start of its send call.
func (m *pipeMetrics) latency(w *writer) {
	w.enq = make([]int64, len(w.msgs))
	w.clock = mono
	w.waited = m.lat.add
}

func us(ns int64) string {
	if ns >= 10e6 {
		return fmt.Sprintf("%.0fms", float64(ns)/1e6)
	}
	if ns >= 1e6 {
		return fmt.Sprintf("%.1fms", float64(ns)/1e6)
	}
	return fmt.Sprintf("%dus", ns/1000)
}

// profLine: the -pipe-prof part of the stats line (see the top of this file).
func profLine() string {
	if pm == nil {
		return ""
	}
	profMu.Lock()
	defer profMu.Unlock()
	now := time.Now()
	wall := now.Sub(profLast).Nanoseconds()
	profLast = now
	profEpoch.Store(monoAt(now))
	if wall <= 0 {
		return ""
	}
	s := " | prof"
	names := [nPhase]string{"in", "out", "io"}
	for _, st := range profStages {
		c, n := st.cpu.Load(), st.n.Load()
		s += " " + st.name
		if threadCPUOK {
			s += fmt.Sprintf(" cpu %d%%", 100*(c-st.lcpu)/wall)
		} else {
			s += " cpu n/a"
		}
		for i := range nPhase {
			v := st.ph[i].Load()
			if d := v - st.lph[i]; d > 0 {
				s += fmt.Sprintf(" %s %d%%", names[i], 100*d/wall)
			}
			st.lph[i] = v
		}
		s += fmt.Sprintf(" n %d", n-st.ln)
		st.lcpu, st.ln = c, n
	}
	if p := curPipe.Load(); p != nil {
		sa, sm := pm.slotAge.take()
		ma, mm := pm.msgAge.take()
		s += fmt.Sprintf(" | handoff batch avg %s max %s msg avg %s max %s", us(sa), us(sm), us(ma), us(mm))
		// queue lengths as they are now, so a queue that stays full reads full
		pm.slots.set(int64(len(p.fullSlot)))
		pm.msgs.set(int64(len(p.fullMsg)))
		s += fmt.Sprintf(" | hw batches-queued %d msgs-queued %d msg-bytes %d msg-retired %d dec-pending %d dec-msg-pkts %d wr-pkts %d",
			pm.slots.take(), pm.msgs.take(), pm.qbytes.take(), pm.retired.take(), pm.dpend.take(), pm.unpub.take(), pm.wrPkts.take())
	}
	if p50, p99, mx, n := pm.lat.take(); n > 0 {
		s += fmt.Sprintf(" | read-settle p50 %s p99 %s max %s n %d", us(p50), us(p99), us(mx), n)
	}
	return s
}
