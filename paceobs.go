package main

import (
	"fmt"
	"math"
	"runtime/metrics"
	"sync/atomic"
	"time"

	"github.com/sharneng/fecfwd/internal/pace"
	tf "github.com/sharneng/fecfwd/internal/tracefmt"
)

// -debug pace-obs (issue #44): measure where paced packets wait. Opt-in; delivery is unchanged.
//
// With trace, every paced TX stream records, exact to the ns on the trace clock: each packet's
// enqueue (KEnq), each Release (KRelease), each send call that settles packets (KSettle) and each
// change of the encode loop's phase (KPhase). fectrace pacelat replays the enqueues through the
// pacer at ideal service and splits each packet's wait into what an ideal loop would also have
// waited, the loop's service lateness and the writer's part.
//
// Online, with or without trace, the stats line gets counters whose definitions need no model:
// released packets by reason, backlog time, credit the burst cap took while backlogged, time per
// loop phase, send calls, and the Go scheduler's latency (process-wide).

// Online counters, all paced loops, cumulative (the stats line shows deltas).
var octr struct {
	funded, age, size  atomic.Uint64 // released packets by reason
	fundedBytes        atomic.Uint64
	backlogNS, clipped atomic.Uint64 // clipped: bytes
	phaseNS            [tf.PhErrSleep + 1]atomic.Uint64
	oversleepNS        atomic.Uint64 // of wait: past the read deadline (or the wait's start, if later) when the read returned on it
	lateWakeNS         atomic.Uint64 // of wait: the same span when the read returned otherwise (data, an error, a close)
	past, errsleeps    atomic.Uint64 // reads whose deadline had passed already; error sleeps
	calls, callNS      atomic.Uint64 // send calls of paced writers, their duration
	callMaxNS          atomic.Int64  // since the last stats line
}

// Paced-loop registrations, for EvPaceMark: the count, and a generation that every register and
// unregister moves (so two marks with the same generation and count 1 saw one loop throughout).
var paced struct {
	loops, gen atomic.Uint64
}

// markSnapped, if set (tests), runs between a mark's snapshot and its record.
var markSnapped func()

// paceMarkReq moves at every stats line; each loop notes it in its trace at its next wait.
var paceMarkReq atomic.Uint64

// paceObs is an encode loop's observer (sender.obs; nil without -debug pace-obs).
type paceObs struct {
	s    *sender
	tx   *stream // the loop's TX trace (nil: counters only)
	next *stream // the series to go on in, from the next moment at which its pacer is as new (start)
	off  int64   // trace clock ns = sender clock ns + off

	enq, rel, settled uint64 // ordinals: packets queued, released, settled so far

	ph       byte  // current phase (0: none yet)
	phAt     int64 // when it began, sender clock ns
	prev     byte  // the phase a flush interrupted
	dl       int64 // the current wait's deadline, sender clock ns (valid when hasDl)
	hasDl    bool  // the current wait has a deadline (the pacer's or the block timeout's)
	waitAt   int64 // the current wait's start, sender clock ns
	mark     uint64
	last     pace.Stats // pacer counters already added to octr
	lastBack int64
	lastClip uint64
}

func newPaceObs(s *sender, tx *stream) *paceObs {
	o := &paceObs{s: s}
	o.begin(tx)
	return o
}

// begin records in tx, from a new pacer on.
func (o *paceObs) begin(tx *stream) {
	o.next = nil
	if tx != nil && tx.obs {
		o.tx = tx
		o.off = int64(monoStart.Sub(tx.tr.t0))
	}
}

// stop ends the observations in tx: the pacer's setting changes, or the series. A replay of them
// needs every packet from a new pacer on, with one setting.
func (o *paceObs) stop() {
	if o.tx != nil {
		o.free()
		o.tx.event(tf.EvPaceStop, 0, 0)
		o.tx = nil
	}
}

// start goes on in the next series once the pacer is as new, nothing queued and its credit full.
// That is when the loop wakes up: right after a send, the credit isn't full.
func (o *paceObs) start() {
	n := o.next
	if n == nil || n.hdr.Pace == nil || *n.hdr.Pace != paceConfig(o.s.g.pace) || !o.s.pc.Idle(o.s.now()) {
		return
	}
	o.begin(n)
	o.enq, o.rel, o.settled, o.mark = 0, 0, 0, paceMarkReq.Load()
}

// hold publishes the fence: anything the loop measures from now on is at or after it.
func (o *paceObs) hold() {
	if o.tx != nil {
		o.tx.fence.Store(o.tx.tr.now())
	}
}

// free clears the fence: nothing is pending.
func (o *paceObs) free() {
	if o.tx != nil {
		o.tx.fence.Store(fenceNone)
	}
}

func (o *paceObs) rec(kind byte, a, b uint32, idx byte, at int64) {
	if o.tx == nil {
		return
	}
	o.tx.paceRec(&tf.Record{Kind: kind, Seq: a, B: b, Idx: idx}, at+o.off)
}

// enter switches the loop to phase ph at the sender's now, with B arg.
func (o *paceObs) enter(ph byte, arg uint32) int64 {
	now := o.s.now()
	if o.ph != 0 {
		octr.phaseNS[o.ph].Add(uint64(max(now-o.phAt, 0)))
	}
	o.ph, o.phAt = ph, now
	o.rec(tf.KPhase, uint32(ph), arg, 0, now)
	return now
}

// wait is called just before the read: dl is its deadline (zero: none), pacer whether the
// pacer's next send set it. It notes a stats tick in the trace, then frees the fence: the read
// may block for good.
func (o *paceObs) wait(dl time.Time) {
	arg := uint32(tf.WaitNone)
	o.hasDl = false
	var d int64
	if !dl.IsZero() {
		d = int64(dl.Sub(monoStart))
	}
	if o.tx != nil {
		if m := paceMarkReq.Load(); m != o.mark {
			o.mark = m
			// One look at all three under the registration lock: a loop that registers after it
			// moves gen, so late counted by it can't pass as this one-loop interval's.
			senders.Lock()
			loops, gen, late := paced.loops.Load(), paced.gen.Load(), sctr.late.Load()
			senders.Unlock()
			if markSnapped != nil {
				markSnapped()
			}
			o.tx.rec(&tf.Record{Kind: tf.KEvent, Idx: tf.EvPaceMark, Seq: uint32(late), B: uint32(gen), H0: byte(min(loops, 255))}, o.tx.tr.now())
		}
	}
	now := o.s.now()
	if !dl.IsZero() {
		w := max(d-now, 0)
		if w == 0 {
			octr.past.Add(1)
		}
		if w < tf.WaitFar {
			arg = uint32(w)
			o.dl, o.hasDl = d, true
		} else {
			arg = tf.WaitFar // beyond B's range: not split, as pacelat can't place it
		}
	}
	o.waitAt = now
	if o.ph != 0 {
		octr.phaseNS[o.ph].Add(uint64(max(now-o.phAt, 0)))
	}
	o.ph, o.phAt = tf.PhWait, now
	o.rec(tf.KPhase, tf.PhWait, arg, 0, now)
	o.free()
}

// read is called as the read returns (how: tf.Read*).
func (o *paceObs) read(how uint32) {
	o.start()
	o.hold()
	now := o.enter(tf.PhProc, how)
	// The part of the wait past its deadline, starting no earlier than the wait (a deadline
	// already past counts from the wait's start), so it never exceeds the wait: oversleep when
	// the read returned on the deadline, late wake when it returned otherwise (it ran past the
	// deadline anyway). pacelat splits the recorded wait the same way.
	if from := max(o.dl, o.waitAt); o.hasDl && now > from {
		if how == tf.ReadDeadline {
			octr.oversleepNS.Add(uint64(now - from))
		} else {
			octr.lateWakeNS.Add(uint64(now - from))
		}
	}
}

func (o *paceObs) errSleep() {
	octr.errsleeps.Add(1)
	o.enter(tf.PhErrSleep, 0)
}

// pushed notes a packet queued at now, charged c bytes.
func (o *paceObs) pushed(c int, now int64) {
	o.enq++
	o.rec(tf.KEnq, uint32(o.enq), uint32(c), 0, now)
}

// released notes a Release at now that let k packets go, and adds the pacer's counters.
func (o *paceObs) released(k int, now int64) {
	p := o.s.pc
	st := p.S
	if k > 0 {
		o.rel += uint64(k)
		o.rec(tf.KRelease, uint32(o.rel), uint32(st.ExcessPkts-o.last.ExcessPkts), 0, now)
	}
	octr.funded.Add(st.Funded - o.last.Funded)
	octr.fundedBytes.Add(st.FundedBytes - o.last.FundedBytes)
	octr.age.Add(st.AgePkts - o.last.AgePkts)
	octr.size.Add(st.SizePkts - o.last.SizePkts)
	o.last = st
	b := p.BacklogAt(now)
	octr.backlogNS.Add(uint64(max(b-o.lastBack, 0)))
	o.lastBack = max(b, o.lastBack)
	if c := uint64(st.Clipped); c > o.lastClip {
		octr.clipped.Add(c - o.lastClip)
		o.lastClip = c
	}
}

// flushing marks a flush's start (begin) and end: the phase it interrupted resumes after.
func (o *paceObs) flushing(begin bool) {
	if begin {
		o.prev = o.ph
		o.enter(tf.PhFlush, 0)
		return
	}
	o.enter(o.prev, 0)
}

// called notes one send call: started at start, returned at end (sender clock ns), settling n
// packets (sent, plus the one given up on if flags has SettleAbandoned).
func (o *paceObs) called(start, end int64, n int, flags byte) {
	d := max(end-start, 0)
	octr.calls.Add(1)
	octr.callNS.Add(uint64(d))
	for m := octr.callMaxNS.Load(); d > m && !octr.callMaxNS.CompareAndSwap(m, d); m = octr.callMaxNS.Load() {
	}
	o.settled += uint64(n)
	o.rec(tf.KSettle, uint32(o.settled), uint32(min(d, tf.DurUnknown)), flags, start)
}

// ------------------------------------------------------------ the stats line

var obs0 struct {
	v     [10]uint64
	phase [tf.PhErrSleep + 1]uint64
	sched []uint64
}

// paceObsLine is the stats line's -debug pace-obs part, since the previous line.
func paceObsLine(g *generation) string {
	if !conf.paceObs || g.pace == nil {
		return ""
	}
	v := [10]uint64{octr.funded.Load(), octr.age.Load(), octr.size.Load(), octr.fundedBytes.Load(),
		octr.backlogNS.Load(), octr.clipped.Load(), octr.oversleepNS.Load(), octr.calls.Load(), octr.callNS.Load(),
		octr.lateWakeNS.Load()}
	var d [10]uint64
	for i := range v {
		d[i] = v[i] - obs0.v[i]
	}
	obs0.v = v
	ms := func(ns uint64) float64 { return float64(ns) / 1e6 }
	var ph [tf.PhErrSleep + 1]uint64
	for i := range ph {
		x := octr.phaseNS[i].Load()
		ph[i] = x - obs0.phase[i]
		obs0.phase[i] = x
	}
	avg := 0.0
	if d[7] > 0 {
		avg = float64(d[8]) / float64(d[7]) / 1e3
	}
	s := fmt.Sprintf(" | paceobs released credit %d age %d size %d credit-bytes %d backlog %.1fms clipped %d bytes",
		d[0], d[1], d[2], d[3], ms(d[4]), d[5])
	s += fmt.Sprintf(" phase wait %.1f (oversleep %.1f late-wake %.1f) proc %.1f rel %.1f flush %.1f errsleep %.1f ms past %d errsleeps %d",
		ms(ph[tf.PhWait]), ms(d[6]), ms(d[9]), ms(ph[tf.PhProc]), ms(ph[tf.PhRel]), ms(ph[tf.PhFlush]), ms(ph[tf.PhErrSleep]),
		octr.past.Swap(0), octr.errsleeps.Swap(0))
	s += fmt.Sprintf(" calls %d avg %.1fµs max %.1fµs", d[7], avg, float64(octr.callMaxNS.Swap(0))/1e3)
	p99, top := schedLatency()
	return s + " sched-latency(all goroutines) p99 " + p99 + " max " + top
}

const schedMetric = "/sched/latencies:seconds"

// schedLatency is the Go scheduler's latency since the last call, over all goroutines of the
// process: the upper bounds of the buckets holding the 99th percentile and the largest sample,
// or "-" with no samples.
func schedLatency() (p99, top string) {
	s := []metrics.Sample{{Name: schedMetric}}
	metrics.Read(s)
	if s[0].Value.Kind() != metrics.KindFloat64Histogram {
		return "-", "-"
	}
	h := s[0].Value.Float64Histogram()
	d, prev := schedDelta(h.Counts, obs0.sched)
	obs0.sched = prev
	i99, imax := schedBuckets(d)
	if imax < 0 {
		return "-", "-"
	}
	return bound(h.Buckets[i99+1]), bound(h.Buckets[imax+1])
}

// schedDelta is counts minus prev (a fresh copy of counts is the next prev).
func schedDelta(counts, prev []uint64) (d, next []uint64) {
	d = make([]uint64, len(counts))
	for i, c := range counts {
		if i < len(prev) {
			c -= prev[i]
		}
		d[i] = c
	}
	return d, append([]uint64(nil), counts...)
}

// schedBuckets finds the bucket of the 99th percentile and the highest non-empty bucket of d
// (-1, -1 when d is empty).
func schedBuckets(d []uint64) (i99, imax int) {
	var n uint64
	imax = -1
	for i, c := range d {
		n += c
		if c > 0 {
			imax = i
		}
	}
	if n == 0 {
		return -1, -1
	}
	want := (n*99 + 99) / 100 // ceil(0.99 n)
	var cum uint64
	for i, c := range d {
		cum += c
		if cum >= want {
			return i, imax
		}
	}
	return imax, imax
}

// bound prints a bucket bound, seconds, as ≤ µs.
func bound(s float64) string {
	if math.IsInf(s, 1) {
		return "inf"
	}
	return fmt.Sprintf("≤%.0fµs", s*1e6)
}
