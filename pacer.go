package main

import (
	"flag"
	"fmt"
	"log"
	"net"
	"sync"
	"sync/atomic"
	"time"

	"github.com/sharneng/fecfwd/internal/pace"
	tf "github.com/sharneng/fecfwd/internal/tracefmt"
)

// -pace (issue #24): space the FEC packets an encode loop sends at a rate ceiling, so a clump
// (a stalled vCPU's backlog, a read batch, a block's parity) leaves spread out instead of at
// line rate. See package pace.
var (
	fPace      = flag.String("pace", "", "pace the FEC sends at this rate ceiling, bit/s, e.g. 500M: the shaper's rate plus room for parity (empty: off)")
	fPaceDelay = flag.Duration("pace-delay", 100*time.Millisecond, "with -pace: queue-age bound; a packet that has waited this long is sent at once, above the ceiling")
	fPaceBurst = flag.Int("pace-burst", 16<<10, "with -pace: burst credit, bytes")
	fPaceMax   = flag.Int("pace-max", 8<<20, "with -pace: queue-size bound, bytes (beyond it packets are sent at once)")
)

var paceCfg *pace.Config // nil: off

// paceSetup checks the -pace flags.
func paceSetup() {
	if *fPace == "" {
		if *fPaceObs {
			log.Fatalf("-pace-obs needs -pace")
		}
		return
	}
	bps, err := parseRate(*fPace)
	if err != nil || bps < 1e6 {
		log.Fatalf("-pace %s: want a rate of at least 1M bit/s (%v)", *fPace, err)
	}
	if *fPaceDelay <= 0 {
		log.Fatalf("-pace-delay %v: want a positive duration", *fPaceDelay)
	}
	if *fPaceBurst < bufSize+obfsOvh+pace.IPUDP || *fPaceMax < *fPaceBurst {
		log.Fatalf("-pace-burst %d, -pace-max %d: want %d <= burst <= max", *fPaceBurst, *fPaceMax, bufSize+obfsOvh+pace.IPUDP)
	}
	c := pace.Config{Rate: bps / 8, Burst: float64(*fPaceBurst), MaxAge: int64(*fPaceDelay), MaxBytes: *fPaceMax}
	if err := c.Check(); err != nil {
		log.Fatalf("-pace: %v", err)
	}
	paceCfg = &c
	log.Printf("pace: ceiling %.0f Mbit/s (IPv4 packets, -k overhead counted at its largest), burst %d bytes, queue bounds %v and %d bytes",
		bps/1e6, *fPaceBurst, *fPaceDelay, *fPaceMax)
}

// Pacer counters, all encode loops (shown in the stats line with -pace).
var sctr struct {
	// Waits measured at the send call (writer.settle): queue entry to the start of the call
	// that sent the packet, or gave up on it.
	out, waitNS, late atomic.Uint64
	maxWaitNS         atomic.Int64 // since the last stats line
	// From the pacer, at release.
	escapes, ageEsc, excessPkts, excessBytes atomic.Uint64
}

// sendWaited counts one packet's wait at its send call.
func sendWaited(ns int64) {
	sctr.out.Add(1)
	sctr.waitNS.Add(uint64(max(ns, 0)))
	if paceCfg != nil && ns > paceCfg.MaxAge {
		sctr.late.Add(1)
	}
	for m := sctr.maxWaitNS.Load(); ns > m && !sctr.maxWaitNS.CompareAndSwap(m, ns); m = sctr.maxWaitNS.Load() {
	}
}

var monoStart = time.Now()

func monoNow() int64 { return int64(time.Since(monoStart)) }

type qpkt struct {
	b  []byte
	to net.Addr
	at int64 // queued at, ns (sender.now)
}

// sender is an encode loop's way out: packets go to the writer at once, or with -pace through a
// queue the pacer drains.
type sender struct {
	w         *writer
	p         *pool
	pc        *pace.Pacer // nil: no queue
	now       func() int64
	wrapOvh   int    // wire wrapper overhead (obfuscation or TUN MAC)
	a         *adapt // the encode loop's controller, for par_target (nil: fixed FEC); set before register
	q         []qpkt
	qh        int
	enq, sent uint64
	last      pace.Stats // counters already added to sctr
	// -status: wire packets and bytes pushed since the last send (added to stc there), of them
	// the bytes of -shorteps parity, and the queue's gauges as of the last send.
	wPkts, wBytes, wEps uint64
	qmu                 sync.Mutex // guards the queue sample below, for the status writer
	qBytes              int64      // queued bytes
	qOld                int64      // oldest queued packet's time (valid when qAny)
	qAny                bool       // something is queued
	obs                 *paceObs   // -pace-obs (nil: off)
}

func newSender(w *writer, p *pool) *sender {
	s := &sender{w: w, p: p, now: monoNow}
	if w.ob != nil || w.wraps {
		s.wrapOvh = obfsOvh
	}
	if tunAuth != nil {
		s.wrapOvh = macOverhead
	}
	if paceCfg != nil {
		s.pc = pace.New(*paceCfg)
		w.enq, w.clock, w.waited = make([]int64, len(w.msgs)), s.clock, sendWaited
		if *fPaceObs {
			s.pc.Detail = true
			s.obs = newPaceObs(s, w.tr)
			w.called, w.flushing = s.obs.called, s.obs.flushing
		}
	}
	w.beforeFlush = s.publish
	return s
}

// publish adds the wire packets and bytes pushed since the last call to the status counters.
// It runs before any send call (writer.beforeFlush) and before the pacer releases, so the
// counters never wait on a blocked socket.
func (s *sender) publish() {
	if s.wPkts > 0 {
		stc.wire.add(s.wPkts, s.wBytes, s.wEps)
		s.wPkts, s.wBytes, s.wEps = 0, 0, 0
	}
}

// gauges publishes the pacer queue's bytes and oldest packet as one sample: both from one look
// at the queue, stored together under qmu (held for the copy only, never across I/O).
func (s *sender) gauges() {
	b, any := int64(s.pc.Bytes()), s.qh < len(s.q)
	var old int64
	if any {
		old = s.q[s.qh].at
	}
	s.qmu.Lock()
	s.qBytes, s.qOld, s.qAny = b, old, any
	s.qmu.Unlock()
}

// queue reads the sample gauges published: queued bytes, and whether anything is queued and
// since when.
func (s *sender) queue() (bytes, oldest int64, any bool) {
	s.qmu.Lock()
	defer s.qmu.Unlock()
	return s.qBytes, s.qOld, s.qAny
}

func (s *sender) clock() int64 { return s.now() }

// push queues b (a pool buffer, or a slice of one) to be sent to to. The pacer is charged
// pace.Charge: the inner length (a TX trace's Len) plus -k's largest overhead and IPv4/UDP
// headers; fectrace pace charges the same from a trace.
func (s *sender) push(b []byte, to net.Addr) { s.pushAs(b, to, false) }

// pushEps is push for a parity packet the block carries only because of -shorteps (issue #40):
// charged to eps_wire_bytes too, at the same point as to wire_bytes.
func (s *sender) pushEps(b []byte, to net.Addr) { s.pushAs(b, to, true) }

func (s *sender) pushAs(b []byte, to net.Addr, eps bool) {
	c := uint64(pace.Charge(len(b), s.wrapOvh))
	if s.pc == nil {
		// Charged once the writer holds it: a flush add makes for a full buffer publishes
		// that buffer's packets only, not this one still waiting outside it.
		s.w.add(b, to)
		s.charge(c, eps)
		return
	}
	s.charge(c, eps)
	now := s.now()
	s.enq++
	s.p.mark = s.enq // buffers put from now on may be pointed at by this packet
	s.pc.Push(int(c), now)
	if s.obs != nil {
		s.obs.pushed(int(c), now)
	}
	s.q = append(s.q, qpkt{b, to, now})
}

func (s *sender) charge(c uint64, eps bool) {
	s.wPkts++
	s.wBytes += c
	if eps {
		s.wEps += c
	}
}

// send sends what is due, and frees the buffers no queued packet points at.
func (s *sender) send() {
	s.publish()
	if s.pc == nil {
		s.w.flush()
		s.p.release()
		return
	}
	if s.obs != nil {
		s.obs.enter(tf.PhRel, 0)
	}
	now := s.now()
	k := s.pc.Release(now)
	if s.obs != nil {
		s.obs.released(k, now)
	}
	// What stays queued, published before the writer (whose implicit flushes can block) gets
	// the released packets.
	s.qh += k
	s.gauges()
	if k > 0 {
		s.count()
	}
	for i := s.qh - k; i < s.qh; i++ {
		x := &s.q[i]
		s.w.addAt(x.b, x.to, x.at)
		*x = qpkt{}
	}
	s.w.flush()
	s.sent += uint64(k)
	s.p.releaseTo(s.sent)
	if s.qh == len(s.q) {
		s.q, s.qh = s.q[:0], 0
	} else if s.qh > 1024 && s.qh > len(s.q)/2 {
		n := copy(s.q, s.q[s.qh:])
		clear(s.q[n:])
		s.q, s.qh = s.q[:n], 0
	}
	s.gauges() // after compaction: the same queue, at its new indices
}

func (s *sender) count() {
	st := s.pc.S
	sctr.escapes.Add(st.Escapes - s.last.Escapes)
	sctr.ageEsc.Add(st.AgeEscapes - s.last.AgeEscapes)
	sctr.excessPkts.Add(st.ExcessPkts - s.last.ExcessPkts)
	sctr.excessBytes.Add(st.ExcessBytes - s.last.ExcessBytes)
	s.last = st
}

// next is when the queue next has something due (ok false: empty).
func (s *sender) next() (time.Time, bool) {
	if s.pc == nil {
		return time.Time{}, false
	}
	at, ok := s.pc.Next(s.now())
	if !ok {
		return time.Time{}, false
	}
	return monoStart.Add(time.Duration(at)), true
}

// paceLine is the stats line's pacer part, since the previous line. Waits are to the send call.
var pace0 [7]uint64

func paceLine() string {
	if paceCfg == nil {
		return ""
	}
	v := [7]uint64{sctr.out.Load(), sctr.waitNS.Load(), sctr.late.Load(), sctr.escapes.Load(), sctr.ageEsc.Load(), sctr.excessPkts.Load(), sctr.excessBytes.Load()}
	d := [7]uint64{}
	for i := range v {
		d[i] = v[i] - pace0[i]
	}
	pace0 = v
	avg := 0.0
	if d[0] > 0 {
		avg = float64(d[1]) / float64(d[0]) / 1e6
	}
	return fmt.Sprintf(" | pace sent %d wait avg %.2fms max %.1fms late %d escapes %d (age %d) excess %d pkts %d bytes",
		d[0], avg, float64(sctr.maxWaitNS.Swap(0))/1e6, d[2], d[3], d[4], d[5], d[6])
}
