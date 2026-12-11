package main

import (
	"flag"
	"fmt"
	"log"
	"net"
	"sync/atomic"
	"time"

	"github.com/sharneng/fecfwd/internal/pace"
)

// -pace (issue #24): space the FEC packets an encode loop sends, so a clump of input leaves at
// a rate tied to the recent input rate instead of all at once. Not a rate cap: see package pace.
var (
	fPace      = flag.Duration("pace", 0, "pace the FEC sends: spread bursts, with this queue-age target, e.g. 20ms (0: off; not a rate cap)")
	fPaceFloor = flag.String("pace-floor", "100M", "with -pace: lowest budget rate, bit/s (after idle, at start)")
	fPaceX     = flag.Float64("pace-x", 2, "with -pace: budget rate as a multiple of the recent input rate (>= 1)")
	fPaceBurst = flag.Int("pace-burst", 64<<10, "with -pace: burst credit, bytes")
	fPaceMax   = flag.Int("pace-max", 8<<20, "with -pace: queue-size target, bytes (beyond it packets leave at once)")
)

var smoothCfg *pace.Config // nil: off

// smoothSetup checks the -pace flags.
func smoothSetup() {
	if *fPace == 0 {
		return
	}
	if *fPace < 0 {
		log.Fatalf("-pace %v: want a positive duration, or 0 for off", *fPace)
	}
	bps, err := parseRate(*fPaceFloor)
	if err != nil {
		log.Fatalf("-pace-floor %s: %v", *fPaceFloor, err)
	}
	if *fPaceX < 1 {
		log.Fatalf("-pace-x %v: want >= 1 (below the input rate the queue would grow without bound)", *fPaceX)
	}
	if *fPaceBurst < bufSize || *fPaceMax < *fPaceBurst {
		log.Fatalf("-pace-burst %d, -pace-max %d: want %d <= burst <= max", *fPaceBurst, *fPaceMax, bufSize)
	}
	smoothCfg = &pace.Config{MaxAge: int64(*fPace), MaxBytes: *fPaceMax, Floor: bps / 8, X: *fPaceX, Burst: float64(*fPaceBurst)}
	log.Printf("pace: queue-age target %v, size target %d bytes, budget max(%.0f Mbit/s, %.1f x input), burst %d bytes",
		*fPace, *fPaceMax, bps/1e6, *fPaceX, *fPaceBurst)
}

// Pacer counters, all encode loops (shown in the stats line with -pace).
var sctr struct {
	out, waitNS, escapes, ageEsc, excessPkts, excessBytes atomic.Uint64
	maxAgeNS                                              atomic.Int64 // since the last stats line
}

var monoStart = time.Now()

func monoNow() int64 { return int64(time.Since(monoStart)) }

type qpkt struct {
	b  []byte
	to net.Addr
}

// sender is an encode loop's way out: packets go to the writer at once, or with -pace through a
// queue the pacer drains.
type sender struct {
	w         *writer
	p         *pool
	pc        *pace.Pacer // nil: no queue
	q         []qpkt
	qh        int
	enq, sent uint64
	last      pace.Stats // counters already added to sctr
}

func newSender(w *writer, p *pool) *sender {
	s := &sender{w: w, p: p}
	if smoothCfg != nil {
		s.pc = pace.New(*smoothCfg)
	}
	return s
}

// push queues b (a pool buffer, or a slice of one) to be sent to to.
func (s *sender) push(b []byte, to net.Addr) {
	if s.pc == nil {
		s.w.add(b, to)
		return
	}
	s.enq++
	s.p.mark = s.enq // buffers put from now on may be pointed at by this packet
	s.pc.Push(len(b), monoNow())
	s.q = append(s.q, qpkt{b, to})
}

// send sends what is due, and frees the buffers no queued packet points at.
func (s *sender) send() {
	if s.pc == nil {
		s.w.flush()
		s.p.release()
		return
	}
	k := s.pc.Release(monoNow())
	for i := 0; i < k; i++ {
		x := &s.q[s.qh]
		s.w.add(x.b, x.to)
		*x = qpkt{}
		s.qh++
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
	if k > 0 {
		s.count()
	}
}

func (s *sender) count() {
	st := s.pc.S
	sctr.out.Add(st.Out - s.last.Out)
	sctr.waitNS.Add(uint64(st.WaitSum - s.last.WaitSum))
	sctr.escapes.Add(st.Escapes - s.last.Escapes)
	sctr.ageEsc.Add(st.AgeEscapes - s.last.AgeEscapes)
	sctr.excessPkts.Add(st.ExcessPkts - s.last.ExcessPkts)
	sctr.excessBytes.Add(st.ExcessBytes - s.last.ExcessBytes)
	if st.MaxAge > s.last.MaxAge {
		for m := sctr.maxAgeNS.Load(); st.MaxAge > m && !sctr.maxAgeNS.CompareAndSwap(m, st.MaxAge); m = sctr.maxAgeNS.Load() {
		}
	}
	s.pc.S.MaxAge = 0 // the next max is per stats interval
	s.last = s.pc.S
}

// next is when the queue next has something due (ok false: empty).
func (s *sender) next() (time.Time, bool) {
	if s.pc == nil {
		return time.Time{}, false
	}
	at, ok := s.pc.Next(monoNow())
	if !ok {
		return time.Time{}, false
	}
	return monoStart.Add(time.Duration(at)), true
}

// smoothLine is the stats line's pacer part, since the previous line.
var smooth0 [6]uint64

func smoothLine() string {
	if smoothCfg == nil {
		return ""
	}
	v := [6]uint64{sctr.out.Load(), sctr.waitNS.Load(), sctr.escapes.Load(), sctr.ageEsc.Load(), sctr.excessPkts.Load(), sctr.excessBytes.Load()}
	d := [6]uint64{}
	for i := range v {
		d[i] = v[i] - smooth0[i]
	}
	smooth0 = v
	avg := 0.0
	if d[0] > 0 {
		avg = float64(d[1]) / float64(d[0]) / 1e6
	}
	return fmt.Sprintf(" | pace sent %d wait avg %.2fms max %.1fms escapes %d (age %d) excess %d pkts %d bytes",
		d[0], avg, float64(sctr.maxAgeNS.Swap(0))/1e6, d[2], d[3], d[4], d[5])
}
