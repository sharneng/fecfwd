package main

// -report-target (issue #62): each loss report can also carry the sender's parity target, so a
// receiver can publish its peer's target in -status (peer_*), for a load balancer that sizes the
// peer's class cap. An approximate signal: reports are receive-triggered (at most every
// reportEvery, only while receiving from that peer), so an idle leg sends none.
//
// tReportT, 22 bytes:
//
//	[0]      tReportT
//	[1:7]    the counters, exactly as tReport
//	[7]      t: the process-wide target, as -status par_target
//	[8]      k: data packets per full block
//	[9]      max: the profile's max parity (the fixed m)
//	[10:18]  generation: random, nonzero, per process (TUN: the transport instance)
//	[18:22]  sequence: target reports in this generation, from 1
//
// A receiver before issue #62 accepts only the 7-byte tReport: it counts a tReportT as bad and
// drops it, counters included. So a sender turns -report-target on only once its peers read
// tReportT, and off before a peer is downgraded.

import (
	"crypto/rand"
	"encoding/binary"
	"flag"
	"sync"
	"sync/atomic"
	"time"
)

var fReportTarget = flag.Bool("report-target", false, "send the parity target (-status par_target, k, max) with each loss report (tReportT, issue #62); the peer must read tReportT (it drops them otherwise)")

const (
	tReportT   = 0xA8
	reportTLen = 22
	reportMax  = reportTLen // report buffers

	candWindow = time.Second // an unfamiliar generation must confirm within this
	retiredN   = 8           // replaced generations remembered (non-TUN)
)

// The sender's generation and its sequence of target reports.
var rtSend struct {
	gen uint64
	seq atomic.Uint32
}

func init() {
	var b [8]byte
	for rtSend.gen == 0 {
		if _, err := rand.Read(b[:]); err != nil {
			panic(err)
		}
		rtSend.gen = binary.BigEndian.Uint64(b[:])
	}
}

// reportGen is the generation target reports carry: a TUN process's transport instance, which
// its peer's restart detection already follows, or the process's own random value.
func reportGen() uint64 {
	if tunAuth != nil {
		return tunAuth.instance
	}
	return rtSend.gen
}

// processTarget is -status par_target at wall: the highest target across live encode loops
// (adaptive; max with none), or the fixed m.
func processTarget(wall time.Time) int {
	senders.Lock()
	defer senders.Unlock()
	return parTargetLocked(wall)
}

// parTargetLocked is processTarget with senders held.
func parTargetLocked(wall time.Time) int {
	t, any := parProf.max, false
	if !parProf.adaptive {
		return t
	}
	for s := range senders.set {
		if s.a == nil {
			continue
		}
		// The highest across sessions: the status line and the shaper class are per process,
		// and each server session has its own controller.
		if v := s.a.target(wall); !any || v > t {
			t, any = v, true
		}
	}
	return t
}

// buildReport writes the decoder's report into b: a tReportT with -report-target, else tReport.
// now samples the target: the time the report is built, not when the batch that triggered it was read.
func buildReport(d *decoder, b []byte, now time.Time) int {
	n := d.encodeReport(b)
	if !*fReportTarget {
		return n
	}
	return putTarget(b, processTarget(now), parProf.k, parProf.max, reportGen(), rtSend.seq.Add(1))
}

// putTarget turns the tReport in b[:reportLen] into a tReportT with this metadata.
func putTarget(b []byte, t, k, max int, gen uint64, seq uint32) int {
	b[0] = tReportT
	b[7], b[8], b[9] = byte(t), byte(k), byte(max)
	binary.BigEndian.PutUint64(b[10:18], gen)
	binary.BigEndian.PutUint32(b[18:22], seq)
	return reportTLen
}

// isReport: either report type, whose counters (b[1:7]) apply alike.
func isReport(b []byte, n int) bool {
	return n == reportLen && b[0] == tReport || n == reportTLen && b[0] == tReportT
}

// peerMeta is one accepted target report: the six peer_* fields, published together.
type peerMeta struct {
	t, k, max int
	gen       uint64
	seq       uint32
	at        int64 // unix nanoseconds it was received
}

func readMeta(b []byte) peerMeta {
	return peerMeta{t: int(b[7]), k: int(b[8]), max: int(b[9]),
		gen: binary.BigEndian.Uint64(b[10:18]), seq: binary.BigEndian.Uint32(b[18:22])}
}

// valid: the -f limits, a nonzero generation and a sequence from 1.
func (m *peerMeta) valid() bool {
	return m.k >= 2 && m.t <= m.max && m.k+m.max <= maxShards && m.gen != 0 && m.seq != 0
}

// peerTarget accepts the peer's target reports (issue #62 part 2). Process-wide: a client has
// one peer; a server keeps the latest accepted report of any session, with the same rules.
type peerTarget struct {
	mu sync.Mutex
	// TUN: only the transport's current remote instance counts (follow).
	tun    bool
	tunGen uint64
	// Others: the current generation and its last accepted sequence, a pending candidate, and
	// the last retiredN generations replaced.
	cur      uint64
	curSeq   uint32
	cand     uint64
	candSeq  uint32
	candAt   int64
	retired  [retiredN]uint64
	nRetired int

	shown atomic.Pointer[peerMeta] // nil: no peer_* fields

	accepted, rejected, pending atomic.Uint64 // for the stats line
}

var peerT peerTarget

// follow (TUN) sets the transport's remote instance: a new one clears the target, and only its
// reports count from then on.
func (p *peerTarget) follow(instance uint64) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.tun = true
	if instance != p.tunGen {
		p.tunGen, p.curSeq = instance, 0
		p.shown.Store(nil)
	}
}

// report takes a received report (b[:n], either type) at now.
func (p *peerTarget) report(b []byte, n int, now time.Time) {
	if n != reportTLen || b[0] != tReportT {
		return
	}
	m := readMeta(b)
	m.at = now.UnixNano()
	p.mu.Lock()
	defer p.mu.Unlock()
	switch p.accept(&m) {
	case metaAccepted:
		p.accepted.Add(1)
	case metaPending:
		p.pending.Add(1)
	default:
		p.rejected.Add(1)
	}
}

const (
	metaRejected = iota
	metaAccepted
	metaPending // an unfamiliar generation's first report: a candidate
)

func (p *peerTarget) accept(m *peerMeta) int {
	if !m.valid() {
		return metaRejected
	}
	if p.tun {
		if m.gen != p.tunGen || m.seq <= p.curSeq {
			return metaRejected
		}
		p.curSeq = m.seq
		p.shown.Store(m)
		return metaAccepted
	}
	if p.cand != 0 && m.at-p.candAt > int64(candWindow) {
		p.cand = 0 // timed out: dropped, not retired; hidden until the next current report
	}
	switch {
	case m.gen == p.cur && p.cur != 0:
		if m.seq <= p.curSeq {
			return metaRejected
		}
		p.curSeq = m.seq
		if p.cand == 0 { // while a candidate is pending, the target stays hidden
			p.shown.Store(m)
		}
		return metaAccepted
	case p.isRetired(m.gen):
		return metaRejected
	case m.gen == p.cand:
		if m.seq <= p.candSeq {
			return metaRejected
		}
		if p.cur != 0 {
			p.retire(p.cur)
		}
		p.cur, p.curSeq, p.cand = m.gen, m.seq, 0
		p.shown.Store(m)
		return metaAccepted
	}
	// Unfamiliar: the candidate (a newer one replaces it), and the target is hidden meanwhile.
	p.cand, p.candSeq, p.candAt = m.gen, m.seq, m.at
	p.shown.Store(nil)
	return metaPending
}

func (p *peerTarget) isRetired(g uint64) bool {
	for i := range min(p.nRetired, retiredN) {
		if p.retired[i] == g {
			return true
		}
	}
	return false
}

func (p *peerTarget) retire(g uint64) {
	p.retired[p.nRetired%retiredN] = g
	p.nRetired++
}
