package main

// Each loss report also carries the sender's parity target, k and max (issue #62). The receiver's own
// reports go by k and max (peerlink.go), and it publishes all three in status-file (peer_*), for a load balancer that sizes the
// peer's class cap. An approximate signal: reports are receive-triggered (at most every
// reportEvery, only while receiving from that peer), so an idle leg sends none.
//
// tReportT, 22 bytes:
//
//	[0]      tReportT
//	[1:7]    the counters, exactly as tReport
//	[7]      t: the process-wide target, as status-file par_target
//	[8]      k: data packets per full block
//	[9]      max: the profile's max parity (the fixed m)
//	[10:18]  generation: random, nonzero, per process (TUN: the transport instance)
//	[18:22]  sequence: target reports in this generation, from 1
//
// A receiver before v0.4.0 accepts only the 7-byte tReport: it counts a tReportT as bad and drops
// it, counters included. v0.4.0 is the oldest peer that works with this build (issue #93). Older
// builds send the tReport unless told otherwise, so it is still read.

import (
	"crypto/rand"
	"encoding/binary"
	"sync"
	"sync/atomic"
	"time"
)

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

// processTarget is status-file par_target at wall: the highest target across live encode loops
// (adaptive; max with none), or the fixed m. It is within g's limits, also for a sender that
// hasn't taken g yet.
func processTarget(g *generation, wall time.Time) int {
	senders.Lock()
	defer senders.Unlock()
	return parTargetLocked(g, wall)
}

// parTargetLocked is processTarget with senders held.
func parTargetLocked(g *generation, wall time.Time) int {
	t, any := g.max, false
	if !g.adaptive {
		return t
	}
	for s := range senders.set {
		if s.c == nil {
			continue
		}
		// The highest across sessions: the status line and the shaper class are per process,
		// and each server session has its own controller.
		if v := s.c.target(g, wall); !any || v > t {
			t, any = v, true
		}
	}
	return t
}

// buildReport writes the decoder's report into b, a tReportT. now samples the target: the time the
// report is built, not when the batch that triggered it was read.
func buildReport(d *decoder, b []byte, now time.Time) int {
	d.encodeReport(b)
	g := live()
	return putTarget(b, processTarget(g, now), g.k, g.max, reportGen(), rtSend.seq.Add(1))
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

// valid: the fec limits, a nonzero generation and a sequence from 1.
func (m *peerMeta) valid() bool {
	return m.k >= 2 && m.t <= m.max && m.k+m.max <= maxShards && m.gen != 0 && m.seq != 0
}

// metaGate says which target reports count (issue #62 part 2). Each session has its own
// (peerlink.go), and the status file's peer_* fields have one (peerT).
type metaGate struct {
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
}

// peerTarget is the peer's target for the status file. Process-wide: a client has one peer; a
// server keeps the latest accepted report of any session, with the same rules.
type peerTarget struct {
	mu sync.Mutex
	metaGate

	shown atomic.Pointer[peerMeta] // nil: no peer_* fields

	accepted, rejected, pending atomic.Uint64 // for the stats line
}

var peerT peerTarget

// follow (TUN) sets the transport's remote instance: only its reports count from then on. It
// returns whether that is a new one.
func (g *metaGate) follow(instance uint64) bool {
	g.tun = true
	if instance == g.tunGen {
		return false
	}
	g.tunGen, g.curSeq = instance, 0
	return true
}

// follow (TUN) also clears the target of the instance before.
func (p *peerTarget) follow(instance uint64) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.metaGate.follow(instance) {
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
	switch p.accept(&m, m.at) {
	case metaAccepted:
		p.accepted.Add(1)
		if p.cand == 0 { // while a candidate is pending, the target stays hidden
			p.shown.Store(&m)
		}
	case metaPending:
		p.pending.Add(1)
		p.shown.Store(nil)
	default:
		p.rejected.Add(1)
	}
}

const (
	metaRejected = iota
	metaAccepted
	metaPending // an unfamiliar generation's first report: a candidate
)

// accept takes a report received at at, ns on any clock that the calls share.
func (g *metaGate) accept(m *peerMeta, at int64) int {
	if !m.valid() {
		return metaRejected
	}
	if g.tun {
		if m.gen != g.tunGen || m.seq <= g.curSeq {
			return metaRejected
		}
		g.curSeq = m.seq
		return metaAccepted
	}
	if g.cand != 0 && at-g.candAt > int64(candWindow) {
		g.cand = 0 // timed out: dropped, not retired; hidden until the next current report
	}
	switch {
	case m.gen == g.cur && g.cur != 0:
		if m.seq <= g.curSeq {
			return metaRejected
		}
		g.curSeq = m.seq
		return metaAccepted
	case g.isRetired(m.gen):
		return metaRejected
	case m.gen == g.cand:
		if m.seq <= g.candSeq {
			return metaRejected
		}
		if g.cur != 0 {
			g.retire(g.cur)
		}
		g.cur, g.curSeq, g.cand = m.gen, m.seq, 0
		return metaAccepted
	}
	// Unfamiliar: the candidate (a newer one replaces it), and the target is hidden meanwhile.
	g.cand, g.candSeq, g.candAt = m.gen, m.seq, at
	return metaPending
}

func (g *metaGate) isRetired(gen uint64) bool {
	for i := range min(g.nRetired, retiredN) {
		if g.retired[i] == gen {
			return true
		}
	}
	return false
}

func (g *metaGate) retire(gen uint64) {
	g.retired[g.nRetired%retiredN] = gen
	g.nRetired++
}
