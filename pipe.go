package main

// -pipeline (issue #46): the client's decode direction (server -> local WireGuard) split
// into goroutines, so it can use more than one core.
//
//	-pipeline 2: reader+decoder | writer
//	-pipeline 3: reader | decoder | writer
//
// The reader fills a slot (a recvmmsg batch with its buffers, read time and the WireGuard
// endpoint sampled for it). The decoder runs today's batch code (rxPath.batch) on it and puts
// the packets to send in messages of at most `batch` packets. The writer sends them with
// sendmmsg. There is one ordered decoder: FEC state, adapt and reports stay single-threaded.
//
// Buffers. A decoded packet points into a buffer the decoder owns (one it kept in its ring,
// or a received one it emitted and let go, the late-data case). So the decoder never hands a
// buffer straight back to the reader: every buffer it lets go of that a sent packet may point
// at is retired at a packet boundary, after every packet that may point at it.
// The writer sends a message's packets, and only then gives its retirements to the shared
// pool, where the reader and decoder refill from. Channels are FIFO, so no buffer is reused
// while a queued packet still points at it. A received buffer the decoder neither kept nor
// emitted from stays in its slot for the next read.
//
// Bounds. Besides the decoder's open-block budget, the pipeline applies a retirement budget
// at packet boundaries. It publishes pending retirements and waits for the writer when that
// budget is reached. One packet in progress may release or repair a block, so the bound on
// open + retiring buffers is below bufferLimit + retireLimit + maxShards buffers (each
// bufSize bytes). The rest are bounded by pipeSlots*batch receive buffers, two spoolChunk
// local caches, and the shared free cache. The writer never waits for the decoder to release
// a buffer.
//
// Stop (tests): close stop and the sockets, join the stages, then reclaim. A stage that sees
// stop keeps what it holds and returns, without waiting on another; reclaim, run when no stage
// can touch anything, returns every buffer to the shared pool exactly once.

import (
	"flag"
	"fmt"
	"log"
	"net"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/net/ipv4"
)

var (
	fPipelineTx = flag.String("pipeline-tx", "off", "run the encode direction (WireGuard -> wire), client and server, as goroutines: off, 2 (read+encode | write) or 3 (read | encode | write) (issue #46)")
	fPipeline   = flag.String("pipeline", "off", "client: run the decode direction (server -> WireGuard) as goroutines: off, 2 (read+decode | write) or 3 (read | decode | write) (issue #46)")
)

var pipeMode int // 0/1: off; 2 or 3: stages (from -pipeline)

func parsePipeline() error {
	switch *fPipeline {
	case "off", "1", "":
		pipeMode = 1
	case "2":
		pipeMode = 2
	case "3":
		pipeMode = 3
	default:
		return fmt.Errorf("-pipeline %q: want off, 2 or 3", *fPipeline)
	}
	return nil
}

const (
	spoolChunk = 32 // buffers a pool takes from the shared pool at a time
)

// Queue depths. Shallower queues serialize the stages: with 3 slots and 4 messages (the writer
// sending all 4 at once) a loopback load test reached 0.80M packets/s on 4 cores, about the
// inline loop's 0.82-0.91M; with these, 1.07-1.12M.
const (
	pipeSlots  = 8  // reader slots
	pipeMsgs   = 16 // decoder->writer messages
	pipeGather = 4  // messages the writer sends in one flush, at most (its writer holds 4*batch)
)

// spool is the buffer pool the pipeline's stages share.
type spool struct {
	mu        sync.Mutex
	free      [][]byte
	made      int // buffers ever allocated
	maxFree   int // receive cache limit; zero means unrestricted
	discarded int // buffers no longer retained by the shared pool
}

// take appends up to n free buffers to dst, allocating one if none is free.
func (s *spool) take(dst [][]byte, n int) [][]byte {
	s.mu.Lock()
	k := min(n, len(s.free))
	if k == 0 {
		s.made++
		s.mu.Unlock()
		bufsMade.Add(1)
		return append(dst, make([]byte, bufSize))
	}
	dst = append(dst, s.free[len(s.free)-k:]...)
	clear(s.free[len(s.free)-k:])
	s.free = s.free[:len(s.free)-k]
	s.mu.Unlock()
	return dst
}

func (s *spool) give(bs [][]byte) {
	if len(bs) == 0 {
		return
	}
	s.mu.Lock()
	if s.maxFree != 0 {
		n := min(len(bs), s.maxFree-len(s.free))
		s.discarded += len(bs) - n
		s.free = append(s.free, bs[:n]...)
		clear(bs) // no reference to discarded buffers survives the ownership transfer
	} else {
		s.free = append(s.free, bs...)
	}
	s.mu.Unlock()
}

func (s *spool) counts() (made, free int) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.made, len(s.free)
}

// rxSlot is one received batch on its way from the reader to the decoder.
type rxSlot struct {
	msgs []ipv4.Message
	bufs [][]byte // bufs[i] holds msgs[i]; nil: to be refilled
	n    int
	to   *net.UDPAddr // WireGuard's endpoint, sampled after the read
	now  time.Time
	tnow int64
	at   int64 // -pipe-prof: now on the profiling clock (mono)
}

// rxMsg is packets for the writer to send, then buffers to retire.
type rxMsg struct {
	b      [][]byte
	to     []net.Addr
	retire [][]byte
	// -pipe-prof: per packet, the read time (mono) of the batch that released it; when the
	// message was published, and its bytes
	at    []int64
	pub   int64
	bytes int
}

type rxPipe struct {
	stages int
	src    sock    // the wire socket
	w      *writer // to local WireGuard
	x      *rxPath
	sp     *spool
	rp     pool // the reader's
	peer   func() *net.UDPAddr

	freeSlot, fullSlot chan *rxSlot
	freeMsg, fullMsg   chan *rxMsg

	stop chan struct{}
	wg   sync.WaitGroup

	// the decoder's, reclaimed after stop
	cur  *rxMsg // being filled (nil: stopped while publishing)
	dead bool   // stopped while publishing
	slot *rxSlot
	// the reader's slot (and, in -pipeline 2, the decoder's), reclaimed after stop
	rslot *rxSlot
	wcur  []*rxMsg // the writer's, while sending

	dprof *stageProf // the decoding stage's (-pipe-prof; nil: off)

	retireLimit int64         // outstanding retirement buffers allowed before backpressure
	retired     atomic.Int64  // published retirement buffers, until the writer settles them
	retireWake  chan struct{} // writer signals when retirements fall below the limit
}

var curPipe atomic.Pointer[rxPipe]

func newRxPipe(stages int, src sock, w *writer, x *rxPath, sp *spool, peer func() *net.UDPAddr) *rxPipe {
	p := &rxPipe{stages: stages, src: src, w: w, x: x, sp: sp, rp: pool{src: sp}, peer: peer,
		freeSlot: make(chan *rxSlot, pipeSlots), fullSlot: make(chan *rxSlot, pipeSlots),
		freeMsg: make(chan *rxMsg, pipeMsgs), fullMsg: make(chan *rxMsg, pipeMsgs),
		stop: make(chan struct{}), retireLimit: int64(receiveRetireBytes / bufSize), retireWake: make(chan struct{}, 1)}
	for range pipeSlots {
		s := &rxSlot{msgs: make([]ipv4.Message, batch), bufs: make([][]byte, batch)}
		for i := range s.msgs {
			s.msgs[i].Buffers = make([][]byte, 1)
		}
		p.freeSlot <- s
	}
	for range pipeMsgs {
		p.freeMsg <- &rxMsg{b: make([][]byte, 0, batch), to: make([]net.Addr, 0, batch), at: make([]int64, 0, batch)}
	}
	if pm != nil {
		pm.latency(w)
	}
	return p
}

func (p *rxPipe) start() {
	curPipe.Store(p)
	p.cur = <-p.freeMsg
	p.wg.Add(2)
	go p.writeLoop()
	if p.stages == 3 {
		p.wg.Add(1)
		go p.readLoop()
		go p.decodeLoop()
	} else {
		go p.readDecodeLoop()
	}
}

func (p *rxPipe) stopped() bool {
	select {
	case <-p.stop:
		return true
	default:
		return false
	}
}

// fill reads into s until a batch arrives with WireGuard's endpoint known; false: stopped.
func (p *rxPipe) fill(s *rxSlot) bool {
	for {
		for i := range s.msgs {
			if s.bufs[i] == nil {
				s.bufs[i] = p.rp.get()
			}
			s.msgs[i].Buffers[0] = s.bufs[i]
		}
		n, err := p.src.pc.ReadBatch(s.msgs, 0)
		if err != nil {
			if p.stopped() {
				return false
			}
			if p.src.readErr(err) {
				continue
			}
			log.Printf("read: %v", err)
			select {
			case <-time.After(10 * time.Millisecond):
			case <-p.stop:
				return false
			}
			continue
		}
		a := p.peer()
		if a == nil {
			continue // as without -pipeline: nowhere to send yet
		}
		s.n, s.to, s.now, s.tnow = n, a, time.Now(), traceNow()
		if pm != nil {
			s.at = monoAt(s.now)
		}
		return true
	}
}

func (p *rxPipe) readLoop() {
	defer p.wg.Done()
	prof := profStage("rd")
	for {
		var s *rxSlot
		t := prof.mark()
		select {
		case s = <-p.freeSlot:
		case <-p.stop:
			return
		}
		t = prof.add(phOut, t) // waiting for a free slot: the decoder is behind
		p.rslot = s
		ok := p.fill(s)
		prof.add(phIO, t) // the read, and waiting for packets
		if !ok {
			return
		}
		p.rslot = nil
		p.fullSlot <- s // room for every slot: never blocks
		if pm != nil {
			pm.slots.set(int64(len(p.fullSlot)))
		}
		prof.done(1)
	}
}

func (p *rxPipe) decodeLoop() {
	defer p.wg.Done()
	prof := profStage("dec")
	p.dprof = prof
	for {
		var s *rxSlot
		t := prof.mark()
		select {
		case s = <-p.fullSlot:
		case <-p.stop:
			return
		}
		if t = prof.add(phIn, t); pm != nil {
			pm.slotAge.add(t - s.at)
		}
		p.slot = s
		if !p.decode(s) {
			return
		}
		p.slot = nil
		p.freeSlot <- s
		prof.done(1)
	}
}

// readDecodeLoop is -pipeline 2's first stage.
func (p *rxPipe) readDecodeLoop() {
	defer p.wg.Done()
	prof := profStage("rd+dec")
	p.dprof = prof
	s := <-p.freeSlot
	p.slot = s
	for {
		t := prof.mark()
		ok := p.fill(s)
		prof.add(phIO, t)
		if !ok || !p.decode(s) {
			return
		}
		prof.done(1)
	}
}

// publish sends the message being filled to the writer and takes a free one; false: stopped
// (the message is held, for reclaim).
func (p *rxPipe) publish() bool {
	m := p.cur
	if pm != nil {
		m.pub = mono()
		for _, b := range m.b {
			m.bytes += len(b)
		}
		pm.unpub.observe(int64(len(m.b)))
		pm.qbytes.observe(pm.qbytes.add(int64(m.bytes)))
		pm.retired.observe(pm.retired.add(int64(len(m.retire))))
	}
	p.fullMsg <- m // room for every message: never blocks
	p.cur = nil
	if pm != nil {
		pm.msgs.set(int64(len(p.fullMsg)))
	}
	t := p.dprof.mark()
	defer p.dprof.add(phOut, t) // waiting for a free message: the writer is behind
	select {
	case p.cur = <-p.freeMsg:
		return true
	case <-p.stop:
		p.dead = true
		return false
	}
}

// decode runs the decoder on a slot and publishes what to send; false: stopped.
func (p *rxPipe) decode(s *rxSlot) bool {
	emitted := false
	out := func(b []byte) {
		if p.dead {
			return
		}
		if len(p.cur.b) == cap(p.cur.b) {
			// The decoder is mid-packet: let the stats line read its counters while this waits.
			p.x.mu.Unlock()
			ok := p.publish()
			p.x.mu.Lock()
			if !ok {
				return
			}
		}
		p.cur.b = append(p.cur.b, b)
		p.cur.to = append(p.cur.to, s.to)
		if pm != nil {
			p.cur.at = append(p.cur.at, s.at) // rebuilt packets too: the batch that completed them
		}
		emitted = true
	}
	d := p.x.d
	took := func(i int, kept bool) bool {
		if kept || emitted {
			if !kept {
				// Late data was sent from the input buffer without retaining it for FEC.
				d.p.put(s.bufs[i])
			}
			s.bufs[i], s.msgs[i].Buffers[0] = nil, nil
		}
		emitted = false
		if p.dead {
			return false // reclaim finds both the held and the pending buffers
		}
		if p.retired.Load()+int64(len(d.p.pending)) >= p.retireLimit {
			// All output referencing these retirements has been queued. Let the
			// writer settle it before decoding more, without blocking the stats line.
			p.x.mu.Unlock()
			ok := p.publishRetirements()
			p.x.mu.Lock()
			return ok
		}
		return true
	}
	p.x.batch(s.msgs[:s.n], s.bufs, s.now, s.tnow, out, took)
	if p.dead || !p.publishRetirements() {
		return false
	}
	p.x.rw.flush()
	return true
}

// publishRetirements runs only at a packet boundary, with the decoder lock released.
// Retirement follows the last message that could point into any of these buffers.
func (p *rxPipe) publishRetirements() bool {
	d := p.x.d
	m := p.cur
	if pm != nil {
		pm.dpend.observe(int64(len(d.p.pending)))
	}
	for _, x := range d.p.pending {
		m.retire = append(m.retire, x.b)
	}
	if len(d.p.pending) > 0 {
		p.retired.Add(int64(len(d.p.pending)))
	}
	clear(d.p.pending)
	d.p.pending = d.p.pending[:0]
	if len(m.b) > 0 || len(m.retire) > 0 {
		if !p.publish() {
			return false
		}
	}
	if p.retired.Load() < p.retireLimit {
		return true
	}
	t := p.dprof.mark()
	defer p.dprof.add(phOut, t)
	for p.retired.Load() >= p.retireLimit {
		select {
		case <-p.retireWake:
		case <-p.stop:
			p.dead = true
			return false
		}
	}
	return true
}

func (p *rxPipe) writeLoop() {
	defer p.wg.Done()
	prof := profStage("wr")
	ms := make([]*rxMsg, 0, pipeMsgs)
	for {
		t := prof.mark()
		select {
		case m := <-p.fullMsg:
			ms = append(ms, m)
		case <-p.stop:
			return
		}
		t = prof.add(phIn, t)
		if pm != nil {
			pm.msgAge.add(t - ms[0].pub)
		}
	more: // send whatever else is queued in the same flush
		for len(ms) < pipeGather {
			select {
			case m := <-p.fullMsg:
				ms = append(ms, m)
				if pm != nil {
					pm.msgAge.add(mono() - m.pub) // at its own pickup: never before its publish
				}
			default:
				break more
			}
		}
		p.wcur = ms
		var pkts, bytes, retired int64
		for _, m := range ms {
			if pm != nil {
				pkts, bytes, retired = pkts+int64(len(m.b)), bytes+int64(m.bytes), retired+int64(len(m.retire))
				for j, b := range m.b {
					p.w.addAt(b, m.to[j], m.at[j]) // settles at its send call: read->settle latency
				}
				continue
			}
			for j, b := range m.b {
				p.w.add(b, m.to[j])
			}
		}
		if pm != nil {
			pm.wrPkts.observe(pkts)
		}
		p.w.flush()
		prof.add(phIO, t)
		if pm != nil { // before any of these messages can be published again
			pm.qbytes.add(-bytes)
			pm.retired.add(-retired)
		}
		for _, m := range ms {
			clear(m.b)
			clear(m.to)
			n := int64(len(m.retire))
			p.sp.give(m.retire)
			clear(m.retire)
			m.b, m.to, m.retire, m.at, m.bytes = m.b[:0], m.to[:0], m.retire[:0], m.at[:0], 0
			if n > 0 {
				left := p.retired.Add(-n)
				if left < p.retireLimit && left+n >= p.retireLimit {
					select {
					case p.retireWake <- struct{}{}:
					default: // a prior notification is still pending
					}
				}
			}
			p.freeMsg <- m // room for every message: never blocks
		}
		p.wcur = nil
		prof.done(len(ms))
		ms = ms[:0]
	}
}

// close stops the pipeline (closing its sockets), waits for its stages, and returns every
// buffer to the shared pool. It returns them as well, for tests to check.
func (p *rxPipe) close(socks ...*net.UDPConn) [][]byte {
	close(p.stop)
	for _, c := range socks {
		c.Close()
	}
	p.wg.Wait()
	curPipe.CompareAndSwap(p, nil)
	return p.reclaim()
}

// reclaim collects every buffer once no stage runs: slots, messages, the decoder's ring and
// pools. Messages' packets only point into these.
func (p *rxPipe) reclaim() [][]byte {
	var all [][]byte
	slot := func(s *rxSlot) {
		if s == nil {
			return
		}
		for i, b := range s.bufs {
			if b != nil {
				all = append(all, b)
			}
			s.bufs[i], s.msgs[i].Buffers[0] = nil, nil
		}
	}
	msg := func(m *rxMsg) {
		if m == nil {
			return
		}
		all = append(all, m.retire...)
		clear(m.b)
		clear(m.retire)
		m.b, m.to, m.retire, m.at = m.b[:0], m.to[:0], m.retire[:0], m.at[:0]
	}
	slot(p.rslot)
	if p.slot != p.rslot {
		slot(p.slot)
	}
	for len(p.freeSlot) > 0 {
		slot(<-p.freeSlot)
	}
	for len(p.fullSlot) > 0 {
		slot(<-p.fullSlot)
	}
	msg(p.cur)
	for _, m := range p.wcur {
		msg(m)
	}
	for len(p.freeMsg) > 0 {
		msg(<-p.freeMsg)
	}
	for len(p.fullMsg) > 0 {
		msg(<-p.fullMsg)
	}
	d := p.x.d
	d.dropAll()
	d.cs.clear()
	for _, x := range d.p.pending {
		all = append(all, x.b)
	}
	clear(d.p.pending)
	d.p.pending = d.p.pending[:0]
	all = append(all, d.p.free...)
	clear(d.p.free)
	d.p.free = d.p.free[:0]
	all = append(all, p.rp.free...)
	clear(p.rp.free)
	p.rp.free = p.rp.free[:0]
	p.sp.mu.Lock()
	all = append(all, p.sp.free...)
	// No stage will use the pool again. Its cache must remain bounded even
	// after a stop; the returned ledger includes every still-owned buffer.
	clear(p.sp.free)
	n := len(all)
	if p.sp.maxFree != 0 {
		n = min(n, p.sp.maxFree)
	}
	p.sp.free = append(p.sp.free[:0], all[:n]...)
	p.sp.mu.Unlock()
	p.retired.Store(0)
	return slices.Clip(all)
}

// pipeLine is the stats line's -pipeline part: buffers made and free, slots and messages
// queued, and with -pipe-prof each stage's share of the interval on CPU and waiting.
func pipeLine() string {
	s := ""
	if p := curPipe.Load(); p != nil {
		made, free := p.sp.counts()
		s = fmt.Sprintf(" | pipe bufs %d free %d slots-queued %d msgs-queued %d", made, free, len(p.fullSlot), len(p.fullMsg))
	}
	return s + profLine()
}
