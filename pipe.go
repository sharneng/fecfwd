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
// at is retired, in the last message of its batch, after every packet that may point at it.
// The writer sends a message's packets, and only then gives its retirements to the shared
// pool, where the reader and decoder refill from. Channels are FIFO, so no buffer is reused
// while a queued packet still points at it. A received buffer the decoder neither kept nor
// emitted from stays in its slot for the next read.
//
// Bounds. pipeSlots slots and pipeMsgs messages circulate, each through a free and a full
// channel with room for all of them, so sends never block: a stage only waits to receive
// (a slot, a message, or the socket). Buffers in flight are bounded by the slots' buffers plus
// the decoder's ring, as without -pipeline; messages only point into them.
//
// Stop (tests): close stop and the sockets, join the stages, then reclaim. A stage that sees
// stop keeps what it holds and returns, without waiting on another; reclaim, run when no stage
// can touch anything, returns every buffer to the shared pool exactly once.

import (
	"flag"
	"fmt"
	"log"
	"net"
	"runtime"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/net/ipv4"
	"golang.org/x/sys/unix"
)

var (
	fPipeline = flag.String("pipeline", "off", "client: run the decode direction (server -> WireGuard) as goroutines: off, 2 (read+decode | write) or 3 (read | decode | write) (issue #46)")
	fPipeProf = flag.Bool("pipe-prof", false, "TEST ONLY: lock the decode direction's goroutines to threads and add their CPU and wait shares to the stats line (issue #46)")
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
	mu   sync.Mutex
	free [][]byte
	made int // buffers ever allocated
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
	s.free = append(s.free, bs...)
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
}

// rxMsg is packets for the writer to send, then buffers to retire.
type rxMsg struct {
	b      [][]byte
	to     []net.Addr
	retire [][]byte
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
}

var curPipe atomic.Pointer[rxPipe]

func newRxPipe(stages int, src sock, w *writer, x *rxPath, sp *spool, peer func() *net.UDPAddr) *rxPipe {
	p := &rxPipe{stages: stages, src: src, w: w, x: x, sp: sp, rp: pool{src: sp}, peer: peer,
		freeSlot: make(chan *rxSlot, pipeSlots), fullSlot: make(chan *rxSlot, pipeSlots),
		freeMsg: make(chan *rxMsg, pipeMsgs), fullMsg: make(chan *rxMsg, pipeMsgs),
		stop: make(chan struct{})}
	for range pipeSlots {
		s := &rxSlot{msgs: make([]ipv4.Message, batch), bufs: make([][]byte, batch)}
		for i := range s.msgs {
			s.msgs[i].Buffers = make([][]byte, 1)
		}
		p.freeSlot <- s
	}
	for range pipeMsgs {
		p.freeMsg <- &rxMsg{b: make([][]byte, 0, batch), to: make([]net.Addr, 0, batch)}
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
		return true
	}
}

func (p *rxPipe) readLoop() {
	defer p.wg.Done()
	prof := profStage("rd")
	for {
		var s *rxSlot
		prof.wait()
		select {
		case s = <-p.freeSlot:
		case <-p.stop:
			return
		}
		p.rslot = s
		ok := p.fill(s)
		prof.busy()
		if !ok {
			return
		}
		p.rslot = nil
		p.fullSlot <- s // room for every slot: never blocks
		prof.done(1)
	}
}

func (p *rxPipe) decodeLoop() {
	defer p.wg.Done()
	prof := profStage("dec")
	for {
		var s *rxSlot
		prof.wait()
		select {
		case s = <-p.fullSlot:
		case <-p.stop:
			return
		}
		prof.busy()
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
	s := <-p.freeSlot
	p.slot = s
	for {
		prof.wait()
		ok := p.fill(s)
		prof.busy()
		if !ok || !p.decode(s) {
			return
		}
		prof.done(1)
	}
}

// publish sends the message being filled to the writer and takes a free one; false: stopped
// (the message is held, for reclaim).
func (p *rxPipe) publish() bool {
	p.fullMsg <- p.cur // room for every message: never blocks
	p.cur = nil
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
		emitted = true
	}
	var retire [][]byte
	took := func(i int, kept bool) {
		switch {
		case kept:
			s.bufs[i] = nil // the decoder's now
		case emitted && !p.dead:
			// late data, sent from this buffer: reuse it only once sent
			retire = append(retire, s.bufs[i])
			s.bufs[i] = nil
		}
		emitted = false
	}
	p.x.batch(s.msgs[:s.n], s.bufs, s.now, s.tnow, out, took)
	if p.dead {
		return false
	}
	// What the decoder let go of (evicted, completed and rebuilt blocks) goes last, after every
	// packet that may point at it.
	d := p.x.d
	m := p.cur
	for _, x := range d.p.pending {
		m.retire = append(m.retire, x.b)
	}
	clear(d.p.pending)
	d.p.pending = d.p.pending[:0]
	m.retire = append(m.retire, retire...)
	if len(m.b) > 0 || len(m.retire) > 0 {
		if !p.publish() {
			return false
		}
	}
	p.x.rw.flush()
	return true
}

func (p *rxPipe) writeLoop() {
	defer p.wg.Done()
	prof := profStage("wr")
	ms := make([]*rxMsg, 0, pipeMsgs)
	for {
		prof.wait()
		select {
		case m := <-p.fullMsg:
			ms = append(ms, m)
		case <-p.stop:
			return
		}
		prof.busy()
	more: // send whatever else is queued in the same flush
		for len(ms) < pipeGather {
			select {
			case m := <-p.fullMsg:
				ms = append(ms, m)
			default:
				break more
			}
		}
		p.wcur = ms
		for _, m := range ms {
			for j, b := range m.b {
				p.w.add(b, m.to[j])
			}
		}
		p.w.flush()
		for _, m := range ms {
			p.sp.give(m.retire)
			clear(m.b)
			clear(m.to)
			clear(m.retire)
			m.b, m.to, m.retire = m.b[:0], m.to[:0], m.retire[:0]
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
				s.bufs[i] = nil
			}
		}
	}
	msg := func(m *rxMsg) {
		if m == nil {
			return
		}
		all = append(all, m.retire...)
		m.b, m.to, m.retire = m.b[:0], m.to[:0], m.retire[:0]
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
	for _, x := range d.p.pending {
		all = append(all, x.b)
	}
	d.p.pending = d.p.pending[:0]
	all = append(all, d.p.free...)
	d.p.free = d.p.free[:0]
	all = append(all, p.rp.free...)
	p.rp.free = p.rp.free[:0]
	p.sp.mu.Lock()
	all = append(all, p.sp.free...)
	p.sp.free = append(p.sp.free[:0], all...)
	p.sp.mu.Unlock()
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

// ------------------------------------------------------------ -pipe-prof

const pipeInline = "inline"

type stageProf struct {
	name           string
	cpu, waitNs, n atomic.Int64
	t0, c0         int64 // wall time a wait began; thread CPU at the last done
	lcpu, lwait, l int64 // at the last stats line (the stats goroutine's)
}

var (
	profMu     sync.Mutex
	profStages []*stageProf
	profLast   time.Time
)

// profStage locks the calling goroutine to its thread and starts measuring it as stage name
// (nil without -pipe-prof: all methods are no-ops).
func profStage(name string) *stageProf {
	if !*fPipeProf {
		return nil
	}
	runtime.LockOSThread()
	s := &stageProf{name: name, c0: threadCPU()}
	profMu.Lock()
	profStages = append(profStages, s)
	if profLast.IsZero() {
		profLast = time.Now()
	}
	profMu.Unlock()
	return s
}

func threadCPU() int64 {
	var ts unix.Timespec
	if unix.ClockGettime(unix.CLOCK_THREAD_CPUTIME_ID, &ts) != nil {
		return 0
	}
	return ts.Nano()
}

func (s *stageProf) wait() {
	if s != nil {
		s.t0 = time.Now().UnixNano()
	}
}

func (s *stageProf) busy() {
	if s != nil {
		s.waitNs.Add(time.Now().UnixNano() - s.t0)
	}
}

func (s *stageProf) done(n int) {
	if s != nil {
		c := threadCPU()
		s.cpu.Add(c - s.c0)
		s.c0 = c
		s.n.Add(int64(n))
	}
}

// profLine: per stage, since the last line, CPU and wait as % of wall time, and batches.
func profLine() string {
	profMu.Lock()
	defer profMu.Unlock()
	if len(profStages) == 0 {
		return ""
	}
	now := time.Now()
	wall := now.Sub(profLast).Nanoseconds()
	profLast = now
	s := " | prof"
	for _, st := range profStages {
		c, w, n := st.cpu.Load(), st.waitNs.Load(), st.n.Load()
		if wall > 0 {
			s += fmt.Sprintf(" %s cpu %d%% wait %d%% n %d", st.name, 100*(c-st.lcpu)/wall, 100*(w-st.lwait)/wall, n-st.l)
		}
		st.lcpu, st.lwait, st.l = c, w, n
	}
	return s
}
