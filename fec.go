package main

// Wire format, 8-byte header, then the payload:
//
//	[0]   type: tData or tParity
//	[1:5] block sequence number, big endian
//	[5]   index in the block: data 0..k-1, parity k..k+m-1
//	[6:8] data:   payload length, big endian
//	[6]   parity: k (data packets in this block)
//	[7]   parity: m (parity packets in this block)
//
// A third type, tReport (7 bytes, shorter than the header), carries the receiver's loss
// counters back to the sender for fec k:min:max; see adapt.go.
//
// Data packets go out at once, before their block is complete; nothing waits for FEC.
// A block closes after k data packets or after the timeout, whichever comes first; then
// its parity packets go out. A short block gets proportionally fewer parity packets, but at
// least short-min (see parityCount).
//
// The Reed-Solomon shard of a data packet is bytes [6:6+size] of its wire buffer: the
// 2-byte length followed by the payload, zero-padded to the block's largest shard. So a
// rebuilt shard carries its own length, and no payload is ever copied for encoding.

import (
	"encoding/binary"
	"math/bits"
	"reflect"
	"sync/atomic"
	"time"
	"unsafe"

	"github.com/klauspost/reedsolomon"

	fm "github.com/sharneng/fecfwd/internal/fecmodel"
	tf "github.com/sharneng/fecfwd/internal/tracefmt"
)

const (
	hdrLen            = 8
	defaultMaxPayload = 1500 // mtu: largest plain UDP payload forwarded; larger ones are dropped
	maxShards         = 255
	// ringSize is how many blocks the decoder tracks (seen masks, for dups and staleness); a
	// packet more than ringSize/2 blocks behind the newest is dropped as stale. With fec k:0 a
	// block is one packet, so this is also the reordering tolerance in packets: 2048, ~200 ms at
	// 100 Mbit/s of 1300-byte packets (512 until v0.1.1 gave only 256). ~80 bytes a block.
	ringSize   = 4096
	holdBlocks = 64 // an incomplete block keeps its buffers until this many newer blocks exist
	// Bound the decoder's packet buffers independently of the sequence window,
	// including at large mtu values. Free receive buffers have their own cap.
	receiveBufferBytes = 32 << 20
	receiveCacheBytes  = 8 << 20
	receiveRetireBytes = 8 << 20 // released by the decoder, but potentially still used by a writer
	tData              = 0xD1
	tParity            = 0xF2
)

// sizes are the packet sizes that follow from mtu:
//
//	payload  plain payload, as WireGuard sends it
//	inner    fecfwd packet: header + 2-byte length + payload (parity carries the length too)
//	recv     longest inner packet received: inner, or a report if longer (a small mtu;
//	         issue #62: every receiver takes both report types, whatever its data MTU)
//	buf      per packet buffer: recv + worst-case obfuscation growth + 1, so wrap fits
//	         and any datagram longer than the limits (or truncated to the buffer) shows as too long
type sizes struct{ payload, inner, recv, buf int }

func sizesFor(payload int) sizes {
	inner := hdrLen + 2 + payload
	recv := max(inner, reportMax)
	return sizes{payload: payload, inner: inner, recv: recv, buf: recv + obfsOvh + 1}
}

// The process's packet sizes, set by start.
var maxPayload, maxInner, maxRecv, bufSize int

func init() { setMaxPayload(defaultMaxPayload) }

func setMaxPayload(n int) { setSizes(sizesFor(n)) }

func setSizes(s sizes) { maxPayload, maxInner, maxRecv, bufSize = s.payload, s.inner, s.recv, s.buf }

// receiveBudget is shared by the UDP server's decoders under the server lock.
// It bounds open-block packet storage across all live sessions.
type receiveBudget struct {
	limit, held int
}

// pool hands out packet buffers. Buffers given back with put() become reusable only
// after release(), i.e. after the pending writes that may still point at them are done.
// With a send queue (pace), put stamps each buffer with mark, the number of packets queued
// so far, and releaseTo(n) frees only buffers stamped n or less: every packet that could point
// at them has been sent. One pool per goroutine: no locking.
type pool struct {
	receive     *receiveBudget
	codecBudget *serverCodecBudget // optional shared receive codec budget
	free        [][]byte
	maxFree     int // receive cache limit in buffers; zero means unrestricted
	pending     []pend
	mark        uint64
	src         *spool // pipeline rx: refill from this shared pool, in chunks (nil: allocate)
	// pipeline tx: a released buffer goes to ret, not free: a packet the writing stage has yet
	// to send may point at it (the encoder hands ret on after the packets it has given up)
	retire bool
	ret    [][]byte
}

// freed is a released buffer: free to reuse, or retired.
func (p *pool) freed(b []byte) {
	if p.retire {
		p.ret = append(p.ret, b)
		return
	}
	if p.maxFree == 0 || len(p.free) < p.maxFree {
		p.free = append(p.free, b)
	}
}

type pend struct {
	b    []byte
	mark uint64
}

func (p *pool) get() []byte {
	if n := len(p.free); n > 0 {
		b := p.free[n-1]
		p.free[n-1] = nil
		p.free = p.free[:n-1]
		return b
	}
	if p.src != nil {
		p.free = p.src.take(p.free, spoolChunk)
		return p.get()
	}
	bufsMade.Add(1)
	return make([]byte, bufSize)
}

var bufsMade atomic.Int64    // packet buffers ever allocated, all pools
func (p *pool) put(b []byte) { p.pending = append(p.pending, pend{b, p.mark}) }
func (p *pool) release() {
	for _, x := range p.pending {
		p.freed(x.b)
	}
	clear(p.pending)
	p.pending = p.pending[:0]
}

// releaseTo frees the pending buffers stamped sent or less (stamps only grow: a prefix).
func (p *pool) releaseTo(sent uint64) {
	i := 0
	for i < len(p.pending) && p.pending[i].mark <= sent {
		p.freed(p.pending[i].b)
		i++
	}
	if i > 0 {
		n := copy(p.pending, p.pending[i:])
		clear(p.pending[n:])
		p.pending = p.pending[:n]
	}
}

type codecs map[int]reedsolomon.Encoder

func (c codecs) get(k, m int) reedsolomon.Encoder {
	key := k<<8 | m
	if e, ok := c[key]; ok {
		return e
	}
	e, err := newCodec(k, m)
	if err != nil {
		panic(err)
	}
	c[key] = e
	return e
}

func newCodec(k, m int) (reedsolomon.Encoder, error) {
	e, err := reedsolomon.New(k, m, reedsolomon.WithMaxGoroutines(1), reedsolomon.WithInversionCache(false))
	if err == nil {
		noTable16(e)
	}
	return e, err
}

// noTable16 sets reedsolomon's private skip2B flag (v1.14.2: reedSolomon.o.skip2B).
// Without assembly (e.g. mips), a codec with fewer than 20 shards in all otherwise
// builds a global 32 MB two-byte multiplication table on first use, and a short block
// (closed by the timeout) has fewer. Its per-coefficient 128 KB lookups also miss small
// CPU caches. The SIMD paths (arm64, amd64) never use the table. It returns false if the
// field has gone (a newer library): fecfwd still works then, with the table. The test
// TestNoTable16 fails in that case.
func noTable16(e reedsolomon.Encoder) bool {
	v := reflect.ValueOf(e)
	if v.Kind() != reflect.Pointer || v.Elem().Kind() != reflect.Struct {
		return false
	}
	o := v.Elem().FieldByName("o")
	if !o.IsValid() || o.Kind() != reflect.Struct {
		return false
	}
	f := o.FieldByName("skip2B")
	if !f.IsValid() || f.Kind() != reflect.Bool {
		return false
	}
	*(*bool)(unsafe.Pointer(f.UnsafeAddr())) = true
	return true
}

// ---------------------------------------------------------------- encoder

type encoder struct {
	k, m   int    // block size; parity per k data packets (fixed, when a is nil)
	bk     int    // size of the open block: k, or 1 when it gets no parity
	minpar int    // short-min: parity floor for a short block that gets parity (capped by max)
	noPar  bool   // adaptive: the open block was opened at target 0, so it gets no parity
	alone  bool   // ... or only if it closes short (adapt.shortAlone)
	a      *adapt // fec k:min:max: chooses m per block; nil: fixed
	seq    uint32
	n      int      // data packets in the open block
	size   int      // largest shard so far (length prefix included)
	data   [][]byte // wire buffers of the open block, kept until it closes
	tmp    [][]byte
	opened time.Time
	now    func() time.Time // the clock (tests replace it)
	cs     codecs
	p      *pool
	tr     *stream // trace: block-close records (nil: off)
	// emitEps, if set, emits the parity packets a block carries only because of short-target
	// (issue #40), instead of the emit flush is given.
	emitEps func([]byte)
	timeout time.Duration // block-timeout, for the encode loop
	renew   func()        // called before a block opens: takes new settings, if any (nil: never)
}

func newEncoder(k, m int, seq uint32, p *pool, a *adapt) *encoder {
	if a == nil && m == 0 {
		// No parity: block size only matters to the decoder, which can't tell from a data packet that
		// no parity will follow and keeps it until the block is holdBlocks behind. One-packet blocks
		// keep that to holdBlocks buffers instead of holdBlocks*k, and skip the short-block timer.
		k = 1
	}
	mx := m
	if a != nil {
		mx = a.max
	}
	return &encoder{k: k, m: m, bk: k, a: a, now: time.Now, seq: seq, data: make([][]byte, k), tmp: make([][]byte, k+mx), cs: codecs{}, p: p, timeout: live().timeout}
}

// use changes the settings to generation g's, with its controller a. Only between two blocks: the
// numbers go on.
func (e *encoder) use(g *generation, a *adapt) {
	n := newEncoder(g.k, g.max, e.seq, e.p, a)
	e.k, e.m, e.bk, e.a, e.data, e.tmp = n.k, n.m, n.bk, n.a, n.data, n.tmp
	e.minpar, e.timeout = g.minPar, g.timeout
}

// add takes a buffer whose payload (n bytes) sits at buf[hdrLen:], fills in the header,
// emits the data packet and keeps the buffer for the block's parity.
func (e *encoder) add(buf []byte, n int, emit func([]byte)) {
	if e.n == 0 {
		if e.renew != nil {
			e.renew()
		}
		e.opened = e.now()
		if e.a != nil {
			// Adaptive: a block that will get no parity is one packet (see newEncoder).
			zero := e.a.target(e.opened) == 0
			e.alone = zero && e.a.shortAlone(e.opened)
			e.noPar = zero && !e.alone
			e.bk = e.k
			if e.noPar {
				e.bk = 1
			}
		}
	}
	buf[0] = tData
	binary.BigEndian.PutUint32(buf[1:5], e.seq)
	buf[5] = byte(e.n)
	binary.BigEndian.PutUint16(buf[6:8], uint16(n))
	emit(buf[:hdrLen+n])
	e.data[e.n] = buf
	if n+2 > e.size {
		e.size = n + 2
	}
	e.n++
	if e.n == e.bk {
		e.flush(emit)
	}
}

// flush closes the open block: computes and emits its parity packets.
func (e *encoder) flush(emit func([]byte)) {
	k := e.n
	if k == 0 {
		return
	}
	var m, bound, floor, base int // floor: a short block's parity without the short-target bound; base: parity without the short-target bound; packets j >= base are its extra (issue #40)
	if e.a == nil {
		m = parityCount(e.m, k, e.k, e.minpar, e.m)
	} else {
		// m is chosen now, from the latest report; a short block gets proportionally fewer,
		// but at least the floor.
		t := 0
		if !e.noPar {
			t = e.a.target(e.opened)
		}
		e.a.count(t, k)
		m = parityCount(t, k, e.bk, e.minpar, e.a.max)
		floor = m
		if t > 0 && k < e.bk && e.a.eps > 0 {
			// short-target (issue #31): at least mε(k), from a report fresh at close. t stays as
			// above: the current target, judged stale by the open time.
			bound = e.a.shortBound(k, e.now())
			base = m
			m = max(m, bound)
		} else if s, now := e.a.short.Load(), e.now(); k < e.bk && !e.noPar && (e.alone || s.alone(e.k-1, now)) {
			// No parity for full blocks, but short ones have their own correction. One parity at
			// least, so that the receiver can tell the size, also if the class reports went stale
			// since the block opened. The bound is the one in force at close, if any.
			m = max(1, min(e.minpar, e.a.max))
			floor = m
			bound = s.bound(k, now)
			m = max(m, bound) // base stays 0: all of it is there for short-target
		}
	}
	if bound <= base {
		base = m // the bound added none
	}
	stc.mSum.Add(uint64(k * m))
	if e.a != nil {
		e.a.countSent(k, m)
		e.a.countMix(fm.SentBlock{K: k, M: m, Full: k == e.k, Alone: e.noPar, Floor: floor, Max: e.a.max}, e.opened)
	}
	if m > 0 {
		stc.parityPkts.Add(uint64(m))
		size := e.size
		sh := e.tmp[:k+m]
		for i := 0; i < k; i++ {
			b := e.data[i]
			l := int(binary.BigEndian.Uint16(b[6:8]))
			clear(b[hdrLen+l : 6+size]) // zero padding; beyond what was sent
			sh[i] = b[6 : 6+size]
		}
		par := make([][]byte, 0, m) // small; m slice headers per block
		for j := 0; j < m; j++ {
			pb := e.p.get()
			sh[k+j] = pb[hdrLen : hdrLen+size]
			par = append(par, pb)
		}
		if err := e.cs.get(k, m).Encode(sh); err != nil {
			panic(err)
		}
		for j, pb := range par {
			pb[0] = tParity
			binary.BigEndian.PutUint32(pb[1:5], e.seq)
			pb[5] = byte(k + j)
			pb[6] = byte(k)
			pb[7] = byte(m)
			if j >= base && e.emitEps != nil {
				e.emitEps(pb[:hdrLen+size])
			} else {
				emit(pb[:hdrLen+size])
			}
			e.p.put(pb)
		}
	}
	if e.tr != nil && (e.a != nil || e.m > 0) {
		// With fixed fec k:0 every block is one data packet: no record needed.
		e.tr.rec(&tf.Record{Kind: tf.KBlockClose, Seq: e.seq, Idx: byte(k), H0: byte(m), H1: byte(bound)}, trc.now())
	}
	for i := 0; i < k; i++ {
		e.p.put(e.data[i])
		e.data[i] = nil
	}
	e.seq++
	e.n, e.size = 0, 0
}

// parityCount is the parity count for a block of k data packets (block size bk) at target t parity
// packets per bk: proportional, ⌈t·k/bk⌉, and for a short block (k < bk) at least the floor n,
// capped by mmax (issue #16). t = 0 still means none, and a full block is unchanged.
//
// The floor is capped by max, not by t: t is a mean over all traffic and understates the risk to
// a block of one or two packets, which loses everything with its few parity packets. The cost is
// that every short block pays n even when the measured loss is low, and that at t < n a block of
// bk-1 gets n parity packets while one of bk gets t.
func parityCount(t, k, bk, n, mmax int) int {
	if t <= 0 {
		return 0
	}
	m := (t*k + bk - 1) / bk
	if k < bk {
		m = max(m, min(n, mmax))
	}
	return m
}

// ---------------------------------------------------------------- decoder

type block struct {
	seq      uint32
	used     bool
	done     bool // all data delivered (received or rebuilt)
	evicted  bool // left incomplete too long, or its repair failed: its buffers were dropped
	acct     bool // accounted for loss: indices < acctN were charged as lost unless seen,
	acctN    int  // data indices < acctK as unrecovered unless seen or done
	acctK    int
	class    byte   // the class it was accounted in (classes.go)
	left     int    // its data packets still charged as lost
	classGen uint32 // classCount.gen it was counted in
	k, m     int    // known once a parity packet arrives
	size     int
	got      int
	seen     [4]uint64    // indices received, by the header's 1-byte index
	deliv    [4]uint64    // data indices delivered, received or rebuilt
	bufs     *[256][]byte // received buffers; only while the block is open (nil otherwise)
}

func (b *block) has(i int) bool { return b.seen[i>>6]&(1<<(i&63)) != 0 }
func (b *block) mark(i int)     { b.seen[i>>6] |= 1 << (i & 63) }

func (b *block) delivered(i int) bool { return b.deliv[i>>6]&(1<<(i&63)) != 0 }
func (b *block) deliver(i int)        { b.deliv[i>>6] |= 1 << (i & 63) }

type decoder struct {
	ring        [ringSize]block
	top         uint32
	started     bool
	age         int // blocks since the start (or a sender restart), up to holdBlocks: blocks before it aren't accounted
	lastN       int // shards and data packets of the last block accounted: the size assumed for a gap
	lastK       int
	cs          receiveCodecs
	p           *pool
	slots       []*[256][]byte // free slot arrays for open blocks
	bufferLimit int            // max packet buffers owned by open blocks, including repair
	bufferCount int
	sh          [][]byte
	miss        []int
	// counters
	delivered, rebuilt, dups, stale, bad uint64
	codecLimited                         uint64 // repairs skipped when codec cache or construction work has no room
	// Blocks that lost their repair to the receive buffer limit, once per block: evicted when a
	// new packet could not be retained, or skipped when the missing shards did not fit.
	rxEvict, rxSkip uint64
	// wire loss, accounted per block once it is holdBlocks behind (see account)
	expected, lost, unrecovered, late uint64
	lateData                          uint64 // late data packets of blocks not rebuilt: unrecovered, net
	runs                              runTracker
	rep                               lossReport // what the reports carry
	cls                               classCount // and the class reports
	peer                              peerLink   // the peer's k and max, which both go by
}

// dcount is a snapshot of decoder counters, summed over a server's sessions.
type dcount struct {
	delivered, rebuilt, dups, stale, bad uint64
	codecLimited                         uint64
	rxEvict, rxSkip                      uint64
	expected, lost, unrecovered, late    uint64
	runs                                 lossRuns
	long                                 longRuns
	cls                                  classTotals
	peer                                 peerCount
}

func (d *decoder) counts() dcount {
	return dcount{d.delivered, d.rebuilt, d.dups, d.stale, d.bad, d.codecLimited, d.rxEvict, d.rxSkip, d.expected, d.lost, d.unrecovered, d.late, d.runs.lossRuns, d.rep.out, d.cls.totals(), d.peer.count(time.Now())}
}

// rxLimited is the blocks that lost their repair to the receive buffer limit.
func (c dcount) rxLimited() uint64 { return c.rxEvict + c.rxSkip }

func (a *dcount) add(b dcount) {
	a.delivered += b.delivered
	a.rebuilt += b.rebuilt
	a.dups += b.dups
	a.stale += b.stale
	a.bad += b.bad
	a.codecLimited += b.codecLimited
	a.rxEvict += b.rxEvict
	a.rxSkip += b.rxSkip
	a.expected += b.expected
	a.lost += b.lost
	a.unrecovered += b.unrecovered
	a.late += b.late
	a.runs.add(b.runs)
	a.long.add(b.long)
	a.cls.add(b.cls)
	a.peer.add(b.peer)
}

func newDecoder(p *pool) *decoder {
	p.maxFree = receiveCacheBytes / bufSize
	if p.src != nil {
		p.src.maxFree = p.maxFree // set before the receive pipeline starts
	}
	return &decoder{cs: newReceiveCodecs(p.codecBudget), p: p, sh: make([][]byte, maxShards), miss: make([]int, 0, maxShards), lastN: 1, lastK: 1, cls: newClassCount(0),
		bufferLimit: min(holdBlocks*maxShards, receiveBufferBytes/bufSize), rep: newLossReport(0)}
}

// restart discards a previous sender's block state while retaining cumulative
// counters and returning buffers through the normal pool ownership path. Keep
// the codec cache and construction budget across restarts.
func (d *decoder) restart() {
	for i := range d.ring {
		d.drop(&d.ring[i])
		d.ring[i] = block{}
	}
	d.started, d.age, d.lastN, d.lastK = false, 0, 1, 1
	d.runs.reset()
	d.rep.restart()
	d.cls.settle(runCounted)
	d.setPeer(0, 0) // until the new sender's first report
}

// account adds a block that has fallen holdBlocks behind to the loss counters. Shards
// expected: k+m once a parity packet told us; otherwise the highest index seen + 1 (a block
// whose parity was all lost is under-counted); a block never seen is sized like the last one.
// The block keeps what it was charged (acct*), so packets arriving later are matched to it.
func (d *decoder) account(b *block) {
	got := 0
	for _, w := range b.seen {
		got += bits.OnesCount64(w)
	}
	n, k := b.k+b.m, b.k
	if got == 0 {
		n, k = d.lastN, d.lastK // a gap: a whole block lost, sized like the last one
	} else if k > 0 {
		// Only shards of the block count as received. A data shard that came before the parity may
		// have an index past its end, though not from a fecfwd sender.
		got = 0
		for i := range n {
			if b.has(i) {
				got++
			}
		}
	} else {
		for i := 3; i >= 0; i-- {
			if b.seen[i] != 0 {
				n = i*64 + bits.Len64(b.seen[i])
				break
			}
		}
		k = n
	}
	d.expected += uint64(n)
	d.lost += uint64(n - got)
	unrec := 0
	for i := 0; i < k; i++ {
		if !b.delivered(i) {
			unrec++
		}
	}
	d.unrecovered += uint64(unrec)
	d.runs.block(b, n, got)
	d.cls.settle(d.rep.block(b, n, got, k))
	d.cls.account(b, k, unrec, d.rep.holds(b), d.rep.cut(b))
	d.lastN, d.lastK = n, k
	b.acct, b.acctN, b.acctK = true, n, k
}

// drop gives back a block's buffers (via the pool: a pending write may still point at
// them) and its slot array. The seen mask stays, so late packets still count as dups.
func (d *decoder) drop(b *block) {
	if b.bufs == nil {
		return
	}
	for i, x := range b.bufs {
		if x != nil {
			d.p.put(x)
			d.countBuffers(-1)
			b.bufs[i] = nil
		}
	}
	if len(d.slots) < holdBlocks {
		d.slots = append(d.slots, b.bufs)
	}
	b.bufs = nil
}

// countBuffers updates both the decoder's and the optional server-wide budget.
func (d *decoder) countBuffers(n int) {
	d.bufferCount += n
	if q := d.p.receive; q != nil {
		q.held += n
	}
}

func (d *decoder) canRetain(n int) bool {
	if n > d.bufferLimit-d.bufferCount {
		return false
	}
	q := d.p.receive
	return q == nil || n <= q.limit-q.held
}

// discard releases an idle session's decoder. The server's reader may already
// be flushing packets pointing into these buffers, so let those references
// expire instead of returning the buffers to the shared pool for reuse.
func (d *decoder) discard() {
	d.countBuffers(-d.bufferCount)
	clear(d.ring[:])
	d.slots, d.sh = nil, nil
	d.cs.clear()
}

// dropAll lets go of every buffer the decoder holds (pipeline rx's reclaim, after stop).
func (d *decoder) dropAll() {
	for i := range d.ring {
		d.drop(&d.ring[i])
	}
}

func (d *decoder) recycle(b *block, seq uint32) {
	d.drop(b)
	*b = block{seq: seq, used: true}
}

// advance moves top to seq, evicting the buffers of blocks that fall holdBlocks behind:
// a block that hasn't completed by then is given up on (its later data still gets delivered).
// Those blocks are accounted for loss; a block never seen is a gap, lost whole.
func (d *decoder) advance(seq uint32) {
	steps := seq - d.top
	if steps > ringSize {
		steps = ringSize
	}
	for s := seq - steps + 1; s != seq+1; s++ {
		old := s - holdBlocks
		b := &d.ring[old%ringSize]
		seen := b.used && b.seq == old
		if seen && b.bufs != nil {
			d.drop(b)
			b.evicted = true
		}
		if d.age < holdBlocks {
			d.age++
		}
		if d.age < holdBlocks {
			continue // old is before the first block: nothing to account
		}
		if !seen {
			// A gap: charge it as a whole block lost, sized like the last one, and keep that in
			// its slot so late packets can be matched to the charge. The slot's old content is a
			// block ringSize back, past the stale limit.
			d.recycle(b, old)
			b.evicted = true
		}
		d.account(b)
	}
	d.top = seq
}

// validFrame checks the wire header and length without allocating or using session state.
func validFrame(buf []byte, n int) bool {
	if n < hdrLen || n > maxInner || n > len(buf) {
		return false
	}
	idx := int(buf[5])
	switch buf[0] {
	case tData:
		l := int(binary.BigEndian.Uint16(buf[6:8]))
		return l > 0 && l == n-hdrLen && l <= maxPayload && idx < maxShards
	case tParity:
		k, m := int(buf[6]), int(buf[7])
		// A shard is the 2-byte length and a payload of at least 1 byte (empty ones aren't sent).
		return k > 0 && m > 0 && k+m <= maxShards && idx >= k && idx < k+m && n-hdrLen >= 3
	}
	return false
}

// valid also checks a known block's k, m and shard size before anything changes.
func (d *decoder) valid(buf []byte, n int) bool {
	if !validFrame(buf, n) {
		return false
	}
	seq := binary.BigEndian.Uint32(buf[1:5])
	b := &d.ring[seq%ringSize]
	if !b.used || b.seq != seq || b.k == 0 {
		return true
	}
	if buf[0] == tData {
		return int(buf[5]) < b.k
	}
	return int(buf[6]) == b.k && int(buf[7]) == b.m && n-hdrLen == b.size
}

// packet handles one received wire packet in buf[:n]. Payloads to deliver go to out.
// It returns true if it kept buf (the caller must not reuse it).
func (d *decoder) packet(buf []byte, n int, out func([]byte)) bool {
	if !d.valid(buf, n) {
		d.bad++
		return false
	}
	return d.packetValid(buf, n, out)
}

// packetValid handles a frame whose own and block-specific fields have been checked.
func (d *decoder) packetValid(buf []byte, n int, out func([]byte)) bool {
	typ, seq, idx := buf[0], binary.BigEndian.Uint32(buf[1:5]), int(buf[5])
	if d.started {
		diff := int32(seq - d.top)
		switch {
		case diff >= ringSize/2 || diff <= -ringSize:
			// A sender restart: release all previous block state without charging loss.
			d.restart()
		case diff > 0:
			d.advance(seq)
		case diff <= -ringSize/2:
			d.stale++
			return false
		}
	}
	if !d.started {
		d.top, d.started = seq, true
	}
	b := &d.ring[seq%ringSize]
	if !b.used || b.seq != seq {
		d.recycle(b, seq)
	}
	// A reordered block may first arrive after its retention window. It still
	// contributes data and duplicate/loss accounting, but cannot reopen for FEC.
	if int32(d.top-seq) >= holdBlocks {
		b.evicted = true
	}
	if b.has(idx) {
		d.dups++
		return false
	}
	if b.acct {
		// Its block was already accounted. Only a shard that was charged as lost is "late" (and
		// netted out of the report); one the accounting didn't know of (e.g. parity of a block
		// accounted before any parity arrived) just becomes expected.
		if idx < b.acctN {
			d.late++
			saved := typ == tData && idx < b.acctK && !b.delivered(idx)
			if saved {
				d.lateData++
				d.cls.late(b, d.rep.holds(b), d.rep.cut(b))
			}
			d.rep.arrived(b, idx, saved)
		} else {
			d.expected++
			d.rep.expected++
		}
	}
	switch typ {
	case tData:
		b.mark(idx)
		if !b.delivered(idx) {
			b.deliver(idx)
			out(buf[hdrLen:n])
			d.delivered++
		}
		if b.done || b.evicted {
			return false // nothing left to rebuild: don't keep it
		}
	case tParity:
		b.mark(idx)
		if b.done || b.evicted {
			return false
		}
		b.k, b.m, b.size = int(buf[6]), int(buf[7]), n-hdrLen
	}
	if !d.canRetain(1) {
		// Stop retaining this block for repair. Received data has already been
		// delivered, and its masks remain for duplicate and loss accounting.
		d.drop(b)
		b.evicted = true // later packets of the block return above: counted once
		d.rxEvict++
		return false
	}
	if b.bufs == nil {
		if n := len(d.slots); n > 0 {
			b.bufs = d.slots[n-1]
			d.slots[n-1] = nil
			d.slots = d.slots[:n-1]
		} else {
			b.bufs = new([256][]byte)
		}
	}
	b.bufs[idx] = buf
	d.countBuffers(1)
	b.got++
	if b.k > 0 && b.got >= b.k {
		if !d.rebuild(b, out) {
			// Inconsistent shards: give up on repair, but data still arriving is delivered.
			b.evicted = true
		}
		d.drop(b)
	}
	return true
}

// rebuild delivers a complete block's missing data. It marks the block done only if all of it
// was delivered; false: the shards were inconsistent, and what is still missing wasn't rebuilt.
func (d *decoder) rebuild(b *block, out func([]byte)) bool {
	k, m, size := b.k, b.m, b.size
	miss := d.miss[:0]
	largest := 0
	for i := 0; i < k; i++ {
		if b.bufs[i] == nil {
			miss = append(miss, i)
		} else {
			largest = max(largest, int(binary.BigEndian.Uint16(b.bufs[i][6:8])))
		}
	}
	if len(miss) == 0 {
		b.done = true
		return true
	}
	if !d.canRetain(len(miss)) {
		d.rxSkip++   // rebuild runs once per block: the caller evicts it either way
		return false // not enough room to allocate every missing data shard
	}
	if largest+2 > size {
		d.bad++
		return false
	}
	codec, err := d.cs.get(k, m, time.Now())
	if err != nil {
		d.bad++
		return false
	}
	if codec == nil {
		d.codecLimited++
		return false
	}
	sh := d.sh[:k+m]
	defer clear(sh) // scratch references must not keep released packet buffers alive
	for i := 0; i < k+m; i++ {
		x := b.bufs[i]
		switch {
		case x == nil && i < k:
			nb := d.p.get()
			b.bufs[i] = nb
			d.countBuffers(1)
			sh[i] = nb[6:6] // empty with capacity: the library fills it in place
		case x == nil:
			sh[i] = nil
		case i < k:
			l := int(binary.BigEndian.Uint16(x[6:8]))
			clear(x[hdrLen+l : 6+size])
			sh[i] = x[6 : 6+size]
		default:
			sh[i] = x[hdrLen : hdrLen+size]
		}
	}
	if err := codec.ReconstructData(sh); err != nil {
		d.bad++
		return false
	}
	ok := true
	for _, i := range miss {
		x := b.bufs[i]
		if len(sh[i]) != size || &sh[i][0] != &x[6] { // must be filled in place, as asked
			d.bad++
			ok = false
			continue
		}
		l := int(binary.BigEndian.Uint16(x[6:8]))
		if l == 0 || 2+l > size { // a length validFrame refuses: inconsistent parity
			d.bad++
			ok = false
			continue
		}
		x[0], x[5] = tData, byte(i)
		binary.BigEndian.PutUint32(x[1:5], b.seq)
		b.deliver(i)
		out(x[hdrLen : hdrLen+l])
		d.rebuilt++
	}
	b.done = ok
	return ok
}
