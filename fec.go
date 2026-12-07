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
// Data packets go out at once, before their block is complete; nothing waits for FEC.
// A block closes after k data packets or after the timeout, whichever comes first; then
// its parity packets go out. A short block gets proportionally fewer parity packets.
//
// The Reed-Solomon shard of a data packet is bytes [6:6+size] of its wire buffer: the
// 2-byte length followed by the payload, zero-padded to the block's largest shard. So a
// rebuilt shard carries its own length, and no payload is ever copied for encoding.

import (
	"encoding/binary"
	"reflect"
	"sync/atomic"
	"time"
	"unsafe"

	"github.com/klauspost/reedsolomon"
)

const (
	hdrLen    = 8
	bufSize   = 2048 // per packet buffer; payloads up to bufSize-hdrLen
	maxShards = 255
	// ringSize is how many blocks the decoder tracks (seen masks, for dups and staleness); a
	// packet more than ringSize/2 blocks behind the newest is dropped as stale. With -f k:0 a
	// block is one packet, so this is also the reordering tolerance in packets: 2048, ~200 ms at
	// 100 Mbit/s of 1300-byte packets (512 until v0.1.1 gave only 256). ~80 bytes a block.
	ringSize   = 4096
	holdBlocks = 64 // an incomplete block keeps its buffers until this many newer blocks exist
	tData      = 0xD1
	tParity    = 0xF2
)

// pool hands out packet buffers. Buffers given back with put() become reusable only
// after release(), i.e. after the pending writes that may still point at them are done.
// One pool per goroutine: no locking.
type pool struct{ free, pending [][]byte }

func (p *pool) get() []byte {
	if n := len(p.free); n > 0 {
		b := p.free[n-1]
		p.free = p.free[:n-1]
		return b
	}
	bufsMade.Add(1)
	return make([]byte, bufSize)
}

var bufsMade atomic.Int64    // packet buffers ever allocated, all pools
func (p *pool) put(b []byte) { p.pending = append(p.pending, b) }
func (p *pool) release() {
	p.free = append(p.free, p.pending...)
	p.pending = p.pending[:0]
}

type codecs map[int]reedsolomon.Encoder

func (c codecs) get(k, m int) reedsolomon.Encoder {
	key := k<<8 | m
	if e, ok := c[key]; ok {
		return e
	}
	e, err := reedsolomon.New(k, m, reedsolomon.WithMaxGoroutines(1), reedsolomon.WithInversionCache(false))
	if err != nil {
		panic(err)
	}
	noTable16(e)
	c[key] = e
	return e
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
	k, m   int
	seq    uint32
	n      int      // data packets in the open block
	size   int      // largest shard so far (length prefix included)
	data   [][]byte // wire buffers of the open block, kept until it closes
	tmp    [][]byte
	opened time.Time
	cs     codecs
	p      *pool
}

func newEncoder(k, m int, seq uint32, p *pool) *encoder {
	if m == 0 {
		// No parity: block size only matters to the decoder, which can't tell from a data packet that
		// no parity will follow and keeps it until the block is holdBlocks behind. One-packet blocks
		// keep that to holdBlocks buffers instead of holdBlocks*k, and skip the short-block timer.
		k = 1
	}
	return &encoder{k: k, m: m, seq: seq, data: make([][]byte, k), tmp: make([][]byte, k+m), cs: codecs{}, p: p}
}

// add takes a buffer whose payload (n bytes) sits at buf[hdrLen:], fills in the header,
// emits the data packet and keeps the buffer for the block's parity.
func (e *encoder) add(buf []byte, n int, emit func([]byte)) {
	if e.n == 0 {
		e.opened = time.Now()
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
	if e.n == e.k {
		e.flush(emit)
	}
}

// flush closes the open block: computes and emits its parity packets.
func (e *encoder) flush(emit func([]byte)) {
	k := e.n
	if k == 0 {
		return
	}
	m := (e.m*k + e.k - 1) / e.k
	if m > 0 {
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
			emit(pb[:hdrLen+size])
			e.p.put(pb)
		}
	}
	for i := 0; i < k; i++ {
		e.p.put(e.data[i])
		e.data[i] = nil
	}
	e.seq++
	e.n, e.size = 0, 0
}

// ---------------------------------------------------------------- decoder

type block struct {
	seq     uint32
	used    bool
	done    bool // all data delivered (received or rebuilt)
	evicted bool // left incomplete too long: its buffers were dropped
	k, m    int  // known once a parity packet arrives
	size    int
	got     int
	seen    [4]uint64    // indices received, by the header's 1-byte index
	bufs    *[256][]byte // received buffers; only while the block is open (nil otherwise)
}

func (b *block) has(i int) bool { return b.seen[i>>6]&(1<<(i&63)) != 0 }
func (b *block) mark(i int)     { b.seen[i>>6] |= 1 << (i & 63) }

type decoder struct {
	ring    [ringSize]block
	top     uint32
	started bool
	cs      codecs
	p       *pool
	slots   []*[256][]byte // free slot arrays for open blocks
	sh      [][]byte
	miss    []int
	// counters
	delivered, rebuilt, dups, stale, bad uint64
}

// dcount is a snapshot of decoder counters, summed over a server's sessions.
type dcount struct{ delivered, rebuilt, dups, stale, bad uint64 }

func (d *decoder) counts() dcount {
	return dcount{d.delivered, d.rebuilt, d.dups, d.stale, d.bad}
}

func (a *dcount) add(b dcount) {
	a.delivered += b.delivered
	a.rebuilt += b.rebuilt
	a.dups += b.dups
	a.stale += b.stale
	a.bad += b.bad
}

func newDecoder(p *pool) *decoder {
	return &decoder{cs: codecs{}, p: p, sh: make([][]byte, maxShards), miss: make([]int, 0, maxShards)}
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
			b.bufs[i] = nil
		}
	}
	d.slots = append(d.slots, b.bufs)
	b.bufs = nil
}

func (d *decoder) recycle(b *block, seq uint32) {
	d.drop(b)
	*b = block{seq: seq, used: true}
}

// advance moves top to seq, evicting the buffers of blocks that fall holdBlocks behind:
// a block that hasn't completed by then is given up on (its later data still gets delivered).
func (d *decoder) advance(seq uint32) {
	steps := seq - d.top
	if steps > ringSize {
		steps = ringSize
	}
	for s := seq - steps + 1; s != seq+1; s++ {
		b := &d.ring[(s-holdBlocks)%ringSize]
		if b.used && b.seq == s-holdBlocks && b.bufs != nil {
			d.drop(b)
			b.evicted = true
		}
	}
	d.top = seq
}

// packet handles one received wire packet in buf[:n]. Payloads to deliver go to out.
// It returns true if it kept buf (the caller must not reuse it).
func (d *decoder) packet(buf []byte, n int, out func([]byte)) bool {
	if n < hdrLen {
		d.bad++
		return false
	}
	typ, seq, idx := buf[0], binary.BigEndian.Uint32(buf[1:5]), int(buf[5])
	if d.started {
		if diff := int32(seq - d.top); diff > 0 {
			d.advance(seq)
		} else if -diff >= ringSize/2 {
			// Too old, or the sender restarted with a new sequence: follow it if far off.
			if -diff < ringSize {
				d.stale++
				return false
			}
			d.top = seq
		}
	} else {
		d.top, d.started = seq, true
	}
	b := &d.ring[seq%ringSize]
	if !b.used || b.seq != seq {
		d.recycle(b, seq)
	}
	if b.has(idx) {
		d.dups++
		return false
	}
	switch typ {
	case tData:
		l := int(binary.BigEndian.Uint16(buf[6:8]))
		if l != n-hdrLen || (b.k > 0 && idx >= b.k) {
			d.bad++
			return false
		}
		b.mark(idx)
		if !b.done {
			out(buf[hdrLen:n])
			d.delivered++
		}
		if b.done || b.evicted {
			return false // nothing left to rebuild: don't keep it
		}
	case tParity:
		k, m := int(buf[6]), int(buf[7])
		if k == 0 || m == 0 || k+m > maxShards || idx < k || idx >= k+m || (b.k > 0 && (b.k != k || b.m != m)) {
			d.bad++
			return false
		}
		b.mark(idx)
		if b.done || b.evicted {
			return false
		}
		b.k, b.m, b.size = k, m, n-hdrLen
	default:
		d.bad++
		return false
	}
	if b.bufs == nil {
		if n := len(d.slots); n > 0 {
			b.bufs = d.slots[n-1]
			d.slots = d.slots[:n-1]
		} else {
			b.bufs = new([256][]byte)
		}
	}
	b.bufs[idx] = buf
	b.got++
	if b.k > 0 && b.got >= b.k {
		d.rebuild(b, out)
		d.drop(b)
	}
	return true
}

func (d *decoder) rebuild(b *block, out func([]byte)) {
	k, m, size := b.k, b.m, b.size
	miss := d.miss[:0]
	for i := 0; i < k; i++ {
		if b.bufs[i] == nil {
			miss = append(miss, i)
		}
	}
	b.done = true
	if len(miss) == 0 {
		return
	}
	sh := d.sh[:k+m]
	for i := 0; i < k+m; i++ {
		x := b.bufs[i]
		switch {
		case x == nil && i < k:
			nb := d.p.get()
			b.bufs[i] = nb
			sh[i] = nb[6:6] // empty with capacity: the library fills it in place
		case x == nil:
			sh[i] = nil
		case i < k:
			l := int(binary.BigEndian.Uint16(x[6:8]))
			if 2+l > size {
				d.bad++
				return
			}
			clear(x[hdrLen+l : 6+size])
			sh[i] = x[6 : 6+size]
		default:
			sh[i] = x[hdrLen : hdrLen+size]
		}
	}
	if err := d.cs.get(k, m).ReconstructData(sh); err != nil {
		d.bad++
		return
	}
	for _, i := range miss {
		x := b.bufs[i]
		if len(sh[i]) != size || &sh[i][0] != &x[6] { // must be filled in place, as asked
			d.bad++
			continue
		}
		l := int(binary.BigEndian.Uint16(x[6:8]))
		if 2+l > size {
			d.bad++
			continue
		}
		x[0], x[5] = tData, byte(i)
		binary.BigEndian.PutUint32(x[1:5], b.seq)
		out(x[hdrLen : hdrLen+l])
		d.rebuilt++
	}
}
