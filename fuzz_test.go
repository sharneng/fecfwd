package main

// Fuzz targets for the parsers that take bytes from anyone who can reach fecfwd's ports
// (issue #68). Each checks the property its code promises, not only that it doesn't panic.
//
// Plain go test runs the seeds below and any saved inputs under testdata/fuzz/<Target>/ as
// ordinary cases. Mutation runs (go test -fuzz) are for bench/fuzz.sh, before a release.
//
// Inputs are op streams read by fuzzIn: a missing byte reads as zero, so every input is valid,
// and the mutator changes what happens rather than mostly producing frames the first check drops.

import (
	"bytes"
	"crypto/ecdh"
	"crypto/rand"
	"encoding/binary"
	"fmt"
	"net"
	"net/netip"
	"sync"
	"testing"
	"time"

	"github.com/flynn/noise"
)

type fuzzIn struct {
	b []byte
	i int
}

func (r *fuzzIn) more() bool { return r.i < len(r.b) }

func (r *fuzzIn) byte() byte {
	if r.i >= len(r.b) {
		return 0
	}
	r.i++
	return r.b[r.i-1]
}

func (r *fuzzIn) u16() uint16 { return uint16(r.byte())<<8 | uint16(r.byte()) }

func (r *fuzzIn) bytes(n int) []byte {
	b := make([]byte, n)
	for i := range b {
		b[i] = r.byte()
	}
	return b
}

// ---------------------------------------------------------------- decoder

// FuzzDecoder op bytes (op%4): 0 and 1 send shards of a real encoded block, 2 a raw frame,
// 3 one frame built from fuzzed header fields.
const (
	fzBlock = 0
	fzRaw   = 2
	fzField = 3
)

// fuzzDecoderSeed builds a decoder input: config bytes, then ops.
func fuzzDecoderSeed(cfg, rx, cache byte, ops ...[]byte) []byte {
	b := []byte{cfg, rx, cache}
	for _, op := range ops {
		b = append(b, op...)
	}
	return b
}

// fzBlockOp sends the shards of block base+delta (k data, m parity, shard size) selected by mask.
func fzBlockOp(delta int8, k, m, size byte, mask uint16, flags byte) []byte {
	return []byte{fzBlock, byte(delta), k - 1, m - 1, size, byte(mask >> 8), byte(mask), flags}
}

func FuzzDecoder(f *testing.F) {
	all := uint16(0xffff)
	f.Add(fuzzDecoderSeed(16, 0, 0, fzBlockOp(0, 4, 2, 40, all, 0)))
	// Losses within m, and beyond it.
	f.Add(fuzzDecoderSeed(16, 0, 0, fzBlockOp(0, 4, 2, 40, 0b110110, 0), fzBlockOp(1, 4, 2, 40, 0b110001, 0)))
	// Tight per-decoder limit: evict and skip.
	f.Add(fuzzDecoderSeed(1, 0, 0, fzBlockOp(0, 3, 2, 20, 0b11010, 0), fzBlockOp(1, 2, 1, 20, 0b110, 0)))
	// Shared receive budget, and a shared codec budget with one cache entry.
	f.Add(fuzzDecoderSeed(0xC0|8, 3, 1, fzBlockOp(0, 6, 3, 60, 0b111111110, 1), fzBlockOp(2, 5, 4, 30, 0b111100001, 0)))
	// Reordering, staleness and a sender restart.
	f.Add(fuzzDecoderSeed(20, 0, 2, fzBlockOp(5, 3, 1, 30, all, 1), fzBlockOp(-3, 3, 1, 30, 0b1011, 0),
		[]byte{fzBlock | 0x80, 0, 0x10, 0, 2, 0, 30, 0xff, 0xff, 0}, fzBlockOp(0, 2, 2, 12, 0b1101, 0)))
	// A one-entry codec cache: the second repair profile evicts the first.
	f.Add(fuzzDecoderSeed(16, 0, 6, fzBlockOp(0, 4, 2, 40, 0b111110, 0), fzBlockOp(1, 3, 1, 40, 0b1110, 0),
		fzBlockOp(2, 4, 2, 40, 0b111101, 0)))
	// Inconsistent parity (corrupted shard), raw frames and fuzzed fields.
	f.Add(fuzzDecoderSeed(16, 0, 0, fzBlockOp(0, 4, 2, 40, 0b110110, 2),
		[]byte{fzRaw, 12, tParity, 0, 0, 0, 1, 5, 4, 2, 9, 9, 9, 9},
		[]byte{fzField, tData, 1, 0, 0, 0, 7, 0}, []byte{fzField, tParity, 1, 3, 2, 1, 7, 2}))
	f.Fuzz(func(t *testing.T, in []byte) {
		r := &fuzzIn{b: in}
		cfg, rx, cache := r.byte(), r.byte(), r.byte()
		p := &pool{}
		var shared *receiveBudget
		if cfg&0x80 != 0 {
			shared = &receiveBudget{limit: 1 + int(rx%24)}
			p.receive = shared
		}
		var cb *serverCodecBudget
		if cfg&0x40 != 0 {
			cb = &serverCodecBudget{limit: 6000 + int(cache)*200, build: newWorkBudget(1<<16, 1<<17+int(cache)<<12)}
			p.codecBudget = cb
		}
		d := newDecoder(p)
		d.bufferLimit = 1 + int(cfg&31)
		if cfg&0x20 != 0 {
			d.rep = newLossReport(1 + int(cache%8)) // -peer-max
		}
		d.cls = newClassCount(2 + int(cache%16)) // -report-classes
		d.cs.maxEntries = int(cache % 5)
		d.cs.limit = 5000 + int(cache)*300
		d.cs.build = newWorkBudget(1<<16, 1<<18)

		base := uint32(rx) << 24 // near the wrap for some configs
		counted := map[uint32]bool{}
		cs := codecs{}
		out := func(b []byte) {
			if len(b) == 0 || len(b) > maxPayload {
				t.Fatalf("delivered %d bytes", len(b))
			}
		}
		send := func(fr []byte) {
			buf := p.get()
			n := copy(buf, fr)
			seq := binary.BigEndian.Uint32(buf[1:5])
			if d.valid(buf, n) && d.started {
				if diff := int32(seq - d.top); diff >= ringSize/2 || diff <= -ringSize {
					clear(counted) // a sender restart: the same seq is a new block
				}
			}
			before := d.counts().rxLimited()
			if !d.packet(buf, n, out) {
				p.put(buf)
			}
			p.release()
			if after := d.counts().rxLimited(); after != before {
				if after != before+1 || counted[seq] {
					t.Fatalf("block %d: rx-limited %d -> %d, counted before %v", seq, before, after, counted[seq])
				}
				counted[seq] = true
			}
			fuzzDecoderInvariants(t, d, shared, cb)
		}
		for ops := 0; r.more() && ops < 300; ops++ {
			op := r.byte()
			switch op & 3 {
			case 0, 1:
				seq := base + uint32(int32(int8(r.byte())))
				if op&0x80 != 0 {
					seq += uint32(r.u16()) << 4 // far ahead or behind: stale, or a restart
				}
				base = seq
				k, m := 1+int(r.byte()%12), 1+int(r.byte()%6)
				size := 3 + int(r.byte()%60)
				mask := r.u16()
				flags := r.byte()
				payloads := make([][]byte, k)
				for i := range payloads {
					l := 1 + (i*7+int(seq))%(size-2)
					payloads[i] = bytes.Repeat([]byte{byte(seq) + byte(i) + 1}, l)
				}
				sh := shardsForCodec(cs, k, m, size, payloads)
				if flags&2 != 0 {
					sh[k][0] ^= 0x5a // inconsistent parity
				}
				idx := make([]int, 0, k+m)
				for i := 0; i < k+m; i++ {
					if i >= 16 || mask&(1<<i) != 0 {
						idx = append(idx, i)
					}
				}
				if flags&1 != 0 {
					for i, j := 0, len(idx)-1; i < j; i, j = i+1, j-1 {
						idx[i], idx[j] = idx[j], idx[i]
					}
				}
				for _, i := range idx {
					if i < k {
						send(dataOf(seq, i, payloads[i]))
					} else {
						send(parityOf(seq, i, k, m, sh[i]))
					}
				}
			case fzRaw:
				send(r.bytes(int(r.byte() % 72)))
			case fzField:
				typ := []byte{tData, tParity, tReport, 0}[r.byte()%4]
				seq := base + uint32(int32(int8(r.byte())))
				fr := make([]byte, hdrLen+int(r.byte()%64))
				fr[0] = typ
				binary.BigEndian.PutUint32(fr[1:5], seq)
				fr[5], fr[6], fr[7] = r.byte(), r.byte(), r.byte()
				if typ == tData && r.byte()&1 == 0 {
					binary.BigEndian.PutUint16(fr[6:8], uint16(len(fr)-hdrLen)) // a consistent length
				}
				send(fr)
			}
		}
	})
}

// shardsForCodec is shardsFor with a codec cache kept across one input.
func shardsForCodec(cs codecs, k, m, size int, payloads [][]byte) [][]byte {
	sh := make([][]byte, k+m)
	for i := range sh {
		sh[i] = make([]byte, size)
	}
	for i, p := range payloads {
		binary.BigEndian.PutUint16(sh[i], uint16(len(p)))
		copy(sh[i][2:], p)
	}
	if err := cs.get(k, m).Encode(sh); err != nil {
		panic(err)
	}
	return sh
}

// fuzzDecoderInvariants checks the decoder's buffer and codec cache accounting after a frame.
func fuzzDecoderInvariants(t *testing.T, d *decoder, shared *receiveBudget, cb *serverCodecBudget) {
	t.Helper()
	checkLossReport(t, d)
	if h := d.held(); d.bufferCount != h || h > d.bufferLimit {
		t.Fatalf("buffers: counted %d held %d limit %d", d.bufferCount, h, d.bufferLimit)
	}
	if shared != nil && (shared.held != d.bufferCount || shared.held > shared.limit) {
		t.Fatalf("shared receive budget: held %d limit %d, decoder %d", shared.held, shared.limit, d.bufferCount)
	}
	for _, b := range d.sh {
		if b != nil {
			t.Fatal("repair scratch retained a buffer")
		}
	}
	c := &d.cs
	w := 0
	for key, e := range c.entries {
		if e.weight != codecWeight(key>>8, key&255) {
			t.Fatalf("codec %d: weight %d", key, e.weight)
		}
		w += e.weight
	}
	if w != c.weight || c.weight > c.limit || len(c.entries) > c.maxEntries {
		t.Fatalf("codec cache: %d entries (max %d), weight %d (sum %d, limit %d)", len(c.entries), c.maxEntries, c.weight, w, c.limit)
	}
	budgets := []*workBudget{&c.build}
	if cb != nil {
		if cb.weight != c.weight || cb.weight > cb.limit {
			t.Fatalf("shared codec budget: weight %d limit %d, decoder %d", cb.weight, cb.limit, c.weight)
		}
		budgets = append(budgets, &cb.build)
	}
	for _, b := range budgets {
		if b.credit < 0 || b.credit > b.capacity {
			t.Fatalf("codec build credit %v of %v", b.credit, b.capacity)
		}
	}
}

// ---------------------------------------------------------------- server admission

// FuzzServerAdmit op bytes (op%4): 0 and 1 a first packet from a source, 2 the reaper closes
// a live session, 3 a closing session's worker ends. The clock moves with each op.
func FuzzServerAdmit(f *testing.F) {
	valid := dataOf(1, 0, []byte("wireguard"))
	pkt := func(src, port byte, fr []byte) []byte { return append([]byte{0, src, port, byte(len(fr))}, fr...) }
	f.Add(append([]byte{4, 2, 0, 3}, pkt(0, 1, valid)...))
	f.Add(append(append(append([]byte{2, 1, 0, 1}, pkt(0, 1, valid)...), pkt(0, 2, valid)...), pkt(1, 1, valid)...))
	// One slot: the reaper closes the session, its worker ends, and the slot is collected.
	f.Add(append(append(append([]byte{0, 2, 2, 0}, pkt(0, 1, valid)...), 2, 0, 3, 0), pkt(0, 1, valid)...))
	// Per-address limit 1: a second port of the same address is refused.
	f.Add(append(append([]byte{4, 0, 3, 0}, pkt(0, 1, valid)...), pkt(0, 2, valid)...))
	f.Add(append(append([]byte{8, 8, 0, 0}, pkt(9, 1, []byte{tData, 0, 0, 0, 1, 0, 0, 9})...), pkt(0, 0, valid)...))
	f.Add(append(append([]byte{8, 8, 1, 1}, pkt(0xff, 1, valid)...), pkt(2, 1, parityOf(1, 2, 2, 1, make([]byte, 8)))...))
	f.Fuzz(func(t *testing.T, in []byte) {
		r := &fuzzIn{b: in}
		limit, perIP := 1+int(r.byte()%8), 1+int(r.byte()%4)
		burst := 1 + int(r.byte()%4)
		failEvery := int(r.byte() % 4) // every n-th open fails (0: never)
		table := newSessionTable(limit, perIP, 1, burst)
		start := time.Unix(1_700_000_000, 0)
		now := start
		dones := map[netip.AddrPort]chan struct{}{}
		opens := 0
		for ops := 0; r.more() && ops < 200; ops++ {
			op := r.byte()
			now = now.Add(time.Duration(op>>2) * 37 * time.Millisecond)
			switch op & 3 {
			case 0, 1:
				src, port := r.byte(), r.byte()
				fr := r.bytes(int(r.byte() % 48))
				buf := make([]byte, bufSize)
				n := copy(buf, fr)
				var addr netip.Addr
				switch {
				case src == 0xff:
					addr = netip.MustParseAddr("2001:db8::1")
				case src == 0xfe:
					addr = netip.AddrFrom16(netip.MustParseAddr("192.0.2.9").As16()) // v4-mapped
				default:
					addr = netip.AddrFrom4([4]byte{192, 0, 2, src % 8})
				}
				ap := netip.AddrPortFrom(addr, uint16(port%4))
				live := table.live[ap]
				credit, updated := table.attempts.credit, table.attempts.updated
				nLive, nClosing := len(table.live), len(table.closing)
				called := false
				s, err := table.admit(ap, buf, n, now, func() (*session, error) {
					called = true
					opens++
					if failEvery > 0 && opens%failEvery == 0 {
						return nil, fmt.Errorf("open %d fails", opens)
					}
					return &session{}, nil
				})
				switch {
				case live != nil:
					if s != live || err != nil || called {
						t.Fatalf("%v: established session not returned as is", ap)
					}
				case !validFrame(buf, n) || !ap.Addr().Is4() || ap.Port() == 0:
					if s != nil || called || table.attempts.credit != credit || !table.attempts.updated.Equal(updated) ||
						len(table.live) != nLive || len(table.closing) != nClosing {
						t.Fatalf("%v: refused frame % x opened %v, spent credit %v -> %v", ap, fr, called, credit, table.attempts.credit)
					}
				case called:
					if (err == nil) == (s == nil) {
						t.Fatalf("%v: open result %v, %v", ap, s, err)
					}
				default:
					if s != nil || err != nil {
						t.Fatalf("%v: session without open", ap)
					}
				}
				if s != nil && live == nil {
					dones[ap] = make(chan struct{})
				}
			case 2: // the reaper closes the n-th live session
				i := int(r.byte())
				for ap := range table.live {
					if i--; i < 0 {
						delete(table.live, ap)
						table.closing[ap] = dones[ap]
						break
					}
				}
			case 3: // the n-th closing session's worker ends; the next admission collects it
				i := int(r.byte())
				for ap := range table.closing {
					if i--; i < 0 {
						if ch := dones[ap]; ch != nil {
							close(ch)
							delete(dones, ap)
						}
						break
					}
				}
			}
			// Capacity is held from admission until collection, globally and per address.
			if len(table.live)+len(table.closing) > limit {
				t.Fatalf("%d live + %d closing sessions, limit %d", len(table.live), len(table.closing), limit)
			}
			per := map[netip.Addr]int{}
			for ap := range table.live {
				per[ap.Addr()]++
			}
			for ap := range table.closing {
				per[ap.Addr()]++
			}
			if len(per) != len(table.byIP) {
				t.Fatalf("byIP %v, sessions per address %v", table.byIP, per)
			}
			for ip, n := range per {
				if table.byIP[ip] != n || n > perIP {
					t.Fatalf("%v: byIP %d, sessions %d, limit %d", ip, table.byIP[ip], n, perIP)
				}
			}
			// Opens, failed ones included, stay within the attempt rate: burst, plus 1/s.
			if max := burst + int(now.Sub(start)/time.Second); opens > max {
				t.Fatalf("%d opens in %v, rate allows %d", opens, now.Sub(start), max)
			}
		}
	})
}

// ---------------------------------------------------------------- TUN transport

var (
	fuzzObfsOnce sync.Once
	fuzzObfs     *obfs // built once: 65,536 masks take longer than an input
)

func fuzzTunObfs() *obfs {
	fuzzObfsOnce.Do(func() { fuzzObfs = newObfs("fuzz key") })
	return fuzzObfs
}

// tunSnap is the security state an unauthenticated packet must not change.
type tunSnap struct {
	active, previous, pending *tunSession
	peers                     [3]string
	replay                    [3]replayBitmap
	initState                 *noise.HandshakeState
	queued, lastStamp, pend   uint64
	lastAttempt               time.Time
	cache                     int
	remoteInstance            uint64
}

func snapTun(t *tunTransport, now time.Time) tunSnap {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.collect(now) // openLen collects at the same now first: expiry is not the packet's doing
	s := tunSnap{active: t.active, previous: t.previous, pending: t.pending, initState: t.initState,
		queued: t.queuedInit.stamp, lastStamp: t.lastStamp, pend: t.pendingStamp, lastAttempt: t.lastAttempt,
		cache: len(t.initCache.seen), remoteInstance: t.remoteInstance.Load()}
	for i, x := range []*tunSession{t.active, t.previous, t.pending} {
		if x != nil {
			s.peers[i] = x.peer.String()
			s.replay[i] = x.replay
		}
	}
	return s
}

// FuzzTunOpen op bytes (op%6): 0 a crafted datagram, 1 a mutated genuine one, 2 a genuine
// one replayed, 3 a new data frame (delivered or withheld), 4 time passes and both ends tick,
// 5 a withheld genuine datagram delivered. Each goes to the hub or (op&8) the client, from
// address (op>>4)&3. A datagram that is not one the other end produced must change nothing.
func FuzzTunOpen(f *testing.F) {
	f.Add([]byte{0, 3, 0, 0, 0})
	f.Add([]byte{1, 3, 0, 0, 1, 2, 3, 0, 3, 0, 0, 2, 0, 0})
	f.Add([]byte{3, 0, 1, tunInit, byte(tunInitLen), 1, 2, 3, 8, 1, tunResponse, byte(tunResponseLen), 9})
	f.Add([]byte{4, 4, 200, 5, 0, 0, 1, 1, 0, 7, 2, 1, 0, 13, 0, 3, 1, 0, 9, 2, 2, 3})
	f.Add([]byte{6, 4, 100, 1, 0, 0, 4, 1, 2, 0, 0, 0, 0, 1, 2, 5, 1, 9})
	// Frame 1 withheld, frame 2 delivered, then frame 1 (not fresh) from another address.
	f.Add([]byte{0, 3, 0, 4, 1, 2, 3, 4, 1, 3, 0, 4, 5, 6, 7, 8, 0, 0x23, 0})
	f.Add([]byte{8, 3, 0, 0, 1, 2, 3, 0, 3, 0, 0, 2, 0, 0})
	f.Add([]byte{9, 3, 0, 0, 1, 2, 3, 0, 3, 0, 0, 2, 0, 0})
	f.Fuzz(func(t *testing.T, in []byte) {
		r := &fuzzIn{b: in}
		cfg := r.byte()
		mode := byte(tunGMAC)
		if cfg&1 != 0 {
			mode = tunGCM
		}
		if cfg&8 != 0 { // the same of the ChaCha20-Poly1305 family
			mode += tunPoly1305 - tunGMAC
		}
		c, s := fuzzTunPeers(t, mode)
		if cfg&2 != 0 {
			c.ob, s.ob = fuzzTunObfs(), fuzzTunObfs()
		}
		addrs := []*net.UDPAddr{{IP: net.IPv4(192, 0, 2, 1), Port: 1234}, {IP: net.IPv4(192, 0, 2, 2), Port: 5678},
			{IP: net.IPv4(198, 51, 100, 7), Port: 1234}, {IP: net.IPv4(192, 0, 2, 1), Port: 4321}}
		now := time.Unix(1_700_000_000, 0)
		inner := func(dst *tunTransport, w []byte) string {
			b := bytes.Clone(w)
			n := len(b)
			if dst.ob != nil {
				if n = dst.ob.unmask(b, n, 8); n < 0 {
					return ""
				}
			}
			return string(b[:n])
		}
		// What each end produced (by inner datagram, so -k padding and salt don't matter), in
		// order, and which of those the other end has accepted.
		type sent struct {
			wire []byte
			to   *tunTransport
		}
		var made []sent
		genuine := map[*tunTransport]map[string]bool{c: {}, s: {}}
		accepted := map[*tunTransport]map[string]bool{c: {}, s: {}}
		var withheld []int
		c.remote = addrs[1]
		c.send = func(p []byte, _ *net.UDPAddr) {
			made = append(made, sent{bytes.Clone(p), s})
			genuine[s][inner(s, p)] = true
			withheld = append(withheld, len(made)-1)
		}
		s.send = func(p []byte, _ *net.UDPAddr) {
			made = append(made, sent{bytes.Clone(p), c})
			genuine[c][inner(c, p)] = true
			withheld = append(withheld, len(made)-1)
		}
		deliver := func(dst *tunTransport, w []byte, from *net.UDPAddr) {
			key := inner(dst, w)
			authentic := key != "" && genuine[dst][key]
			replay := authentic && accepted[dst][key]
			before := snapTun(dst, now)
			b := make([]byte, max(len(w), bufSize))
			copy(b, w)
			n := dst.openWire(b, len(w), from, now)
			after := snapTun(dst, now)
			if n > maxInner {
				t.Fatalf("inner length %d", n)
			}
			if n >= 0 && authentic && key[4] == tunData {
				accepted[dst][key] = true
			}
			if after.cache > tunInitCacheSize {
				t.Fatalf("init cache holds %d", after.cache)
			}
			for i := range after.peers {
				if after.peers[i] != before.peers[i] && [3]*tunSession{after.active, after.previous, after.pending}[i] ==
					[3]*tunSession{before.active, before.previous, before.pending}[i] && after.replay[i].high == before.replay[i].high {
					t.Fatalf("endpoint moved %s -> %s without a fresh authenticated packet", before.peers[i], after.peers[i])
				}
			}
			switch {
			case !authentic:
				if before != after {
					t.Fatalf("unauthenticated % x from %v changed transport state", w, from)
				}
			case replay:
				if before.active != after.active || before.peers != after.peers || before.replay != after.replay {
					t.Fatalf("replayed data frame from %v changed the session", from)
				}
			}
		}
		// Open a session: initiation, response, confirmation, unless cfg&4 leaves it pending.
		c.tick(now)
		for j := 0; j < len(withheld) && j < 3; j++ { // delivering each produces the next
			if cfg&4 != 0 && j == 2 {
				break
			}
			m := made[withheld[j]]
			deliver(m.to, m.wire, addrs[map[*tunTransport]int{s: 0, c: 1}[m.to]])
		}
		withheld = withheld[:0]
		for ops := 0; r.more() && ops < 64; ops++ {
			op := r.byte()
			dst, src := s, c
			if op&8 != 0 {
				dst, src = c, s
			}
			from := addrs[(op>>4)&3]
			switch op % 6 {
			case 0:
				kind := []byte{tunInit, tunResponse, tunData, 0}[r.byte()&3]
				l := int(r.byte())
				b := r.bytes(l)
				if len(b) >= 8 && kind != 0 {
					tunPrefix(b, kind, mode)
				}
				if dst.ob != nil && r.byte()&1 == 0 {
					b = dst.ob.wrap(make([]byte, len(b)+obfsOvh+1), b)
				}
				deliver(dst, b, from)
			case 1, 2:
				if len(made) == 0 {
					continue
				}
				m := made[int(r.u16())%len(made)]
				w := bytes.Clone(m.wire)
				if op%6 == 1 {
					switch pos := int(r.u16()); r.byte() % 3 {
					case 0:
						w[pos%len(w)] ^= 1 << (r.byte() & 7)
					case 1:
						w = w[:pos%len(w)]
					default:
						w = append(w, r.byte())
					}
				}
				deliver(m.to, w, from)
			case 3:
				ss := src.active
				if ss == nil {
					continue
				}
				seq, ok := ss.reserve(1 + int(r.byte()%3))
				if !ok {
					continue
				}
				p := tunSeal(ss.tx, mode, ss.id, seq, make([]byte, tunOverhead+40), r.bytes(int(r.byte()%40)))
				if src.ob != nil {
					p = src.ob.wrap(make([]byte, len(p)+obfsOvh+1), p)
				}
				made = append(made, sent{p, dst})
				genuine[dst][inner(dst, p)] = true
				if r.byte()&1 == 0 {
					deliver(dst, p, from)
				} else {
					withheld = append(withheld, len(made)-1)
				}
			case 4:
				now = now.Add(time.Duration(r.byte()) * 100 * time.Millisecond)
				c.tick(now)
				s.tick(now)
			case 5:
				if len(withheld) == 0 {
					continue
				}
				j := int(r.byte()) % len(withheld)
				m := made[withheld[j]]
				withheld = append(withheld[:j], withheld[j+1:]...)
				deliver(m.to, m.wire, from)
			}
		}
	})
}

// fuzzTunPeers is tunTestPeers with send stubs.
func fuzzTunPeers(t *testing.T, mode byte) (*tunTransport, *tunTransport) {
	key := func() noise.DHKey {
		k, err := ecdh.X25519().GenerateKey(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		return noise.DHKey{Private: k.Bytes(), Public: k.PublicKey().Bytes()}
	}
	ck, sk := key(), key()
	psk := bytes.Repeat([]byte{42}, 32)
	return newTunTransport(true, mode, ck, sk.Public, psk), newTunTransport(false, mode, sk, ck.Public, psk)
}
