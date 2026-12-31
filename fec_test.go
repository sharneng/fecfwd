package main

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"math/rand/v2"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/klauspost/reedsolomon"
)

// run sends count payloads through an encoder and a decoder, dropping wire packets
// chosen by drop(seq, idx), and returns the payloads delivered.
func run(t *testing.T, k, m, count int, sizes func(i int) int, drop func(blk uint32, idx int) bool) (sent, got map[string]int, d *decoder) {
	ep, dp := &pool{}, &pool{}
	e := newEncoder(k, m, 7, ep, nil)
	d = newDecoder(dp)
	sent, got = map[string]int{}, map[string]int{}
	out := func(b []byte) { got[string(b)]++ }
	var wire [][]byte
	emit := func(b []byte) { wire = append(wire, append([]byte(nil), b...)) }
	feed := func() {
		for _, w := range wire {
			if drop(uint32(w[1])<<24|uint32(w[2])<<16|uint32(w[3])<<8|uint32(w[4]), int(w[5])) {
				continue
			}
			b := dp.get()
			copy(b, w)
			if !d.packet(b, len(w), out) {
				dp.put(b)
			}
			dp.release()
		}
		wire = wire[:0]
	}
	for i := 0; i < count; i++ {
		p := []byte(fmt.Sprintf("pkt-%06d-", i))
		for len(p) < sizes(i) {
			p = append(p, byte(rand.IntN(256)))
		}
		sent[string(p)]++
		b := ep.get()
		copy(b[hdrLen:], p)
		e.add(b, len(p), emit)
		ep.release()
		feed()
	}
	e.flush(emit) // last, partly filled block
	ep.release()
	feed()
	return
}

func randSize(i int) int { return 40 + rand.IntN(1360) }

func TestNoLoss(t *testing.T) {
	sent, got, d := run(t, 20, 10, 1000, randSize, func(uint32, int) bool { return false })
	if len(got) != len(sent) || d.rebuilt != 0 || d.counts().rxLimited() != 0 {
		t.Fatalf("sent %d got %d rebuilt %d rx-limited %d", len(sent), len(got), d.rebuilt, d.counts().rxLimited())
	}
}

// Up to m losses per block, anywhere: everything must come through, exactly once.
func TestUpToMLossesPerBlock(t *testing.T) {
	for _, km := range [][2]int{{20, 10}, {20, 1}, {10, 5}, {1, 1}} {
		k, m := km[0], km[1]
		const count = 997 // ends in a short block
		lost := map[uint32]map[int]bool{}
		var first uint32
		drop := func(blk uint32, idx int) bool {
			if len(lost) == 0 {
				first = blk
			}
			if lost[blk] == nil {
				// The short last block has k' data and m' = ceil(m*k'/k) parity packets,
				// numbered 0..k'+m'-1, so it can only take m' losses.
				kk, mm := k, m
				if int(blk-first) == (count-1)/k {
					kk = count - (count-1)/k*k
					mm = (m*kk + k - 1) / k
				}
				lost[blk] = map[int]bool{}
				for len(lost[blk]) < mm {
					lost[blk][rand.IntN(kk+mm)] = true
				}
			}
			return lost[blk][idx]
		}
		sent, got, d := run(t, k, m, count, randSize, drop)
		for p := range sent {
			if got[p] != 1 {
				t.Fatalf("%d:%d: payload delivered %d times (rebuilt %d, bad %d)", k, m, got[p], d.rebuilt, d.bad)
			}
		}
		if len(got) != len(sent) {
			t.Fatalf("%d:%d: extra payloads", k, m)
		}
		if n := d.counts().rxLimited(); n != 0 {
			t.Fatalf("%d:%d: rx-limited %d under the default limits", k, m, n)
		}
		t.Logf("%d:%d rebuilt %d of %d, bad %d", k, m, d.rebuilt, len(sent), d.bad)
	}
}

// Random 15 % loss at 20:10: residual loss should be well under 1 %.
func TestRandomLoss(t *testing.T) {
	sent, got, d := run(t, 20, 10, 20000, randSize, func(uint32, int) bool { return rand.Float64() < 0.15 })
	for p := range got {
		if sent[p] == 0 || got[p] != 1 {
			t.Fatalf("wrong or duplicate payload")
		}
	}
	res := 1 - float64(len(got))/float64(len(sent))
	t.Logf("20:10 at 15%% loss: residual %.3f%%, rebuilt %d, bad %d", 100*res, d.rebuilt, d.bad)
	if res > 0.01 || d.bad != 0 || d.counts().rxLimited() != 0 {
		t.Fatalf("residual %.3f%%, bad %d, rx-limited %d", 100*res, d.bad, d.counts().rxLimited())
	}
}

// held counts the packet buffers the decoder still keeps.
func (d *decoder) held() int {
	n := 0
	for i := range d.ring {
		if b := d.ring[i].bufs; b != nil {
			for _, x := range b {
				if x != nil {
					n++
				}
			}
		}
	}
	return n
}

// A completed block must give its buffers back at once, and an incomplete one once it
// is holdBlocks behind: the decoder keeps only what it may still need.
func TestDecoderReleasesBuffers(t *testing.T) {
	for _, loss := range []float64{0, 0.15, 0.6} {
		sent, got, d := run(t, 20, 10, 20000, randSize, func(uint32, int) bool { return rand.Float64() < loss })
		// at most holdBlocks incomplete blocks of up to 29 buffers, plus the open one
		if h := d.held(); h > (holdBlocks+1)*29 {
			t.Fatalf("loss %.2f: decoder holds %d buffers", loss, h)
		} else {
			t.Logf("loss %.2f: holds %d buffers, delivered %d of %d", loss, h, len(got), len(sent))
		}
		for p := range got {
			if sent[p] == 0 || got[p] != 1 {
				t.Fatalf("loss %.2f: wrong or duplicate payload", loss)
			}
		}
	}
}

// Packets of a block that was given up on are still delivered (data) or ignored
// (parity), never kept, and a repeat is still a dup.
func TestLateAfterEviction(t *testing.T) {
	p := &pool{}
	d := newDecoder(p)
	var got []string
	out := func(b []byte) { got = append(got, string(b)) }
	pkt := func(seq uint32, idx int, typ byte, payload string) bool {
		b := p.get()
		b[0] = typ
		binary.BigEndian.PutUint32(b[1:5], seq)
		b[5] = byte(idx)
		if typ == tData {
			binary.BigEndian.PutUint16(b[6:8], uint16(len(payload)))
		} else {
			b[6], b[7] = 2, 1
		}
		copy(b[hdrLen:], payload)
		return d.packet(b, hdrLen+len(payload), out)
	}
	if !pkt(100, 0, tData, "a") { // block 100 open: kept
		t.Fatal("open block's packet not kept")
	}
	pkt(100+holdBlocks, 0, tData, "x") // block 100 now evicted
	if d.ring[100%ringSize].bufs != nil || !d.ring[100%ringSize].evicted {
		t.Fatal("block not evicted")
	}
	if pkt(100, 1, tData, "b") {
		t.Fatal("late packet kept by an evicted block")
	}
	if pkt(100, 1, tData, "b"); d.dups != 1 {
		t.Fatalf("dups %d, want 1", d.dups)
	}
	if strings.Join(got, ",") != "a,x,b" {
		t.Fatalf("delivered %q", got)
	}
}

// TestShardsOutsideBlock: data shards with an index past the block's end, seen before its parity, are not
// among the shards received of it. Two of them for one lost shard once took the loss counter below zero.
func TestShardsOutsideBlock(t *testing.T) {
	t.Cleanup(setConf(func(*settings) {}))
	for _, peerMax := range []int{0, 1} {
		setConf(func(s *settings) { s.peerMax = peerMax })
		d := newDecoder(&pool{})
		send := func(fr []byte) {
			buf := d.p.get()
			if !d.packet(buf, copy(buf, fr), func([]byte) {}) {
				d.p.put(buf)
			}
			checkLossReport(t, d)
		}
		send(dataOf(100, 5, []byte("x")))
		send(dataOf(100, 6, []byte("x")))
		send(parityOf(100, 1, 1, 1, []byte{0, 1, 2})) // data shard 0 is lost
		for s := uint32(101); s <= 100+holdBlocks; s++ {
			send(dataOf(s, 0, []byte("x")))
		}
		if d.expected != 2 || d.lost != 1 {
			t.Errorf("-peer-max %d: expected %d lost %d, want 2 and 1", peerMax, d.expected, d.lost)
		}
	}
}

// A shard rebuilt with length 0 is refused like an oversized one (issue #70): the decoder never
// delivers a payload validFrame would refuse. With k=1, m=1 the parity shard is the data shard.
func TestRebuildEmptyPayload(t *testing.T) {
	p := &pool{}
	d := newDecoder(p)
	var got []string
	out := func(b []byte) { got = append(got, string(b)) }
	frame := func(seq uint32, idx int, typ byte, body string) {
		b := p.get()
		b[0] = typ
		binary.BigEndian.PutUint32(b[1:5], seq)
		b[5] = byte(idx)
		if typ == tData {
			binary.BigEndian.PutUint16(b[6:8], uint16(len(body)))
		} else {
			b[6], b[7] = 1, 1
		}
		copy(b[hdrLen:], body)
		if !d.packet(b, hdrLen+len(body), out) {
			p.put(b)
		}
	}
	frame(10, 1, tParity, "\x00\x03abc") // a real parity shard: rebuilt
	if strings.Join(got, ",") != "abc" || d.rebuilt != 1 || d.bad != 0 {
		t.Fatalf("real shard: delivered %q, rebuilt %d, bad %d", got, d.rebuilt, d.bad)
	}
	got = nil
	frame(11, 1, tParity, "\x00\x00\x00") // zeros: length 0
	if len(got) != 0 || d.rebuilt != 1 || d.bad != 1 {
		t.Fatalf("zero shard: delivered %q, rebuilt %d, bad %d; want nothing, 1, 1", got, d.rebuilt, d.bad)
	}
	frame(11, 0, tData, "a") // the block's data still arrives normally
	if strings.Join(got, ",") != "a" {
		t.Fatalf("data after a refused repair: delivered %q", got)
	}
}

// The reedsolomon internals noTable16 relies on must still be there.
func TestNoTable16(t *testing.T) {
	for _, km := range [][2]int{{1, 1}, {4, 2}, {20, 1}, {20, 10}} {
		e, err := reedsolomon.New(km[0], km[1])
		if err != nil {
			t.Fatal(err)
		}
		if !noTable16(e) {
			t.Fatalf("%d:%d: reedsolomon has no o.skip2B any more: update noTable16", km[0], km[1])
		}
	}
}

func TestRebuiltBytesExact(t *testing.T) {
	sent, got, _ := run(t, 4, 2, 4, func(i int) int { return []int{1300, 17, 900, 3}[i] }, func(_ uint32, idx int) bool { return idx == 1 || idx == 3 })
	for p := range sent {
		if got[p] != 1 {
			t.Fatalf("payload of %d bytes not rebuilt exactly", len(p))
		}
	}
	_ = bytes.Equal
}

func BenchmarkEncode20x10(b *testing.B) {
	p := &pool{}
	e := newEncoder(20, 10, 1, p, nil)
	payload := bytes.Repeat([]byte{0xAB}, 1300)
	emit := func([]byte) {}
	b.SetBytes(1300)
	for i := 0; i < b.N; i++ {
		buf := p.get()
		copy(buf[hdrLen:], payload)
		e.add(buf, 1300, emit)
		p.release()
	}
}

// Decoding 20:10 with 10 % loss: per data packet delivered.
func BenchmarkDecode20x10Loss10(b *testing.B) {
	ep, dp := &pool{}, &pool{}
	e := newEncoder(20, 10, 1, ep, nil)
	d := newDecoder(dp)
	payload := bytes.Repeat([]byte{0xAB}, 1300)
	var wire [][]byte
	emit := func(x []byte) {
		if rand.Float64() >= 0.10 {
			wire = append(wire, append([]byte(nil), x...))
		}
	}
	for i := 0; i < 30000; i++ { // pre-encode a looping stream
		buf := ep.get()
		copy(buf[hdrLen:], payload)
		e.add(buf, 1300, emit)
		ep.release()
	}
	out := func([]byte) {}
	b.SetBytes(1300)
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		w := wire[i%len(wire)]
		if i%len(wire) == 0 && i > 0 {
			d = newDecoder(dp) // the stream repeats its sequence numbers
		}
		x := dp.get()
		copy(x, w)
		if !d.packet(x, len(w), out) {
			dp.put(x)
		}
		dp.release()
	}
}

// A short block (4 data, 2 parity, 1302-byte shards), with and without the 2-byte table.
// Without assembly (-tags noasm, mips) the difference shows; with SIMD it doesn't.
func BenchmarkShortBlock4x2(b *testing.B) {
	for _, skip := range []bool{false, true} {
		b.Run(fmt.Sprintf("noTable16=%v", skip), func(b *testing.B) {
			e, _ := reedsolomon.New(4, 2, reedsolomon.WithMaxGoroutines(1))
			if skip {
				noTable16(e)
			}
			sh := make([][]byte, 6)
			for i := range sh {
				sh[i] = bytes.Repeat([]byte{byte(i + 1)}, 1302)
			}
			e.Encode(sh) // builds the table, if used, outside the timing
			b.SetBytes(4 * 1302)
			b.ResetTimer()
			for i := 0; i < b.N; i++ {
				e.Encode(sh)
			}
		})
	}
}

func TestObfsRoundTrip(t *testing.T) {
	o := newObfs("test key")
	o2 := newObfs("other key")
	sizes := map[int]bool{}
	for i := 0; i < 2000; i++ {
		inner := make([]byte, hdrLen+rand.IntN(1400))
		for j := range inner {
			inner[j] = byte(rand.Uint32())
		}
		inner[0] = []byte{tData, tParity}[i%2]
		w := o.wrap(make([]byte, bufSize+obfsOvh+1), inner)
		sizes[len(w)-len(inner)] = true
		if bytes.Equal(w[obfsPre:obfsPre+hdrLen], inner[:hdrLen]) {
			t.Fatal("header not masked")
		}
		buf := make([]byte, bufSize+obfsOvh+1)
		copy(buf, w)
		if n := o.unwrap(buf, len(w)); n != len(inner) || !bytes.Equal(buf[:n], inner) {
			t.Fatalf("round trip failed: %d vs %d", n, len(inner))
		}
		copy(buf, w)
		if n := o2.unwrap(buf, len(w)); n >= 0 && i < 50 {
			// a wrong key passes the checks only by chance (about 1 in 128 × 16/256)
			t.Logf("wrong key accepted once (by chance)")
		}
	}
	if len(sizes) < obfsMax {
		t.Fatalf("padding sizes seen: %d", len(sizes))
	}
}

// A reaped session's socket is closed; its encode loop must end, not spin on the error.
func TestEncodeLoopEndsOnClose(t *testing.T) {
	src, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	dst, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer dst.Close()
	done := make(chan struct{})
	go func() {
		encodeLoop(newSock(src), newSock(dst), func() net.Addr { return dst.LocalAddr() }, 20, 10, nil, nil, nil, nil)
		close(done)
	}()
	time.Sleep(50 * time.Millisecond)
	src.Close()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("encodeLoop still running after its socket was closed")
	}
}

// k:0 (no parity, e.g. -f 20:0 for an upload): every packet that arrives is delivered once,
// nothing is rebuilt, a lost one stays lost, and the decoder still frees its buffers.
func TestNoParity(t *testing.T) {
	for _, k := range []int{20, 1} {
		for _, loss := range []float64{0, 0.05} {
			dropped := 0
			sent, got, d := run(t, k, 0, 20000, randSize, func(uint32, int) bool {
				if rand.Float64() < loss {
					dropped++
					return true
				}
				return false
			})
			for p, n := range got {
				if sent[p] == 0 || n != 1 {
					t.Fatalf("%d:0 loss %.2f: wrong or duplicate payload", k, loss)
				}
			}
			if len(got) != len(sent)-dropped || d.rebuilt != 0 || d.bad != 0 {
				t.Fatalf("%d:0 loss %.2f: sent %d dropped %d got %d rebuilt %d bad %d",
					k, loss, len(sent), dropped, len(got), d.rebuilt, d.bad)
			}
			if h := d.held(); h > holdBlocks+1 { // m=0 sends one-packet blocks, whatever k is
				t.Fatalf("%d:0 loss %.2f: decoder holds %d buffers", k, loss, h)
			} else {
				t.Logf("%d:0 loss %.2f: delivered %d of %d, holds %d buffers", k, loss, len(got), len(sent), h)
			}
		}
	}
}

// With k:0 every packet is its own block, so the ring is the reordering window in packets:
// a packet up to ringSize/2 blocks late must still be delivered, not dropped as stale.
// (With ringSize 512, packets 256-511 late were dropped.)
func TestReorderNoParity(t *testing.T) {
	for _, late := range []int{400, 2000} { // 2000: ~200 ms at 100 Mbit/s
		ep, dp := &pool{}, &pool{}
		e := newEncoder(20, 0, 7, ep, nil)
		var wire [][]byte
		emit := func(b []byte) { wire = append(wire, append([]byte(nil), b...)) }
		const count = 5000
		for i := 0; i < count; i++ {
			b := ep.get()
			n := copy(b[hdrLen:], fmt.Sprintf("pkt-%06d", i))
			e.add(b, n, emit)
			ep.release()
		}
		// every 100th packet arrives `late` packets after its turn
		var order [][]byte
		held := map[int][]byte{}
		for i, w := range wire {
			if i%100 == 0 {
				held[i+late] = w
			} else {
				order = append(order, w)
			}
			if h, ok := held[i]; ok {
				order = append(order, h)
				delete(held, i)
			}
		}
		for _, w := range held {
			order = append(order, w)
		}
		d := newDecoder(dp)
		got := 0
		for _, w := range order {
			b := dp.get()
			copy(b, w)
			if !d.packet(b, len(w), func([]byte) { got++ }) {
				dp.put(b)
			}
			dp.release()
		}
		if got != count || d.stale != 0 || d.dups != 0 || d.counts().rxLimited() != 0 {
			t.Fatalf("late by %d packets: delivered %d of %d, stale %d, dups %d", late, got, count, d.stale, d.dups)
		}
	}
}
