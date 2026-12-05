package main

import (
	"bytes"
	"fmt"
	"math/rand/v2"
	"testing"
)

// run sends count payloads through an encoder and a decoder, dropping wire packets
// chosen by drop(seq, idx), and returns the payloads delivered.
func run(t *testing.T, k, m, count int, sizes func(i int) int, drop func(blk uint32, idx int) bool) (sent, got map[string]int, d *decoder) {
	ep, dp := &pool{}, &pool{}
	e := newEncoder(k, m, 7, ep)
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
	if len(got) != len(sent) || d.rebuilt != 0 {
		t.Fatalf("sent %d got %d rebuilt %d", len(sent), len(got), d.rebuilt)
	}
}

// Up to m losses per block, anywhere: everything must come through, exactly once.
func TestUpToMLossesPerBlock(t *testing.T) {
	for _, km := range [][2]int{{20, 10}, {20, 1}, {10, 5}, {1, 1}} {
		k, m := km[0], km[1]
		lost := map[uint32]map[int]bool{}
		drop := func(blk uint32, idx int) bool {
			if lost[blk] == nil {
				lost[blk] = map[int]bool{}
				for len(lost[blk]) < m {
					lost[blk][rand.IntN(k+m)] = true
				}
			}
			return lost[blk][idx]
		}
		sent, got, d := run(t, k, m, 997, randSize, drop) // 997: ends in a short block
		for p := range sent {
			if got[p] != 1 {
				t.Fatalf("%d:%d: payload delivered %d times (rebuilt %d, bad %d)", k, m, got[p], d.rebuilt, d.bad)
			}
		}
		if len(got) != len(sent) {
			t.Fatalf("%d:%d: extra payloads", k, m)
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
	if res > 0.01 || d.bad != 0 {
		t.Fatalf("residual %.3f%%, bad %d", 100*res, d.bad)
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
	e := newEncoder(20, 10, 1, p)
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
