package main

import (
	"bytes"
	"errors"
	"net"
	"os"
	"testing"
	"time"
)

// withMaxPayload runs f with mtu n, then restores the default.
func withMaxPayload(n int, f func()) {
	setMaxPayload(n)
	defer setMaxPayload(defaultMaxPayload)
	f()
}

// Payloads at the limit get parity (whose shard is 2 bytes longer) and are rebuilt intact;
// 2040 is the size that once overran 2048-byte buffers.
func TestMaxPayloadBoundary(t *testing.T) {
	for _, limit := range []int{defaultMaxPayload, 2039, 2040, 100} {
		withMaxPayload(limit, func() {
			for _, size := range []int{limit - 1, limit} {
				sent, got, d := run(t, 2, 1, 200, func(int) int { return size },
					func(_ uint32, idx int) bool { return idx == 0 })
				for p := range sent {
					if got[p] != 1 || len(p) != size {
						t.Fatalf("limit %d size %d: payload lost or wrong", limit, size)
					}
				}
				if d.bad != 0 || d.rebuilt == 0 {
					t.Fatalf("limit %d size %d: bad %d rebuilt %d", limit, size, d.bad, d.rebuilt)
				}
			}
		})
	}
}

// The decoder refuses inner packets beyond the limit without touching its buffers.
func TestDecoderRejectsOversize(t *testing.T) {
	d := newDecoder(&pool{})
	b := make([]byte, bufSize)
	b[0] = tData
	b[6], b[7] = byte((maxPayload+1)>>8), byte(maxPayload+1)
	if d.packet(b, hdrLen+maxPayload+1, func([]byte) { t.Fatal("delivered") }) || d.bad != 1 {
		t.Fatal("oversized data packet accepted")
	}
	if d.packet(b, maxInner+1, func([]byte) { t.Fatal("delivered") }) || d.bad != 2 {
		t.Fatal("packet longer than maxInner accepted")
	}
}

func udp(t *testing.T) *net.UDPConn {
	c, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Close() })
	return c
}

// Through real sockets, plain and obfuscated: the encode side forwards payloads up to the
// limit and drops longer ones (also those longer than its buffers, which arrive truncated);
// the wire side drops datagrams longer than the largest wire packet.
func TestOversizeSockets(t *testing.T) {
	for _, limit := range []int{defaultMaxPayload, 2040} {
		for _, key := range []string{"", "test key"} {
			withMaxPayload(limit, func() {
				oversizeSockets(t, limit, key)
			})
		}
	}
}

func oversizeSockets(t *testing.T, limit int, key string) {
	if key != "" {
		ob = newObfs(key)
		defer func() { ob = nil }()
	}
	wg, src, wireOut, peer, junk := udp(t), udp(t), udp(t), udp(t), udp(t)
	done := make(chan struct{})
	go func() {
		encodeLoop(newSock(src), newSock(wireOut), func() net.Addr { return peer.LocalAddr() }, newControl(fixedGen(2, 1, 1), nil), nil, nil)
		close(done)
	}()
	// Stop the encoder before ob and the sizes are reset (defers run on t.Fatal too).
	defer func() {
		src.Close()
		<-done
	}()
	o0 := ctr.oversize.Load()

	pay := func(n int, c byte) []byte { return bytes.Repeat([]byte{c}, n) }
	want := map[string]bool{string(pay(limit, 'a')): true, string(pay(limit-1, 'b')): true}
	for _, p := range [][]byte{pay(limit, 'a'), pay(limit+1, 'x'), pay(limit+500, 'y'), pay(4000, 'z'), pay(limit-1, 'b')} {
		if _, err := wg.WriteTo(p, src.LocalAddr()); err != nil {
			t.Fatal(err)
		}
	}
	// Datagrams on the wire port that exceed the largest wire packet, by one and by a lot.
	wireMax := maxInner
	if ob != nil {
		wireMax += obfsOvh
	}
	for _, n := range []int{wireMax + 1, 4000} {
		if _, err := junk.WriteTo(pay(n, tData), peer.LocalAddr()); err != nil {
			t.Fatal(err)
		}
	}

	p := &pool{}
	d := newDecoder(p)
	r := newReader(newSock(peer), 0)
	got := map[string]int{}
	out := func(b []byte) { got[string(b)]++ }
	longest := 0
	peer.SetReadDeadline(time.Now().Add(500 * time.Millisecond))
	for {
		n, err := r.read(p)
		if errors.Is(err, os.ErrDeadlineExceeded) {
			break
		} else if err != nil {
			t.Fatal(err)
		}
		for i := 0; i < n; i++ {
			msg := &r.msgs[i]
			ln := unwire(r.bufs[i], msg.N)
			if ln < 0 {
				continue
			}
			longest = max(longest, ln)
			if d.packet(r.bufs[i], ln, out) {
				r.take(i)
			}
		}
		p.release()
	}
	if len(got) != len(want) {
		t.Fatalf("limit %d key %q: delivered %d payloads, want %d", limit, key, len(got), len(want))
	}
	for s, n := range got {
		if !want[s] || n != 1 {
			t.Fatalf("limit %d key %q: unexpected delivery of %d bytes", limit, key, len(s))
		}
	}
	if longest != maxInner {
		t.Fatalf("limit %d key %q: longest inner packet %d, want parity at %d", limit, key, longest, maxInner)
	}
	if o := ctr.oversize.Load() - o0; o != 5 {
		t.Fatalf("limit %d key %q: oversize %d, want 5 (3 on the encode side, 2 on the wire)", limit, key, o)
	}
}
