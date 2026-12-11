package main

import (
	"net"
	"testing"

	"golang.org/x/net/ipv4"

	"github.com/sharneng/fecfwd/internal/pace"
)

// A queued packet's buffer stays out of the free list until the packet is sent (issue #24): the
// encoder puts a block's buffers when the block closes, while its packets may still be queued.
func TestPoolReleaseTo(t *testing.T) {
	p := &pool{}
	bufs := make([][]byte, 6)
	for i := range bufs {
		bufs[i] = p.get()
	}
	p.mark = 2
	p.put(bufs[0])
	p.put(bufs[1])
	p.mark = 5
	p.put(bufs[2])
	p.releaseTo(1)
	if len(p.free) != 0 || len(p.pending) != 3 {
		t.Fatalf("sent 1: free %d pending %d", len(p.free), len(p.pending))
	}
	p.releaseTo(4)
	if len(p.free) != 2 || len(p.pending) != 1 {
		t.Fatalf("sent 4: free %d pending %d", len(p.free), len(p.pending))
	}
	p.releaseTo(5)
	if len(p.free) != 3 || len(p.pending) != 0 {
		t.Fatalf("sent 5: free %d pending %d", len(p.free), len(p.pending))
	}
}

// Through the encoder and a pacing sender: every packet leaves, in order and intact, though the
// pool's buffers are reused while others wait in the queue.
func TestSenderPacedIntact(t *testing.T) {
	defer func(c *pace.Config) { smoothCfg = c }(smoothCfg)
	smoothCfg = &pace.Config{MaxAge: 5e6, MaxBytes: 8 << 20, Floor: 1e6 / 8, X: 1, Burst: 4 * float64(bufSize)}

	var got [][]byte
	f := &fakeSend{}
	p := &pool{}
	w := newWriter(sock{}, nil)
	w.bw, w.mmsg = &recordSend{f: f, got: &got}, true
	s := newSender(w, p)
	to := &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 9}
	if s.pc == nil {
		t.Fatal("not pacing")
	}
	e := newEncoder(4, 2, 1, p, nil)
	emit := func(b []byte) { s.push(b, to) }
	var want [][]byte
	wantEmit := func(b []byte) { want = append(want, append([]byte(nil), b...)) }
	ref := newEncoder(4, 2, 1, &pool{}, nil)
	for i := 0; i < 400; i++ {
		b := p.get()
		n := 100 + i%900
		for j := 0; j < n; j++ {
			b[hdrLen+j] = byte(i + j)
		}
		rb := make([]byte, bufSize)
		copy(rb, b)
		e.add(b, n, emit)
		ref.add(rb, n, wantEmit)
		if i%16 == 15 {
			s.send() // as after a read batch: little is due at 1 Mbit/s, the rest stays queued
		}
	}
	if s.pc.Len() == 0 {
		t.Fatal("nothing queued: the test doesn't exercise the queue")
	}
	if len(p.free) > 0 && len(p.pending) == 0 {
		t.Fatal("all buffers freed while packets wait")
	}
	for s.pc.Len() > 0 { // wait out the queue: the age target releases it
		at, _ := s.next()
		for monoNow() < int64(at.Sub(monoStart)) {
		}
		s.send()
	}
	if len(got) != len(want) {
		t.Fatalf("sent %d packets, want %d", len(got), len(want))
	}
	for i := range want {
		if string(got[i]) != string(want[i]) {
			t.Fatalf("packet %d differs", i)
		}
	}
	if len(p.pending) != 0 {
		t.Fatalf("%d buffers still pending after the queue emptied", len(p.pending))
	}
}

// Without -pace the sender is the writer: pushed packets go out on send, buffers freed.
func TestSenderOff(t *testing.T) {
	defer func(c *pace.Config) { smoothCfg = c }(smoothCfg)
	smoothCfg = nil
	var got [][]byte
	p := &pool{}
	w := newWriter(sock{}, nil)
	w.bw, w.mmsg = &recordSend{f: &fakeSend{}, got: &got}, true
	s := newSender(w, p)
	b := p.get()
	copy(b, "hello")
	s.push(b[:5], &net.UDPAddr{})
	p.put(b)
	s.send()
	if len(got) != 1 || string(got[0]) != "hello" || len(p.pending) != 0 || len(p.free) != 1 {
		t.Fatalf("got %q, pending %d free %d", got, len(p.pending), len(p.free))
	}
	if _, ok := s.next(); ok {
		t.Fatal("next without a queue")
	}
}

// recordSend keeps a copy of every message sent (the buffers are reused afterwards).
type recordSend struct {
	f   *fakeSend
	got *[][]byte
}

func (r *recordSend) WriteBatch(ms []ipv4.Message, fl int) (int, error) {
	n, err := r.f.WriteBatch(ms, fl)
	for i := 0; i < n; i++ {
		*r.got = append(*r.got, append([]byte(nil), ms[i].Buffers[0]...))
	}
	return n, err
}
