package main

import (
	"math"
	"math/rand/v2"
	"net"
	"testing"

	"golang.org/x/net/ipv4"

	"github.com/sharneng/fecfwd/internal/pace"
	tf "github.com/sharneng/fecfwd/internal/tracefmt"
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
	defer func(c *pace.Config) { paceCfg = c }(paceCfg)
	paceCfg = &pace.Config{Rate: 1e6 / 8, Burst: 4 * float64(bufSize), MaxAge: 5e6, MaxBytes: 8 << 20}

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
	defer func(c *pace.Config) { paceCfg = c }(paceCfg)
	paceCfg = nil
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

// clockSend records each message sent with the fake clock's time at the call's start, and
// advances the clock by cost per call (a slow socket, or a stall before the call).
type clockSend struct {
	f    *fakeSend
	clk  *int64
	cost int64
	at   []int64
	wire []int
}

func (c *clockSend) WriteBatch(ms []ipv4.Message, fl int) (int, error) {
	t := *c.clk
	*c.clk += c.cost
	n, err := c.f.WriteBatch(ms, fl)
	for i := 0; i < n; i++ {
		c.at = append(c.at, t)
		c.wire = append(c.wire, len(ms[i].Buffers[0]))
	}
	return n, err
}

func resetSctr() {
	sctr.out.Store(0)
	sctr.waitNS.Store(0)
	sctr.late.Store(0)
	sctr.maxWaitNS.Store(0)
}

// The reported wait runs to the send call, not to the release (review of #28): with each call
// taking 30 ms, packets in the third call of a release waited 60 ms, and that shows. The rest of
// a partial batch is measured at the call that sends it, not at the start of its flush.
func TestSenderWaitAtSendCall(t *testing.T) {
	defer func(c *pace.Config) { paceCfg = c }(paceCfg)
	paceCfg = &pace.Config{Rate: 1e9, Burst: 1 << 20, MaxAge: 20e6, MaxBytes: 8 << 20}
	defer resetSctr()
	for _, partial := range []bool{false, true} {
		resetSctr()
		var clk int64
		f := &fakeSend{}
		if partial {
			f.res = []sendRes{{-1, nil}, {-1, nil}, {2, nil}} // the third call sends 2 of 88; the rest go in a fourth
		}
		cs := &clockSend{f: f, clk: &clk, cost: 30e6}
		w := newWriter(sock{}, nil)
		w.bw, w.mmsg = cs, true
		p := &pool{}
		s := newSender(w, p)
		s.now = func() int64 { return clk }
		to := &net.UDPAddr{}
		for i := 0; i < 600; i++ {
			b := p.get()
			s.push(b[:100], to)
			p.put(b)
		}
		s.send()
		if len(cs.at) != 600 || s.pc.Len() != 0 {
			t.Fatalf("partial %v: sent %d, queued %d", partial, len(cs.at), s.pc.Len())
		}
		calls := int64(3)
		if partial {
			calls = 4
		}
		if got, want := sctr.maxWaitNS.Load(), (calls-1)*30e6; got != want {
			t.Errorf("partial %v: max wait %.1f ms, want %.1f", partial, float64(got)/1e6, float64(want)/1e6)
		}
		if sctr.out.Load() != 600 || sctr.late.Load() == 0 {
			t.Errorf("partial %v: counted %d, late %d", partial, sctr.out.Load(), sctr.late.Load())
		}
		if s.pc.S.MaxAge > 0 {
			t.Logf("pacer's own (release-time) max %.2f ms", float64(s.pc.S.MaxAge)/1e6)
		}
	}
}

// fectrace pace makes the live sender's decisions (review of #28): fed what a TX trace records
// of the live run (times, Len, charged as fectrace does), pace.Replay releases every packet when
// the live sender did, and the trace's wire length matches the wire, here with -k (obfs) and
// mixed sizes. The charge covers the largest -k overhead, so it is never below the wire's.
func TestWrapMaxOvh(t *testing.T) {
	if tf.WrapMaxOvh != obfsOvh {
		t.Fatalf("tracefmt.WrapMaxOvh %d, obfsOvh %d", tf.WrapMaxOvh, obfsOvh)
	}
}

// TestReplayMatchesLive: see above.
func TestReplayMatchesLive(t *testing.T) {
	defer func(c *pace.Config) { paceCfg = c }(paceCfg)
	cfg := pace.Config{Rate: 20e6 / 8, Burst: 16 << 10, MaxAge: 8e6, MaxBytes: 300 << 10}
	paceCfg = &cfg
	defer func(o *obfs) { ob = o }(ob)
	ob = newObfs("test key")
	defer resetSctr()

	var clk int64
	cs := &clockSend{f: &fakeSend{}, clk: &clk}
	w := newWriter(sock{}, ob)
	w.bw, w.mmsg = cs, true
	p := &pool{}
	s := newSender(w, p)
	s.now = func() int64 { return clk }
	to := &net.UDPAddr{}

	rng := rand.New(rand.NewPCG(1, 2))
	var arr []int64
	var inner []int
	tm := int64(0)
	for len(arr) < 5000 { // read batches: clumps of 1..64 packets, gaps 0..3 ms, sizes 40..1400
		tm += rng.Int64N(3e6)
		c := rng.IntN(64) + 1
		if rng.IntN(40) == 0 {
			c = 400 // now and then a clump over -pace-max: size escapes
		}
		for j := c; j > 0; j-- {
			n := 40 + rng.IntN(1361)
			arr = append(arr, tm)
			inner = append(inner, n)
		}
	}
	// The encode loop: at each read batch, push its packets and send; between batches, wake at
	// next. A recorded send time is the call's start, as in the trace.
	i := 0
	for i < len(arr) || s.pc.Len() > 0 {
		nt := int64(math.MaxInt64)
		if i < len(arr) {
			nt = arr[i]
		}
		if at, ok := s.next(); ok && int64(at.Sub(monoStart)) < nt {
			nt = max(int64(at.Sub(monoStart)), clk)
		}
		clk = nt
		for i < len(arr) && arr[i] <= clk {
			b := p.get()
			b[0] = tData
			s.push(b[:inner[i]], to)
			p.put(b)
			i++
		}
		s.send()
	}
	if len(cs.at) != len(arr) {
		t.Fatalf("sent %d of %d", len(cs.at), len(arr))
	}
	if s.pc.S.Escapes == 0 || s.pc.S.MaxQueuePkts < 100 {
		t.Fatalf("escapes %d, max queue %d: the fixture doesn't exercise the pacer", s.pc.S.Escapes, s.pc.S.MaxQueuePkts)
	}
	// What the trace records: Len = inner length, Pad from the wire form (txMeta.set).
	h := tf.Header{Obfs: true}
	charge := make([]int, len(arr))
	for j := range arr {
		var m txMeta
		buf := make([]byte, inner[j])
		buf[0] = tData
		m.set(buf, cs.wire[j]-inner[j]-obfsPre-1) // the writer's padding, from its wire form
		r := tf.Record{Len: m.inner, Pad: m.pad}
		charge[j] = pace.Charge(int(r.Len), tf.WrapMaxOvh)
		if charge[j] < cs.wire[j]+pace.IPUDP {
			t.Fatalf("packet %d: charged %d, below its %d wire bytes", j, charge[j], cs.wire[j]+pace.IPUDP)
		}
		if h.WireLen(&r) != cs.wire[j] {
			t.Fatalf("packet %d: trace wire length %d, sent %d", j, h.WireLen(&r), cs.wire[j])
		}
	}
	rel, rp := pace.Replay(cfg, arr, charge)
	for j := range rel {
		if rel[j] != cs.at[j] {
			t.Fatalf("packet %d: replay releases at %d, live sent at %d", j, rel[j], cs.at[j])
		}
	}
	if rp.S != s.pc.S {
		t.Fatalf("stats differ: replay %+v, live %+v", rp.S, s.pc.S)
	}
	t.Logf("%d packets, escapes %d, excess %d, max queue %d", len(arr), rp.S.Escapes, rp.S.ExcessPkts, rp.S.MaxQueuePkts)
}
