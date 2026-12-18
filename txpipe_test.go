package main

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"net"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/sharneng/fecfwd/internal/pace"
	"golang.org/x/net/ipv4"
)

// txRun feeds count packets through an encode loop (-pipeline-tx mode) on loopback sockets and
// returns the wire packets, with the block sequence (random per loop) cleared.
func txRun(t *testing.T, mode, count int, slow bool) [][]byte {
	t.Helper()
	oldMode, oldHook := txPipeMode, txWriteHook
	txPipeMode = mode
	if slow {
		txWriteHook = func() { time.Sleep(200 * time.Microsecond) }
	}
	defer func() { txPipeMode, txWriteHook = oldMode, oldHook }()
	lo := &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)}
	src, _ := net.ListenUDP("udp4", lo)
	out, _ := net.ListenUDP("udp4", lo)
	sink, _ := net.ListenUDP("udp4", lo)
	feed, _ := net.ListenUDP("udp4", lo)
	defer sink.Close()
	defer feed.Close()
	sink.SetReadBuffer(16 << 20)
	done := make(chan struct{})
	go func() {
		encodeLoop(newSock(src), newSock(out), func() net.Addr { return sink.LocalAddr() }, 20, 10, nil, nil, nil, nil)
		close(done)
	}()
	var got [][]byte
	recvd := make(chan struct{})
	go func() {
		defer close(recvd)
		buf := make([]byte, 2048)
		for {
			sink.SetReadDeadline(time.Now().Add(500 * time.Millisecond))
			n, _, err := sink.ReadFromUDP(buf)
			if err != nil {
				return
			}
			b := append([]byte(nil), buf[:n]...)
			copy(b[1:5], []byte{0, 0, 0, 0})
			got = append(got, b)
		}
	}()
	for i := range count {
		p := bytes.Repeat([]byte{byte(i)}, 40+(i*37)%1200)
		copy(p, fmt.Sprintf("pkt-%06d", i))
		feed.WriteTo(p, src.LocalAddr())
		if i%50 == 49 {
			time.Sleep(time.Millisecond) // within the sockets' buffers
		}
	}
	<-recvd
	src.Close()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("encode loop still running after its socket closed")
	}
	out.Close()
	return got
}

// The pipelined encode directions send exactly what the inline loop sends, in order: data,
// parity (computed from buffers the writer hasn't sent yet) and nothing reused early.
func TestTxPipeMatchesInline(t *testing.T) {
	old := *fTimeout
	*fTimeout = time.Hour // blocks close full only: the same blocks whatever the timing
	defer func() { *fTimeout = old }()
	const count = 4000
	want := txRun(t, 1, count, false)
	if len(want) != count+count/20*10 {
		t.Fatalf("inline sent %d packets, want %d", len(want), count+count/20*10)
	}
	for _, mode := range []int{2, 3} {
		for _, slow := range []bool{false, true} {
			got := txRun(t, mode, count, slow)
			if len(got) != len(want) {
				t.Fatalf("mode %d slow %v: %d packets, want %d", mode, slow, len(got), len(want))
			}
			for i := range want {
				if !bytes.Equal(got[i], want[i]) {
					t.Fatalf("mode %d slow %v: packet %d differs", mode, slow, i)
				}
			}
		}
	}
}

// With nothing more to read, the deadline closes the short block (the idle step).
func TestTxPipeShortBlock(t *testing.T) {
	old := *fTimeout
	*fTimeout = 20 * time.Millisecond
	defer func() { *fTimeout = old }()
	for _, mode := range []int{1, 2, 3} {
		got := txRun(t, mode, 25, false)
		if len(got) <= 25+10 {
			t.Fatalf("mode %d: %d packets: the short block's parity is missing", mode, len(got))
		}
	}
}

// -pipeline-tx is unpaced only: -pace (or -pace-obs) and -trace are refused at startup.
func TestTxPipeFlagLimits(t *testing.T) {
	oldTx, oldPace, oldObs, oldTrace, oldMode := *fPipelineTx, *fPace, *fPaceObs, *fTrace, txPipeMode
	defer func() {
		*fPipelineTx, *fPace, *fPaceObs, *fTrace, txPipeMode = oldTx, oldPace, oldObs, oldTrace, oldMode
	}()
	for _, c := range []struct {
		tx, pace, trace string
		obs, ok         bool
	}{{"2", "", "", false, true}, {"3", "", "", false, true}, {"2", "500M", "", false, false}, {"3", "", "", true, false},
		{"2", "", "/tmp/x", false, false}, {"off", "500M", "/tmp/x", true, true}} {
		*fPipelineTx, *fPace, *fPaceObs, *fTrace = c.tx, c.pace, c.obs, c.trace
		if err := parsePipelineTx(); (err == nil) != c.ok {
			t.Errorf("%+v: err %v", c, err)
		}
	}
}

// With -k the writing stage wraps, so the encoder's sender charges the obfs overhead as the
// inline loop's does (review of #48).
func TestTxPipeObfsCharge(t *testing.T) {
	p := &pool{}
	w := newWriter(sock{}, newObfs("test-key"))
	pipe := newTxPipe(sock{}, w, p, nil)
	a, b := newSender(w, &pool{}), newSender(pipe.capture(), p)
	if a.wrapOvh != b.wrapOvh || b.wrapOvh != obfsOvh {
		t.Fatalf("inline wrap charge %d, pipeline %d, want %d", a.wrapOvh, b.wrapOvh, obfsOvh)
	}
}

// With -k, -status's wire packets and bytes are the same inline and pipelined (the -shorteps
// split is the shared sender's, covered by the epswire tests).
func TestTxPipeStatusWithObfs(t *testing.T) {
	oldOb, oldTimeout := ob, *fTimeout
	ob, *fTimeout = newObfs("test-key"), 20*time.Millisecond
	defer func() { ob, *fTimeout = oldOb, oldTimeout }()
	type wire struct{ pkts, bytes, eps uint64 }
	run := func(mode int) (wire, int) {
		p0, b0, e0 := stc.wire.load()
		got := txRun(t, mode, 205, false) // ends in a short block
		p1, b1, e1 := stc.wire.load()
		return wire{p1 - p0, b1 - b0, e1 - e0}, len(got)
	}
	want, n := run(1)
	if want.pkts != uint64(n) || want.bytes < uint64(n)*uint64(pace.Charge(0, obfsOvh)) {
		t.Fatalf("inline: %+v for %d packets sent", want, n)
	}
	for _, mode := range []int{2, 3} {
		if got, m := run(mode); got != want || m != n {
			t.Fatalf("mode %d: status %+v for %d packets, inline %+v for %d", mode, got, m, want, n)
		}
	}
}

// -pipeline-tx 3: a block whose deadline passed closes before queued input can join it
// (review of #48: the select picked either).
func TestTxPipeExpiredBlockBeforeQueuedInput(t *testing.T) {
	old := *fTimeout
	*fTimeout = 4 * time.Millisecond
	defer func() { *fTimeout = old }()
	for trial := range 100 {
		p := &pool{}
		pipe := newTxPipe(sock{}, newWriter(sock{}, nil), p, nil)
		pipe.fullSlot, pipe.freeSlot = make(chan *txSlot, 1), make(chan *txSlot, 1)
		to := &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 1}
		snd := newSender(pipe.capture(), p)
		x := &encPath{e: newEncoder(20, 10, 100, p, nil), snd: snd, addr: to, to: func() net.Addr { return to }}
		x.emit = func(b []byte) { snd.push(b, x.addr) }
		x.e.add(p.get(), 20, x.emit)
		x.e.opened = time.Now().Add(-time.Second)
		pipe.fullSlot <- &txSlot{msgs: []ipv4.Message{{N: 20}}, bufs: [][]byte{p.get()}, n: 1}
		close(pipe.fullSlot)
		pipe.encodeLoop(x)
		pipe.after()
		var seqs []uint32
		for len(pipe.fullMsg) > 0 {
			for _, b := range (<-pipe.fullMsg).b {
				if b[0] == tData {
					seqs = append(seqs, binary.BigEndian.Uint32(b[1:5]))
				}
			}
		}
		if len(seqs) != 2 || seqs[0] == seqs[1] {
			t.Fatalf("trial %d: queued data joined an expired block, data seqs %v", trial, seqs)
		}
	}
}

// A reaped session (stop, then its socket closed) ends with its writer held and its queues
// full, and sends nothing after stop: what was queued is dropped, not sent late alongside a new
// session's packets (review of #48).
func TestTxPipeReapDropsQueued(t *testing.T) {
	oldMode, oldHook, oldTimeout := txPipeMode, txWriteHook, *fTimeout
	defer func() { txPipeMode, txWriteHook, *fTimeout = oldMode, oldHook, oldTimeout }()
	*fTimeout = time.Hour
	for _, mode := range []int{2, 3} {
		txPipeMode = mode
		hold, held := make(chan struct{}), make(chan struct{}, 1)
		var holding atomic.Bool
		txWriteHook = func() {
			if holding.CompareAndSwap(false, true) {
				held <- struct{}{}
				<-hold
			}
		}
		lo := &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)}
		src, _ := net.ListenUDP("udp4", lo)
		out, _ := net.ListenUDP("udp4", lo)
		sink, _ := net.ListenUDP("udp4", lo)
		feed, _ := net.ListenUDP("udp4", lo)
		sink.SetReadBuffer(16 << 20)
		src.SetReadBuffer(16 << 20)
		stop, done := make(chan struct{}), make(chan struct{})
		go func() {
			encodeLoop(newSock(src), newSock(out), func() net.Addr { return sink.LocalAddr() }, 20, 10, nil, nil, nil, stop)
			close(done)
		}()
		pkt := bytes.Repeat([]byte{7}, 1000)
		for range 5000 { // far more than the stages hold: the reader and encoder block too
			feed.WriteTo(pkt, src.LocalAddr())
		}
		<-held // the writer is in its first flush, holding the rest back
		time.Sleep(50 * time.Millisecond)
		close(stop)
		src.Close()
		close(hold) // the flush under way finishes
		select {
		case <-done:
		case <-time.After(2 * time.Second):
			t.Fatalf("mode %d: reaped loop still running", mode)
		}
		// the flush held before its send calls is dropped: nothing reaches the wire
		n := 0
		buf := make([]byte, 2048)
		for {
			sink.SetReadDeadline(time.Now().Add(200 * time.Millisecond))
			if _, _, err := sink.ReadFromUDP(buf); err != nil {
				break
			}
			n++
		}
		if n != 0 {
			t.Fatalf("mode %d: %d packets reached the wire after stop", mode, n)
		}
		out.Close()
		sink.Close()
		feed.Close()
	}
}

// Stopped with every other message queued, a handoff of several messages (a writer batch holds
// up to 4*batch) drops them: it neither blocks on the full queue nor allocates (review of #48).
func TestTxPipeReapDuringMultiMessageHandoff(t *testing.T) {
	for _, before := range []bool{true, false} { // stop before the handoff, or while it waits
		stop := make(chan struct{})
		p := newTxPipe(sock{}, newWriter(sock{}, nil), &pool{}, stop)
		for len(p.freeMsg) > 0 {
			p.fullMsg <- <-p.freeMsg
		}
		ms := make([]ipv4.Message, 2*batch+1)
		for i := range ms {
			ms[i].Buffers = [][]byte{{1}}
		}
		if before {
			close(stop)
		}
		done := make(chan struct{})
		go func() { p.WriteBatch(ms, 0); p.after(); close(done) }()
		if !before {
			time.Sleep(20 * time.Millisecond) // blocked waiting for a free message
			close(stop)
		}
		select {
		case <-done:
		case <-time.After(time.Second):
			t.Fatalf("before %v: the stopped handoff blocked", before)
		}
		want := pipeMsgs - 1 // the queued ones
		if !before {
			want = pipeMsgs // and the full one published before the wait
		}
		if !p.dead || p.cur != nil || len(p.fullMsg) != want {
			t.Fatalf("before %v: dead %v cur %v queued %d, want %d", before, p.dead, p.cur != nil, len(p.fullMsg), want)
		}
	}
}

// stopAfterFirst stops the session during the first physical send call, then reports a partial
// prefix or an error for the rest of the batch.
type stopAfterFirst struct {
	stop  chan struct{}
	err   bool
	calls int
}

func (w *stopAfterFirst) WriteBatch(ms []ipv4.Message, _ int) (int, error) {
	w.calls++
	if w.calls == 1 {
		close(w.stop)
		if w.err {
			return 0, syscall.ENOBUFS
		}
		return 1, nil
	}
	return len(ms), nil
}

// A send call under way when the session is reaped finishes, but no new one starts: neither for
// the rest of a partial sendmmsg nor after an abandoned message (review of #48). The inline
// writer (no halt) still sends everything.
func TestTxPipeNoSendCallAfterReap(t *testing.T) {
	for _, e := range []bool{false, true} {
		stop := make(chan struct{})
		w := newWriter(sock{}, nil)
		bw := &stopAfterFirst{stop: stop, err: e}
		w.bw = bw
		p := newTxPipe(sock{}, w, &pool{}, stop)
		p.cur.b = append(p.cur.b, []byte{1}, []byte{2}, []byte{3})
		p.cur.to = append(p.cur.to, nil, nil, nil)
		p.fullMsg <- p.cur
		close(p.fullMsg)
		p.wg.Add(1)
		p.writeLoop()
		if bw.calls != 1 {
			t.Fatalf("err %v: %d send calls: one started after stop", e, bw.calls)
		}
	}
	w := newWriter(sock{}, nil)
	bw := &stopAfterFirst{stop: make(chan struct{})}
	w.bw = bw
	w.add([]byte{1}, nil)
	w.add([]byte{2}, nil)
	w.flush()
	if bw.calls != 2 {
		t.Fatalf("inline writer: %d send calls, want 2", bw.calls)
	}
}
