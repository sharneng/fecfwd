package main

import (
	"bytes"
	"fmt"
	"net"
	"testing"
	"time"

	"github.com/sharneng/fecfwd/internal/pace"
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
		encodeLoop(newSock(src), newSock(out), func() net.Addr { return sink.LocalAddr() }, 20, 10, nil, nil, nil)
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

// With -pace the encoder releases buffers by mark (releaseTo) as the pacer lets packets go:
// the pipelined loops still send exactly what the inline loop sends.
func TestTxPipePacedMatchesInline(t *testing.T) {
	old, oldCfg := *fTimeout, paceCfg
	*fTimeout = time.Hour
	// 200 Mbit/s with a small burst: the queue holds packets across reads
	paceCfg = &pace.Config{Rate: 25e6, Burst: float64(bufSize + obfsOvh + pace.IPUDP), MaxAge: int64(time.Second), MaxBytes: 8 << 20}
	defer func() { *fTimeout, paceCfg = old, oldCfg }()
	const count = 3000
	want := txRun(t, 1, count, false)
	if len(want) != count+count/20*10 {
		t.Fatalf("inline sent %d packets, want %d", len(want), count+count/20*10)
	}
	for _, mode := range []int{2, 3} {
		got := txRun(t, mode, count, true)
		if len(got) != len(want) {
			t.Fatalf("mode %d: %d packets, want %d", mode, len(got), len(want))
		}
		for i := range want {
			if !bytes.Equal(got[i], want[i]) {
				t.Fatalf("mode %d: packet %d differs", mode, i)
			}
		}
	}
}
