package main

import (
	"bytes"
	"fmt"
	"net"
	"testing"
	"time"
)

// On real sockets, -gso delivers exactly the packets sent, in order, as separate datagrams: to
// an address (the client's writers) and on a connected socket with no address (a server
// session's socket to WireGuard).
func TestGSOLoopback(t *testing.T) {
	defer func(on bool) { gsoOn = on }(gsoOn)
	t.Cleanup(setConf(func(s *settings) { s.gsoRx = 64 }))
	if err := startGSO(); err != nil {
		t.Skipf("no UDP_SEGMENT here: %v", err)
	}
	for _, connected := range []bool{false, true} {
		lo := &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)}
		dst, _ := net.ListenUDP("udp4", lo)
		dst.SetReadBuffer(8 << 20)
		var src *net.UDPConn
		var to net.Addr
		if connected {
			src, _ = net.DialUDP("udp4", nil, dst.LocalAddr().(*net.UDPAddr))
		} else {
			src, _ = net.ListenUDP("udp4", lo)
			to = dst.LocalAddr()
		}
		w := newLocalWriter(newSock(src))
		if _, ok := w.bw.(*gsoWriter); !ok {
			t.Fatal("local writer without gso")
		}
		grouped0 := gctr.grouped.Load()
		var want [][]byte
		for i := range 600 {
			n := 1300
			switch {
			case i%50 == 49:
				n = 200 + i // a short packet now and then ends a run
			case i >= 300 && i < 428:
				n = 96 // two full runs of 64 small packets
			}
			b := bytes.Repeat([]byte{byte(i)}, n)
			copy(b, fmt.Sprintf("%05d", i))
			want = append(want, b)
			w.add(b, to)
			if i%100 == 99 {
				w.flush()
			}
		}
		w.flush()
		if gctr.off.Load() {
			t.Fatalf("connected %v: -gso turned itself off", connected)
		}
		if gctr.grouped.Load() == grouped0 {
			t.Fatalf("connected %v: nothing was grouped", connected)
		}
		buf := make([]byte, 2048)
		for i := range want {
			dst.SetReadDeadline(time.Now().Add(time.Second))
			n, err := dst.Read(buf)
			if err != nil {
				t.Fatalf("connected %v: packet %d: %v", connected, i, err)
			}
			if !bytes.Equal(buf[:n], want[i]) {
				t.Fatalf("connected %v: packet %d: %d bytes %q, want %d bytes %q", connected, i, n, buf[:5], len(want[i]), want[i][:5])
			}
		}
		src.Close()
		dst.Close()
	}
}
