package main

import (
	"bytes"
	"fmt"
	"net"
	"testing"
	"time"
)

// On real sockets, -gso delivers exactly the packets sent, in order, as separate datagrams.
func TestGSOLoopback(t *testing.T) {
	old, oldOn := *fGSO, gsoOn
	defer func() { *fGSO, gsoOn = old, oldOn }()
	*fGSO = true
	if err := parseGSO(); err != nil {
		t.Skipf("no UDP_SEGMENT here: %v", err)
	}
	lo := &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)}
	src, _ := net.ListenUDP("udp4", lo)
	dst, _ := net.ListenUDP("udp4", lo)
	defer src.Close()
	defer dst.Close()
	dst.SetReadBuffer(8 << 20)
	w := newLocalWriter(newSock(src))
	if _, ok := w.bw.(*gsoWriter); !ok {
		t.Fatal("local writer without gso")
	}
	var want [][]byte
	to := dst.LocalAddr()
	for i := range 600 {
		n := 1300
		if i%50 == 49 {
			n = 200 + i // a short packet now and then ends a run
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
	if gctr.grouped.Load() == 0 {
		t.Fatal("nothing was grouped")
	}
	buf := make([]byte, 2048)
	for i := range want {
		dst.SetReadDeadline(time.Now().Add(time.Second))
		n, err := dst.Read(buf)
		if err != nil {
			t.Fatalf("packet %d: %v", i, err)
		}
		if !bytes.Equal(buf[:n], want[i]) {
			t.Fatalf("packet %d: %d bytes %q, want %d bytes %q", i, n, buf[:5], len(want[i]), want[i][:5])
		}
	}
}
