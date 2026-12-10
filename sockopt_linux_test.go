package main

import (
	"net"
	"testing"
	"time"

	"golang.org/x/net/ipv4"
	"golang.org/x/sys/unix"

	tf "github.com/sharneng/fecfwd/internal/tracefmt"
)

// closedPort returns a loopback UDP address nobody listens on: sending there gets an ICMP
// port unreachable back (loopback is exempt from ICMP rate limits).
func closedPort(t *testing.T) *net.UDPAddr {
	c, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Skipf("no loopback UDP: %v", err)
	}
	a := c.LocalAddr().(*net.UDPAddr)
	c.Close()
	return a
}

func wireSockForTest(t *testing.T) sock {
	c, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Skipf("no loopback UDP: %v", err)
	}
	t.Cleanup(func() { c.Close() })
	s := sock{c: c, pc: ipv4.NewPacketConn(c), errq: setRecvErr(c)}
	if !s.errq {
		t.Fatal("IP_RECVERR refused")
	}
	return s
}

// With IP_RECVERR an ICMP error about one peer fails the next send to another peer once: the
// writer counts it, drains the error queue and sends the packet again.
func TestRecvErrStaleICMPRetried(t *testing.T) {
	s := wireSockForTest(t)
	dead := closedPort(t)
	peer, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer peer.Close()

	w := newWriter(s, nil)
	w.add([]byte("dead"), dead)
	w.flush()
	time.Sleep(20 * time.Millisecond) // the ICMP error arrives

	before := readSendCounts()
	w.add([]byte("live"), peer.LocalAddr())
	w.flush()
	d := readSendCounts().sub(before)

	peer.SetReadDeadline(time.Now().Add(time.Second))
	b := make([]byte, 16)
	n, _, err := peer.ReadFromUDP(b)
	if err != nil || string(b[:n]) != "live" {
		t.Fatalf("peer got %q, %v", b[:n], err)
	}
	var we [16]uint64
	we[tf.ErrConnRefused] = 1
	if d.errs != we || d.abandoned != 0 || d.errq < 1 {
		t.Fatalf("send-errors %v abandoned %d errqueue %d", d.errs, d.abandoned, d.errq)
	}
}

// ICMP errors left on the error queue are charged to the receive buffer, so data arriving then
// is dropped. Here many arrive while nothing drains them (plain sends, which consume the
// pending error without draining). The read loop then sees the pending error and drains the
// queue, and data arriving afterwards is received.
func TestRecvErrReadPathDrains(t *testing.T) {
	s := wireSockForTest(t)
	s.c.SetReadBuffer(64 << 10)
	dead := closedPort(t)
	for i := 0; i < 2000; i++ {
		s.c.WriteToUDP([]byte("x"), dead) // some calls fail: the pending ICMP error
	}
	time.Sleep(20 * time.Millisecond)
	s.c.WriteToUDP([]byte("x"), dead) // leave an error pending for the read
	time.Sleep(20 * time.Millisecond)

	r := newReader(s, 0)
	p := &pool{}
	s.c.SetReadDeadline(time.Now().Add(2 * time.Second))
	before := ctr.errq.Load()
	if _, err := r.read(p); err == nil || !s.readErr(err) {
		t.Fatalf("read: %v, want the pending ICMP error", err)
	}
	drained := ctr.errq.Load() - before
	if drained < 10 {
		t.Fatalf("drained %d ICMP errors, want the backlog", drained)
	}
	if got := drainErrQueue(s.c); got != 0 {
		t.Fatalf("error queue still holds %d", got)
	}

	src, err := net.DialUDP("udp4", nil, s.c.LocalAddr().(*net.UDPAddr))
	if err != nil {
		t.Fatal(err)
	}
	defer src.Close()
	for i := 0; i < 100; i++ {
		if _, err := src.Write([]byte("data")); err != nil {
			t.Fatal(err)
		}
	}
	got := 0
	for got < 100 {
		n, err := r.read(p)
		if err != nil {
			t.Fatalf("read after %d: %v", got, err)
		}
		for i := 0; i < n; i++ {
			if string(r.bufs[i][:r.msgs[i].N]) != "data" {
				t.Fatalf("read %q", r.bufs[i][:r.msgs[i].N])
			}
		}
		got += n
	}
	t.Logf("drained %d ICMP errors", drained)
}

func TestSetPacing(t *testing.T) {
	c, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Skip(err)
	}
	defer c.Close()
	if err := setPacing(c, 62_500_000); err != nil {
		t.Fatal(err)
	}
	rc, _ := c.SyscallConn()
	var v int
	rc.Control(func(fd uintptr) { v, err = unix.GetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_MAX_PACING_RATE) })
	if err != nil || v != 62_500_000 {
		t.Fatalf("SO_MAX_PACING_RATE %d, %v", v, err)
	}
	if q, err := egressQdisc(net.IPv4zero); err != nil {
		t.Logf("egress qdisc: %v", err)
	} else {
		t.Logf("egress %s: %v, fq flow_limit %v", q.dev, q.kinds, q.flowLimits)
	}
}
