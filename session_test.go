package main

import (
	"net"
	"net/netip"
	"sync"
	"testing"
	"time"
)

// Issue #7: a session whose only traffic is WireGuard sending to the client (a stream the
// client only receives) is kept; one with no traffic either way expires after idleAfter.
func TestSessionExpiry(t *testing.T) {
	const t0 = 1_000_000_000
	fakeNow.Store(t0)
	defer fakeNow.Store(0)

	wg, pubc, client := udp(t), udp(t), udp(t) // WireGuard, the public FEC port, the client
	pub := newSock(pubc)
	peer := client.LocalAddr().(*net.UDPAddr)
	dial := func() *net.UDPConn {
		c, err := net.DialUDP("udp4", nil, wg.LocalAddr().(*net.UDPAddr))
		if err != nil {
			t.Fatal(err)
		}
		return c
	}
	var mu sync.Mutex
	var closed dcount
	streaming := newSession(dial(), pub, &pool{}, peer, 2, 1, 1)
	idle := newSession(dial(), pub, &pool{}, peer, 2, 1, 1)
	sessions := map[netip.AddrPort]*session{
		netip.MustParseAddrPort("192.0.2.1:1000"): streaming,
		netip.MustParseAddrPort("192.0.2.2:1000"): idle,
	}
	t.Cleanup(func() {
		reapIdle(&mu, sessions, &closed, t0+1<<40) // close whatever is left, and wait for it
		<-streaming.done
		<-idle.done
	})

	// Nine minutes on, WireGuard sends to the streaming session only.
	at := int64(t0 + 9*60)
	fakeNow.Store(at)
	if _, err := wg.WriteTo([]byte("server stream"), streaming.local.c.LocalAddr()); err != nil {
		t.Fatal(err)
	}
	for deadline := time.Now().Add(2 * time.Second); streaming.active.Load() != at; {
		if time.Now().After(deadline) {
			t.Fatal("outbound traffic did not refresh the session")
		}
		time.Sleep(time.Millisecond)
	}
	client.SetReadDeadline(time.Now().Add(2 * time.Second))
	if _, _, err := client.ReadFrom(make([]byte, bufSize)); err != nil {
		t.Fatalf("client got nothing: %v", err)
	}

	// Eleven minutes on: the idle one is past idleAfter and closed, the streaming one is kept.
	reapIdle(&mu, sessions, &closed, t0+11*60)
	if len(sessions) != 1 || sessions[netip.MustParseAddrPort("192.0.2.1:1000")] != streaming {
		t.Fatalf("after 11 min: %d sessions, want only the streaming one", len(sessions))
	}
	select {
	case <-idle.done:
	case <-time.After(2 * time.Second):
		t.Fatal("idle session's encode loop still running")
	}

	// The streaming session, quiet since minute 9, expires once idleAfter has passed since.
	reapIdle(&mu, sessions, &closed, at+int64(idleAfter/time.Second)-1)
	if len(sessions) != 1 {
		t.Fatal("streaming session closed before idleAfter")
	}
	reapIdle(&mu, sessions, &closed, at+int64(idleAfter/time.Second)+1)
	if len(sessions) != 0 {
		t.Fatal("streaming session not closed after idleAfter without traffic")
	}
}
