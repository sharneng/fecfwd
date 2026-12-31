package main

import (
	"errors"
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
	streaming := newSession(dial(), pub, &pool{}, peer, fixedGen(2, 1, 1))
	idle := newSession(dial(), pub, &pool{}, peer, fixedGen(2, 1, 1))
	sessions := newSessionTable(2, 1, defaultSessionRate, defaultSessionBurst)
	sessions.add(netip.MustParseAddrPort("192.0.2.1:1000"), streaming)
	sessions.add(netip.MustParseAddrPort("192.0.2.2:1000"), idle)
	t.Cleanup(func() {
		reapIdle(&mu, sessions, t0+1<<40) // close whatever is left, and wait for it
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
	reapIdle(&mu, sessions, t0+11*60)
	if len(sessions.live) != 1 || sessions.live[netip.MustParseAddrPort("192.0.2.1:1000")] != streaming {
		t.Fatalf("after 11 min: %d sessions, want only the streaming one", len(sessions.live))
	}
	select {
	case <-idle.done:
	case <-time.After(2 * time.Second):
		t.Fatal("idle session's encode loop still running")
	}

	// The streaming session, quiet since minute 9, expires once idleAfter has passed since.
	reapIdle(&mu, sessions, at+int64(idleAfter/time.Second)-1)
	if len(sessions.live) != 1 {
		t.Fatal("streaming session closed before idleAfter")
	}
	reapIdle(&mu, sessions, at+int64(idleAfter/time.Second)+1)
	if len(sessions.live) != 0 {
		t.Fatal("streaming session not closed after idleAfter without traffic")
	}
}

func TestSessionAdmissionAndReconnect(t *testing.T) {
	const t0 = 1_000_000_000
	fakeNow.Store(t0)
	defer fakeNow.Store(0)
	wg, pubc, client := udp(t), udp(t), udp(t)
	pub := newSock(pubc)
	p := &pool{receive: &receiveBudget{limit: 20}}
	peer := client.LocalAddr().(*net.UDPAddr)
	sessions := newSessionTable(3, 2, defaultSessionRate, defaultSessionBurst)
	var mu sync.Mutex
	var opened []*session
	open := func() (*session, error) {
		c, err := net.DialUDP("udp4", nil, wg.LocalAddr().(*net.UDPAddr))
		if err != nil {
			return nil, err
		}
		s := newSession(c, pub, p, peer, fixedGen(2, 1, 1))
		opened = append(opened, s)
		return s, nil
	}
	t.Cleanup(func() {
		reapIdle(&mu, sessions, t0+1<<40)
		for _, s := range opened {
			select {
			case <-s.done:
			case <-time.After(2 * time.Second):
				t.Error("session encoder did not stop")
			}
		}
		sessions.collectClosed()
		if len(sessions.byIP) != 0 || len(sessions.closing) != 0 || p.receive.held != 0 {
			t.Error("session quotas or receive budget were not reclaimed")
		}
	})
	admit := func(address string, frame []byte) *session {
		t.Helper()
		s, err := sessions.admit(netip.MustParseAddrPort(address), frame, len(frame), time.Unix(unixNow(), 0), open)
		if err != nil {
			t.Fatal(err)
		}
		return s
	}
	valid := dataOf(1, 0, []byte("hello"))
	for _, frame := range [][]byte{nil, valid[:hdrLen-1], data(1, 0, 0), pkt(tData, 1, 0, 9, 5), parity(1, 3, 2, 1, 8)} {
		if admit("192.0.2.1:1001", frame) != nil {
			t.Fatal("invalid frame admitted")
		}
	}
	if len(opened) != 0 || len(sessions.byIP) != 0 || sessions.closed.bad != 5 {
		t.Fatal("invalid frames allocated session state or lost rejection accounting")
	}

	a := admit("192.0.2.1:1001", valid)
	b := admit("192.0.2.1:1002", parity(1, 2, 2, 1, 8)) // parity-first stream
	if a == nil || b == nil || admit("192.0.2.1:1003", valid) != nil {
		t.Fatal("per-source session ceiling failed")
	}
	c := admit("192.0.2.2:1001", valid)
	if c == nil || admit("192.0.2.3:1001", valid) != nil || len(opened) != 3 || len(sessions.byIP) != 2 {
		t.Fatal("global session ceiling failed")
	}
	if admit("192.0.2.1:1001", valid) != a {
		t.Fatal("admission ceiling interfered with an established session")
	}
	buf := p.get()
	copy(buf, valid)
	if !a.d.packet(buf, len(valid), a.out) {
		t.Fatal("valid frame on established session was not retained")
	}
	a.w.flush()
	wg.SetReadDeadline(time.Now().Add(2 * time.Second))
	got := make([]byte, 16)
	n, _, err := wg.ReadFromUDP(got)
	if err != nil || string(got[:n]) != "hello" {
		t.Fatalf("established session failed to forward at capacity: %q, %v", got[:n], err)
	}

	fakeNow.Store(t0 + 9*60)
	a.touch()
	reapIdle(&mu, sessions, t0+11*60)
	if len(sessions.live) != 1 || p.receive.held != 1 {
		t.Fatal("idle reaping disturbed the active session or its receive buffers")
	}
	for _, s := range []*session{b, c} {
		select {
		case <-s.done:
		case <-time.After(2 * time.Second):
			t.Fatal("idle encoder did not stop")
		}
	}
	fakeNow.Store(t0 + 11*60)
	if s := admit("192.0.2.1:1002", valid); s == nil || s == b {
		t.Fatal("idle peer could not reconnect once its admission slot was released")
	}
	if admit("192.0.2.3:1001", valid) == nil || len(sessions.byIP) != 2 || len(sessions.live) != 3 {
		t.Fatal("idle source quota was not reclaimed")
	}
}

func TestSessionClosingReservation(t *testing.T) {
	p := &pool{receive: &receiveBudget{limit: 2}}
	s := &session{local: newSock(udp(t)), d: newDecoder(p), stop: make(chan struct{}), done: make(chan struct{})}
	addr := netip.MustParseAddrPort("192.0.2.1:1001")
	table := newSessionTable(1, 1, defaultSessionRate, defaultSessionBurst)
	table.add(addr, s)
	feed(t, s.d, data(1, 0, 10))
	var mu sync.Mutex
	reapIdle(&mu, table, unixNow()+1<<40)
	if len(table.live) != 0 || len(table.closing) != 1 || p.receive.held != 0 || len(p.pending) != 0 {
		t.Fatalf("closing session did not retire decoder state while reserving admission")
	}
	frame := data(2, 0, 10)
	called := false
	open := func() (*session, error) { called = true; return &session{}, nil }
	if s2, err := table.admit(addr, frame, len(frame), time.Unix(unixNow(), 0), open); s2 != nil || err != nil || called {
		t.Fatal("session admitted while the old worker was still closing")
	}
	close(s.done)
	if s2, err := table.admit(addr, frame, len(frame), time.Unix(unixNow(), 0), func() (*session, error) { return nil, errors.New("dial failed") }); s2 != nil || err == nil || len(table.byIP) != 0 {
		t.Fatal("failed socket creation leaked an admission slot")
	}
	if s2, err := table.admit(addr, frame, len(frame), time.Unix(unixNow(), 0), open); s2 == nil || err != nil || !called {
		t.Fatal("finished worker did not release its reservation")
	}
}

func TestSharedServerReceiveBudget(t *testing.T) {
	p := &pool{receive: &receiveBudget{limit: 4}}
	a, b := newDecoder(p), newDecoder(p)
	s := newSink()
	for i := 0; i < 3; i++ {
		send(a, s, dataOf(1, i, []byte("a")))
	}
	payloads := [][]byte{[]byte("first"), []byte("second")}
	sh := shardsFor(2, 1, 8, payloads, 0)
	send(b, s, dataOf(1, 0, payloads[0]))
	send(b, s, parityOf(1, 2, 2, 1, sh[2]))
	if p.receive.held != 3 || a.bufferCount != 3 || b.bufferCount != 0 || s.got["first"] != 1 {
		t.Fatal("shared budget failed to bound retention or preserve data delivery")
	}
	a.discard()
	if p.receive.held != 0 || a.bufferCount != 0 || len(p.pending) != 0 {
		t.Fatal("discarded decoder retained shared budget or yielded a live buffer to the pool")
	}
	send(b, s, dataOf(2, 0, payloads[0]))
	send(b, s, parityOf(2, 2, 2, 1, sh[2]))
	if b.rebuilt != 1 || s.got["second"] != 1 || p.receive.held != 0 {
		t.Fatal("idle session's released budget was not available for valid repair")
	}
}

func TestSessionAdmissionRateBudget(t *testing.T) {
	table := newSessionTable(10, 1, 2, 2)
	start := time.Unix(1000, 0)
	frame := data(1, 0, 10)
	calls := 0
	open := func() (*session, error) { calls++; return &session{}, nil }
	fail := func() (*session, error) { calls++; return nil, errors.New("dial failed") }
	admit := func(address string, now time.Time, open func() (*session, error)) *session {
		t.Helper()
		s, err := table.admit(netip.MustParseAddrPort(address), frame, len(frame), now, open)
		if err != nil {
			t.Fatal(err)
		}
		return s
	}
	// A malformed frame does not spend an allocation attempt.
	if s, err := table.admit(netip.MustParseAddrPort("192.0.2.1:1001"), nil, 0, start, open); s != nil || err != nil || calls != 0 {
		t.Fatal("malformed frame consumed admission work")
	}
	a := admit("192.0.2.1:1001", start, open)
	if a == nil || admit("192.0.2.1:1002", start, open) != nil || calls != 1 {
		t.Fatal("concurrent source ceiling did not precede the rate check")
	}
	if s, err := table.admit(netip.MustParseAddrPort("192.0.2.2:1001"), frame, len(frame), start, fail); s != nil || err == nil || calls != 2 {
		t.Fatal("failed socket open was not attempted")
	}
	if admit("192.0.2.3:1001", start, open) != nil || calls != 2 {
		t.Fatal("failed open did not spend the remaining burst credit")
	}
	if admit("192.0.2.1:1001", start, open) != a || calls != 2 {
		t.Fatal("rate exhaustion disturbed an established session")
	}
	if admit("192.0.2.3:1001", start.Add(499*time.Millisecond), open) != nil {
		t.Fatal("credit refilled early")
	}
	if admit("192.0.2.3:1001", start.Add(500*time.Millisecond), open) == nil || calls != 3 {
		t.Fatal("credit failed to replenish")
	}
	if admit("192.0.2.4:1001", start, open) != nil || calls != 3 {
		t.Fatal("backward clock movement created credit")
	}
	later := start.Add(time.Minute)
	if admit("192.0.2.4:1001", later, open) == nil || admit("192.0.2.5:1001", later, open) == nil ||
		admit("192.0.2.6:1001", later, open) != nil || calls != 5 {
		t.Fatal("idle refill exceeded or lost the configured burst")
	}
	if len(table.byIP) != 4 || len(table.live) != 4 || len(table.closing) != 0 {
		t.Fatal("failed or limited attempts retained source state")
	}
}
