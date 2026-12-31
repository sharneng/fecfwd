package main

import (
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	fm "github.com/sharneng/fecfwd/internal/fecmodel"
	"github.com/sharneng/fecfwd/internal/pace"
)

// eps_wire_bytes (issue #40): the wire bytes of the parity a block carries only because of the
// short-target bound, charged where and when wire_bytes charges them.

// epsAdapt is an adaptive 20:0:20 controller at target t, with a short-target bound of short[k]
// for short blocks, valid for an hour from now. eps 0: short-target off.
func epsAdapt(t int, eps float64, short map[int]int) *adapt {
	a := newAdapt(20, 0, 20, defaultTarget)
	if eps > 0 {
		a.useShortTable(eps, fm.NewShortTable(20, 20, eps))
	}
	primeEps(a, t, short)
	return a
}

// primeEps makes a report current for an hour, picks target t and publishes short as the bound.
func primeEps(a *adapt, t int, short map[int]int) {
	at := time.Now().Add(time.Hour).UnixNano()
	a.last.Store(at)
	a.cur.Store(int32(t))
	s := &shortTable{at: at}
	for k, m := range short {
		s.m[k] = uint8(m)
	}
	a.short.Store(s)
}

// epsBlock sends one block of k data packets of n bytes through an encoder (adaptive a, or fixed
// 20:2 if a is nil) and an unpaced sender, and returns the change in the wire totals and which
// parity indices (j, from 0) were charged as short-target parity.
func epsBlock(t *testing.T, a *adapt, k, n int, wrap bool) (dWire, dEps uint64, epsJ []int) {
	t.Helper()
	defer setConf(func(s *settings) { s.pace = nil })()
	p := &pool{}
	var o *obfs
	if wrap {
		o = newObfs("test key")
	}
	w := newWriter(sock{}, o)
	w.bw = &fakeSend{}
	s := newSender(w, p)
	e := newEncoder(20, 2, 1, p, a)
	e.minpar = 2
	emit := func(b []byte) { s.push(b, nil) }
	e.emitEps = func(b []byte) {
		epsJ = append(epsJ, int(b[5])-int(b[6]))
		s.pushEps(b, nil)
	}
	_, w0, e0 := stc.wire.load()
	for i := 0; i < k; i++ {
		b := p.get()
		e.add(b, n, emit)
	}
	e.flush(emit)
	s.send()
	_, w1, e1 := stc.wire.load()
	return w1 - w0, e1 - e0, epsJ
}

func TestEpsWireZero(t *testing.T) {
	const tgt = 2
	base4 := parityCount(tgt, 4, 20, 2, 20)
	for _, c := range []struct {
		name string
		a    *adapt
		k    int
	}{
		{"shorteps off", epsAdapt(tgt, 0, map[int]int{4: base4 + 3}), 4},
		{"fixed FEC", nil, 4},
		{"full block", epsAdapt(tgt, 0.001, map[int]int{4: base4 + 3}), 20},
		{"bound equal to base", epsAdapt(tgt, 0.001, map[int]int{4: base4}), 4},
		{"bound below base", epsAdapt(tgt, 0.001, map[int]int{4: base4 - 1}), 4},
		{"no valid estimate", epsAdapt(tgt, 0.001, nil), 4},
	} {
		dw, de, j := epsBlock(t, c.a, c.k, 100, false)
		if dw == 0 || de != 0 || len(j) != 0 {
			t.Errorf("%s: Δwire %d, Δeps %d (parity %v), want Δeps 0", c.name, dw, de, j)
		}
	}
}

func TestEpsWireShortBlock(t *testing.T) {
	const tgt, k, n = 2, 4, 100
	base := parityCount(tgt, k, 20, 2, 20)
	for _, obfs := range []bool{false, true} {
		a := epsAdapt(tgt, 0.001, map[int]int{k: base + 3})
		dw, de, j := epsBlock(t, a, k, n, obfs)
		ovh := 0
		if obfs {
			ovh = obfsOvh
		}
		par := uint64(pace.Charge(hdrLen+n+2, ovh))
		data := uint64(pace.Charge(hdrLen+n, ovh))
		if de != 3*par || dw != k*data+uint64(base+3)*par {
			t.Errorf("obfs %v: Δeps %d Δwire %d, want %d and %d", obfs, de, dw, 3*par, k*data+uint64(base+3)*par)
		}
		if len(j) != 3 || j[0] != base || j[2] != base+2 {
			t.Errorf("obfs %v: short-target parity at %v, want %d…%d", obfs, j, base, base+2)
		}
	}
}

// Both roles run the same encode loop with adaptFor's controller: a server session and a client
// encode loop each count a short block's extra parity, and nothing with short-target off. The
// counters keep the reaped session's bytes.
func TestEpsWireRoles(t *testing.T) {
	defer func(tb fm.ShortTable, o *obfs) { shortTbl, ob = tb, o }(shortTbl, ob)
	t.Cleanup(setConf(func(s *settings) { s.minPar = 2 }))
	const tgt, k, n = 2, 4, 10
	base := parityCount(tgt, k, 20, 2, 20)
	waitWire := func(what string, w0 uint64, want uint64) (uint64, uint64) {
		t.Helper()
		for deadline := time.Now().Add(2 * time.Second); ; {
			_, w, e := stc.wire.load()
			if w-w0 >= want {
				return w, e
			}
			if time.Now().After(deadline) {
				t.Fatalf("%s: Δwire %d, want %d", what, w-w0, want)
			}
			time.Sleep(time.Millisecond)
		}
	}
	for _, c := range []struct {
		eps  float64
		pace bool
		obfs bool
	}{{0, false, false}, {0.1, false, false}, {0.1, true, false}, {0.1, false, true}} {
		shortTbl = nil
		if c.eps > 0 {
			shortTbl = fm.NewShortTable(20, 20, c.eps/100)
		}
		setConf(func(s *settings) {
			s.shortEps, s.pace = c.eps, nil
			if c.pace {
				s.pace = &pace.Config{Rate: 1e9, Burst: 1 << 16, MaxAge: int64(time.Millisecond), MaxBytes: 1 << 20}
			}
		})
		ob = nil
		ovh := 0
		if c.obfs {
			ob = newObfs("test key")
			ovh = obfsOvh
		}
		extra := 0
		if c.eps > 0 {
			extra = 3
		}
		par := uint64(pace.Charge(hdrLen+n+2, ovh))
		want := k*uint64(pace.Charge(hdrLen+n, ovh)) + uint64(base+extra)*par

		// Server: a session, then reaped.
		wg, pubc, cl := udp(t), udp(t), udp(t)
		pub := newSock(pubc)
		lc, err := net.DialUDP("udp4", nil, wg.LocalAddr().(*net.UDPAddr))
		if err != nil {
			t.Fatal(err)
		}
		s := newSession(lc, pub, &pool{}, cl.LocalAddr().(*net.UDPAddr), 20, 0, 20)
		primeEps(s.a, tgt, map[int]int{k: base + 3})
		_, w0, e0 := stc.wire.load()
		for i := 0; i < k; i++ {
			if _, err := wg.WriteTo(make([]byte, n), lc.LocalAddr()); err != nil {
				t.Fatal(err)
			}
		}
		w1, e1 := waitWire("server", w0, want)
		if w1-w0 != want || e1-e0 != uint64(extra)*par {
			t.Errorf("server %+v: Δwire %d Δeps %d, want %d and %d", c, w1-w0, e1-e0, want, uint64(extra)*par)
		}
		var mu sync.Mutex
		sessions := newSessionTable(1, 1, defaultSessionRate, defaultSessionBurst)
		sessions.add(netip.MustParseAddrPort("192.0.2.9:1"), s)
		reapIdle(&mu, sessions, unixNow()+1<<40)
		<-s.done
		if _, w2, e2 := stc.wire.load(); w2 != w1 || e2 != e1 {
			t.Errorf("server %+v: reaping changed the totals: %d/%d, was %d/%d", c, w2, e2, w1, e1)
		}

		// Client: its encode loop towards the server, with adaptFor's controller.
		srv, lcl := udp(t), udp(t)
		a := adaptFor(20, 0, 20)
		primeEps(a, tgt, map[int]int{k: base + 3})
		ra := srv.LocalAddr()
		rc := udp(t)
		ended := make(chan struct{})
		go func() {
			encodeLoop(newSock(lcl), newWireSock(rc), func() net.Addr { return ra }, 20, 20, a, nil, nil, nil)
			close(ended)
		}()
		app := udp(t)
		_, w0, e0 = stc.wire.load()
		for i := 0; i < k; i++ {
			if _, err := app.WriteTo(make([]byte, n), lcl.LocalAddr()); err != nil {
				t.Fatal(err)
			}
		}
		w1, e1 = waitWire("client", w0, want)
		if w1-w0 != want || e1-e0 != uint64(extra)*par {
			t.Errorf("client %+v: Δwire %d Δeps %d, want %d and %d", c, w1-w0, e1-e0, want, uint64(extra)*par)
		}
		lcl.Close() // ends the encode loop
		<-ended     // before the next settings
	}
}

// The pair is committed and read together: between any two snapshots 0 ≤ Δeps ≤ Δwire, while
// senders that charge only short-target parity and senders that charge none publish concurrently,
// paced and unpaced.
func TestEpsWireCoherent(t *testing.T) {
	for _, paced := range []bool{false, true} {
		func() {
			t.Cleanup(setConf(func(s *settings) {
				s.pace = nil
				if paced {
					s.pace = &pace.Config{Rate: 1e12, Burst: 1 << 20, MaxAge: 1, MaxBytes: 1 << 24}
				}
			}))
			var stop atomic.Bool
			var done sync.WaitGroup
			for i := 0; i < 4; i++ {
				w := newWriter(sock{}, nil)
				w.bw = &fakeSend{}
				s := newSender(w, &pool{})
				eps := i%2 == 0
				done.Add(1)
				go func() {
					defer done.Done()
					pkt := make([]byte, 1000)
					for !stop.Load() {
						for j := 0; j < 8; j++ {
							if eps {
								s.pushEps(pkt, nil)
							} else {
								s.push(pkt[:50], nil)
							}
						}
						s.send()
					}
				}()
			}
			prev := snapshot(monoNow())
			for i := 0; i < 50000; i++ {
				st := snapshot(monoNow())
				dw, de := st.wireBytes-prev.wireBytes, st.epsWireBytes-prev.epsWireBytes
				if st.epsWireBytes < prev.epsWireBytes || de > dw {
					stop.Store(true)
					done.Wait()
					t.Fatalf("paced %v: Δeps %d > Δwire %d (eps %d→%d)", paced, de, dw, prev.epsWireBytes, st.epsWireBytes)
				}
				prev = st
			}
			stop.Store(true)
			done.Wait()
		}()
	}
}

// Unpaced, a packet waiting outside a full writer buffer is in neither total until the writer
// holds it; then it is in both.
func TestEpsWireBlockedSend(t *testing.T) {
	t.Cleanup(setConf(func(s *settings) { s.pace = nil }))
	w := newWriter(sock{}, nil)
	bs := newBlockSend()
	w.bw = bs
	s := newSender(w, &pool{})
	base := snapshot(monoNow())
	pkt := make([]byte, 100)
	n := len(w.msgs)
	done := make(chan struct{})
	go func() {
		defer close(done)
		for i := 0; i < n+11; i++ {
			s.pushEps(pkt, nil)
		}
		s.send()
	}()
	<-bs.entered
	charge := uint64(pace.Charge(100, 0))
	if st := snapshot(monoNow()); st.wireBytes-base.wireBytes != uint64(n)*charge || st.epsWireBytes-base.epsWireBytes != uint64(n)*charge {
		t.Errorf("during a blocked implicit flush: Δwire %d Δeps %d, want both %d",
			st.wireBytes-base.wireBytes, st.epsWireBytes-base.epsWireBytes, uint64(n)*charge)
	}
	close(bs.release)
	<-done
	if st := snapshot(monoNow()); st.wireBytes-base.wireBytes != uint64(n+11)*charge || st.epsWireBytes-base.epsWireBytes != uint64(n+11)*charge {
		t.Errorf("after: Δwire %d Δeps %d, want both %d", st.wireBytes-base.wireBytes, st.epsWireBytes-base.epsWireBytes, uint64(n+11)*charge)
	}
}
