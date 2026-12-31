package main

import (
	"net"
	"testing"
	"time"
)

// par_target, par_k and par_max (issue #42).

// withProf sets the FEC profile for the test.
func withProf(t *testing.T, k, max int, adaptive bool) {
	t.Cleanup(setConf(func(s *settings) {
		s.k, s.min, s.max, s.adaptive = k, max, max, adaptive
		if adaptive {
			s.min = 0
		}
	}))
}

// parSender registers an encode loop's sender with controller a (nil: fixed FEC).
func parSender(t *testing.T, a *adapt) *sender {
	w := newWriter(sock{}, nil)
	w.bw = &fakeSend{}
	s := newSender(w, &pool{})
	s.c = controlOf(a)
	register(s)
	t.Cleanup(func() { unregister(s) })
	return s
}

// parFields serializes a snapshot at wall and parses its three fields back.
func parFields(t *testing.T, wall time.Time) (target, k, max int64) {
	t.Helper()
	st := snapshotAt(monoNow(), wall)
	m := parseStatus(t, st.line())
	return m["par_target"], m["par_k"], m["par_max"]
}

func checkPar(t *testing.T, what string, wall time.Time, target, k, max int64) {
	t.Helper()
	if gt, gk, gm := parFields(t, wall); gt != target || gk != k || gm != max {
		t.Errorf("%s: par_target=%d par_k=%d par_max=%d, want %d %d %d", what, gt, gk, gm, target, k, max)
	}
}

// Fixed FEC: the configured m, with or without encode loops, including m = 0.
func TestParTargetFixed(t *testing.T) {
	now := time.Now()
	for _, m := range []int{0, 4} {
		withProf(t, 20, m, false)
		checkPar(t, "no senders", now, int64(m), 20, int64(m))
		s := parSender(t, nil)
		checkPar(t, "one sender", now, int64(m), 20, int64(m))
		unregister(s)
	}
}

// Adaptive: max with no encode loop and before a session's first report; the session's target
// after it; max again when reports stop (reportsLost) and the target once one arrives.
func TestParTargetAdaptiveTransitions(t *testing.T) {
	withProf(t, 20, 20, true)
	t0 := time.Unix(2e9, 0)
	checkPar(t, "no senders", t0, 20, 20, 20)
	a := newAdapt(20, 0, 20, defaultTarget)
	parSender(t, a)
	checkPar(t, "before the first report", t0, 20, 20, 20)
	a.report(reportOf(1000, 0, 0), t0)
	mid := int64(a.cur.Load())
	if mid >= 20 {
		t.Fatalf("start target %d: want below max", mid)
	}
	checkPar(t, "after a report", t0.Add(reportsLost), mid, 20, 20)
	checkPar(t, "reports stopped", t0.Add(reportsLost+time.Millisecond), 20, 20, 20)
	t1 := t0.Add(5 * time.Second)
	a.report(reportOf(2000, 0, 0), t1)
	checkPar(t, "reports again", t1, int64(a.cur.Load()), 20, 20)
}

// Unequal sessions: the highest target; removing that session gives the next.
func TestParTargetHighestSession(t *testing.T) {
	withProf(t, 20, 20, true)
	now := time.Now()
	mk := func(cur int) *sender {
		a := newAdapt(20, 0, 20, defaultTarget)
		a.last.Store(now.UnixNano())
		a.cur.Store(int32(cur))
		return parSender(t, a)
	}
	mk(3)
	hi := mk(7)
	mk(5)
	checkPar(t, "three sessions", now, 7, 20, 20)
	unregister(hi)
	checkPar(t, "highest removed", now, 5, 20, 20)
}

// A server session's encode loop registers its controller: par_target follows it.
func TestParTargetSessionWiring(t *testing.T) {
	withProf(t, 20, 20, true)
	wg, pubc, cl := udp(t), udp(t), udp(t)
	lc, err := net.DialUDP("udp4", nil, wg.LocalAddr().(*net.UDPAddr))
	if err != nil {
		t.Fatal(err)
	}
	n := snapshot(monoNow()).sessions
	s := newSession(lc, newSock(pubc), &pool{}, cl.LocalAddr().(*net.UDPAddr), fixedGen(20, 0, 20))
	defer func() { lc.Close(); <-s.done }()
	for deadline := time.Now().Add(2 * time.Second); snapshot(monoNow()).sessions != n+1; time.Sleep(time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatal("session not registered")
		}
	}
	now := time.Now()
	checkPar(t, "new session", now, 20, 20, 20)
	s.c.a.report(reportOf(1000, 0, 0), now)
	checkPar(t, "after its first report", now, int64(s.c.a.cur.Load()), 20, 20)
}
