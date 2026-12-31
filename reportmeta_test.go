package main

import (
	"bytes"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"

	tf "github.com/sharneng/fecfwd/internal/tracefmt"
	"golang.org/x/net/ipv4"
)

// tReportT and peer_* (issue #62).

// freshPeer starts the test with no accepted target, and leaves none behind.
func freshPeer(t *testing.T) {
	peerT = peerTarget{}
	t.Cleanup(func() { peerT = peerTarget{} })
}

// metaReport is a tReportT with counters e, l, u and this metadata.
func metaReport(e, l, u int, tg, k, max int, gen uint64, seq uint32) []byte {
	b := make([]byte, reportMax)
	copy(b, reportOf(e, l, u))
	return b[:putTarget(b, tg, k, max, gen, seq)]
}

// recv gives peerT a report of generation gen, sequence seq, target tg (k 20, max 20) at now.
func recv(gen uint64, seq uint32, tg int, now time.Time) {
	b := metaReport(1, 0, 0, tg, 20, 20, gen, seq)
	peerT.report(b, len(b), now)
}

// shown is the visible peer target: nil when the peer_* fields are absent.
func shown() *peerMeta { return peerT.shown.Load() }

func wantShown(t *testing.T, what string, gen uint64, seq uint32, tg int, at time.Time) {
	t.Helper()
	m := shown()
	if m == nil {
		t.Fatalf("%s: no target shown, want gen %x seq %d t %d", what, gen, seq, tg)
	}
	if m.gen != gen || m.seq != seq || m.t != tg || m.at != at.UnixNano() {
		t.Fatalf("%s: shown gen %x seq %d t %d at %d, want %x %d %d %d", what, m.gen, m.seq, m.t, m.at, gen, seq, tg, at.UnixNano())
	}
}

func wantHidden(t *testing.T, what string) {
	t.Helper()
	if m := shown(); m != nil {
		t.Fatalf("%s: shown gen %x seq %d, want none", what, m.gen, m.seq)
	}
}

// confirm makes gen current: two reports, seq and seq+1, 100 ms apart from at.
func confirm(gen uint64, seq uint32, tg int, at time.Time) time.Time {
	recv(gen, seq, tg, at)
	at = at.Add(reportEvery)
	recv(gen, seq+1, tg, at)
	return at
}

// The format: the counters exactly as tReport's, then t, k, max, generation and sequence.
func TestReportTFormat(t *testing.T) {
	withProf(t, 20, 10, false)
	d := &decoder{rep: lossReport{expected: 70000, lost: 300, late: 7, unrecovered: 40, lateData: 2}}
	plain := make([]byte, reportLen)
	d.encodeReport(plain)

	b := make([]byte, reportMax)
	seq0 := rtSend.seq.Load()
	n := buildReport(d, b, time.Now())
	if n != reportTLen || b[0] != tReportT || !bytes.Equal(b[1:7], plain[1:7]) {
		t.Fatalf("% x, want tReportT with counters % x", b[:n], plain[1:7])
	}
	if !isReport(b, n) || !isReport(plain, reportLen) || isReport(b, n-1) || isReport(plain, reportTLen) {
		t.Fatal("isReport: want both types, each only at its length")
	}
	m := readMeta(b)
	if m.t != 10 || m.k != 20 || m.max != 10 || m.gen != rtSend.gen || m.gen == 0 || m.seq != seq0+1 {
		t.Fatalf("metadata %+v, want t 10 k 20 max 10 gen %x seq %d", m, rtSend.gen, seq0+1)
	}
	if buildReport(d, b, time.Now()); readMeta(b).seq != seq0+2 {
		t.Fatal("sequence did not advance")
	}

	// The counters drive the sender's controller exactly as a tReport's.
	now := time.Unix(2e9, 0)
	a1, a2 := newAdapt(20, 0, 20, defaultTarget), newAdapt(20, 0, 20, defaultTarget)
	for i, l := range []int{0, 40, 90, 200} {
		e := 2000 * (i + 1)
		a1.report(reportOf(e, l, l/10), now)
		a2.report(metaReport(e, l, l/10, 3, 20, 20, 1, uint32(i+1)), now)
		now = now.Add(reportEvery)
		if a1.cur.Load() != a2.cur.Load() || a1.fb.Est != a2.fb.Est || a1.last.Load() != a2.last.Load() {
			t.Fatalf("report %d: tReportT moved the controller differently", i)
		}
	}

	// Traces record the same six counter bytes for both types.
	if tf.PutReport(tf.KReportRx, plain, 5) != tf.PutReport(tf.KReportRx, b, 5) {
		t.Fatal("trace record differs between tReport and tReportT")
	}
}

// The reported t is -status par_target: process-wide, the highest live target, max when reports
// are lost, the fixed m (including 0); -minpar and -shorteps don't change it.
func TestReportTTargetIsParTarget(t *testing.T) {
	reported := func(wall time.Time) int {
		b := make([]byte, reportMax)
		buildReport(&decoder{}, b, wall)
		return readMeta(b).t
	}
	check := func(what string, wall time.Time, want int) {
		t.Helper()
		got := reported(wall)
		pt, _, _ := parFields(t, wall)
		if got != want || int64(got) != pt {
			t.Errorf("%s: reported t %d, par_target %d, want %d", what, got, pt, want)
		}
	}

	withProf(t, 20, 0, false)
	check("fixed m = 0", time.Now(), 0)

	withProf(t, 20, 20, true)
	now := time.Unix(2e9, 0)
	check("no encode loop", now, 20)
	mk := func(cur int) *adapt {
		a := newAdapt(20, 0, 20, defaultTarget)
		a.last.Store(now.UnixNano())
		a.cur.Store(int32(cur))
		parSender(t, a)
		return a
	}
	a := mk(0)
	check("target 0 from startup", now, 0)
	a.cur.Store(7)
	check("nonzero", now, 7)
	a.cur.Store(0)
	check("back to 0", now, 0)
	check("reports lost", now.Add(reportsLost+time.Millisecond), 20)

	t.Cleanup(setConf(func(s *settings) { s.minPar = 5 }))
	a.setShortEps(0.001)
	check("-minpar and -shorteps", now, 0)

	// Two server sessions: the old one at max (its client re-dialled, no reports), the new at 0.
	old := newAdapt(20, 0, 20, defaultTarget)
	parSender(t, old)
	check("old session at max, new at 0", now, 20)
}

// The generation is the process's random value, or in TUN mode the transport's instance.
func TestReportTGeneration(t *testing.T) {
	defer func(a *tunTransport) { tunAuth = a }(tunAuth)
	tunAuth = nil
	if reportGen() != rtSend.gen || rtSend.gen == 0 {
		t.Fatalf("generation %x, want the nonzero process value %x", reportGen(), rtSend.gen)
	}
	tunAuth = &tunTransport{instance: 0x1234}
	if reportGen() != 0x1234 {
		t.Fatalf("TUN generation %x, want the instance", reportGen())
	}
}

// Values out of range are ignored and counted; in range is accepted.
func TestPeerTargetRange(t *testing.T) {
	freshPeer(t)
	now := time.Unix(2e9, 0)
	at := confirm(1, 1, 3, now)
	wantShown(t, "confirmed", 1, 2, 3, at)
	for i, c := range []struct{ tg, k, max int }{{3, 1, 20}, {21, 20, 20}, {0, 20, 236}, {0, 0, 0}} {
		rej := peerT.rejected.Load()
		b := metaReport(1, 0, 0, c.tg, c.k, c.max, 1, uint32(10+i))
		peerT.report(b, len(b), now.Add(time.Second))
		if peerT.rejected.Load() != rej+1 {
			t.Errorf("%+v not counted as rejected", c)
		}
		wantShown(t, "after out of range", 1, 2, 3, at)
	}
	b := metaReport(1, 0, 0, 0, 2, 253, 1, 20) // k + max = 255: the limit
	peerT.report(b, len(b), now.Add(2*time.Second))
	if m := shown(); m == nil || m.k != 2 || m.max != 253 || m.seq != 20 {
		t.Fatalf("k 2 max 253 not accepted: %+v", m)
	}
	// A k change within a generation (no receiver restart) is just the new value.
	b = metaReport(1, 0, 0, 4, 10, 10, 1, 21)
	peerT.report(b, len(b), now.Add(3*time.Second))
	if m := shown(); m == nil || m.k != 10 || m.t != 4 {
		t.Fatalf("k change not taken: %+v", m)
	}
}

// Within a generation only a higher sequence counts: a reordered report neither moves the target
// nor refreshes its age.
func TestPeerTargetReorder(t *testing.T) {
	freshPeer(t)
	t0 := time.Unix(2e9, 0)
	at := confirm(7, 5, 2, t0)
	recv(7, 9, 4, at.Add(reportEvery))
	at9 := at.Add(reportEvery)
	for _, seq := range []uint32{8, 9, 1} {
		recv(7, seq, 9, at9.Add(time.Second))
		wantShown(t, "reordered", 7, 9, 4, at9)
	}
	recv(7, 10, 5, at9.Add(2*time.Second))
	wantShown(t, "next in order", 7, 10, 5, at9.Add(2*time.Second))
}

// An unfamiliar generation hides the target for its whole pending window, also while the current
// generation's reports interleave; a second, higher report within 1 s confirms it and retires the
// previous one, whose delayed reports (even of low sequence) then change nothing.
func TestPeerTargetNewGeneration(t *testing.T) {
	freshPeer(t)
	t0 := time.Unix(2e9, 0)
	wantHidden(t, "nothing yet")
	recv(1, 1, 3, t0)
	wantHidden(t, "first report: a candidate")
	at := t0.Add(reportEvery)
	recv(1, 2, 3, at)
	wantShown(t, "confirmed", 1, 2, 3, at)

	// The sender restarts (same k): generation 2.
	t1 := at.Add(time.Second)
	recv(2, 1, 0, t1)
	wantHidden(t, "new generation pending")
	recv(1, 3, 3, t1.Add(10*time.Millisecond))
	wantHidden(t, "current interleaves while pending")
	if peerT.curSeq != 3 {
		t.Fatal("current generation's report not checked and advanced while pending")
	}
	recv(1, 3, 3, t1.Add(20*time.Millisecond)) // and still checked: a repeat is rejected
	t2 := t1.Add(900 * time.Millisecond)
	recv(2, 2, 0, t2)
	wantShown(t, "new generation confirmed", 2, 2, 0, t2)

	// Delayed reports of generation 1, high or low sequence: retired.
	for _, seq := range []uint32{4, 100, 1} {
		rej := peerT.rejected.Load()
		recv(1, seq, 9, t2.Add(time.Second))
		wantShown(t, "retired generation", 2, 2, 0, t2)
		if peerT.rejected.Load() != rej+1 {
			t.Fatal("retired report not counted as rejected")
		}
	}
	// A repeat of the candidate's sequence does not confirm it.
	freshPeer(t)
	recv(5, 3, 1, t0)
	recv(5, 3, 1, t0.Add(reportEvery))
	wantHidden(t, "same sequence twice")
}

// A candidate not confirmed within 1 s is dropped, not retired: the current target returns with
// its next report, and the same generation can become a candidate again and confirm.
func TestPeerTargetCandidateTimeout(t *testing.T) {
	freshPeer(t)
	t0 := time.Unix(2e9, 0)
	at := confirm(1, 1, 3, t0)
	recv(2, 1, 6, at.Add(reportEvery))
	wantHidden(t, "candidate")
	late := at.Add(reportEvery + candWindow + time.Millisecond)
	recv(2, 2, 6, late) // too late to confirm: a fresh candidate
	wantHidden(t, "late second report: candidate again")
	t2 := late.Add(candWindow + time.Millisecond)
	recv(1, 3, 3, t2)
	wantShown(t, "current back after the timeout", 1, 3, 3, t2)
	// Not retired: generation 2 can still become current.
	t3 := t2.Add(reportEvery)
	recv(2, 3, 6, t3)
	recv(2, 4, 6, t3.Add(reportEvery))
	wantShown(t, "dropped candidate later confirmed", 2, 4, 6, t3.Add(reportEvery))
}

// A newer unfamiliar generation replaces the pending candidate: the replaced one's second report
// can't confirm it (it only becomes the candidate again).
func TestPeerTargetCandidateReplaced(t *testing.T) {
	freshPeer(t)
	t0 := time.Unix(2e9, 0)
	recv(1, 1, 3, t0)
	recv(2, 1, 4, t0.Add(10*time.Millisecond))
	recv(1, 2, 3, t0.Add(20*time.Millisecond))
	wantHidden(t, "replaced candidate's second report")
	if peerT.cand != 1 || peerT.cur != 0 {
		t.Fatalf("candidate %d current %d, want 1 again and none", peerT.cand, peerT.cur)
	}
	recv(1, 3, 3, t0.Add(30*time.Millisecond))
	wantShown(t, "candidate again, confirmed", 1, 3, 3, t0.Add(30*time.Millisecond))
}

// The last 8 replaced generations are rejected outright; a ninth-oldest is only unfamiliar, and
// one report can't confirm it.
func TestPeerTargetRetiredSet(t *testing.T) {
	freshPeer(t)
	at := time.Unix(2e9, 0)
	for g := uint64(1); g <= 10; g++ {
		at = confirm(g, 1, 1, at.Add(time.Second))
	}
	// Current: 10. Retired: 2 … 9 (the last 8). 1 has fallen out.
	for g := uint64(2); g <= 9; g++ {
		recv(g, 50, 1, at.Add(time.Millisecond))
		wantShown(t, "retired", 10, 2, 1, at)
	}
	recv(1, 50, 1, at.Add(time.Millisecond))
	wantHidden(t, "ninth-oldest: an unfamiliar candidate")
	recv(10, 3, 1, at.Add(2*time.Millisecond))
	wantHidden(t, "current while the stray is pending")
	t2 := at.Add(2 * candWindow)
	recv(10, 4, 1, t2)
	wantShown(t, "stray timed out", 10, 4, 1, t2)
}

// TUN: only the transport's current remote instance counts; a new instance clears the target.
func TestPeerTargetTunInstance(t *testing.T) {
	freshPeer(t)
	t0 := time.Unix(2e9, 0)
	peerT.follow(0xA)
	recv(0xA, 1, 4, t0)
	wantShown(t, "TUN: no confirmation needed", 0xA, 1, 4, t0)
	recv(0xB, 1, 9, t0.Add(reportEvery))
	recv(0xB, 2, 9, t0.Add(2*reportEvery))
	wantShown(t, "other instance rejected", 0xA, 1, 4, t0)
	peerT.follow(0xB)
	wantHidden(t, "restart clears")
	recv(0xA, 2, 4, t0.Add(3*reportEvery))
	wantHidden(t, "old instance after restart")
	recv(0xB, 1, 9, t0.Add(4*reportEvery))
	wantShown(t, "new instance, from sequence 1", 0xB, 1, 9, t0.Add(4*reportEvery))
	recv(0xB, 1, 2, t0.Add(5*reportEvery))
	wantShown(t, "TUN repeat sequence", 0xB, 1, 9, t0.Add(4*reportEvery))
	peerT.follow(0xB)
	wantShown(t, "same instance again", 0xB, 1, 9, t0.Add(4*reportEvery))
}

// The six peer_* fields appear together, absent before the first accepted report and while a
// candidate is pending; peer_report_age_ns grows without reports.
func TestPeerTargetStatus(t *testing.T) {
	freshPeer(t)
	withProf(t, 20, 10, false)
	line := func(at time.Time) map[string]int64 {
		st := snapshotAt(monoNow(), at)
		st.time = at.UnixNano()
		return parseStatus(t, st.line())
	}
	t0 := time.Unix(2e9, 0)
	if _, ok := line(t0)["peer_par_target"]; ok {
		t.Fatal("peer_* before any report")
	}
	gen := uint64(0xfedcba9876543210)
	b := metaReport(1, 0, 0, 6, 16, 12, gen, 41)
	peerT.report(b, len(b), t0)
	b = metaReport(1, 0, 0, 7, 16, 12, gen, 42)
	peerT.report(b, len(b), t0.Add(reportEvery))
	m := line(t0.Add(reportEvery + 250*time.Millisecond))
	if m["peer_par_target"] != 7 || m["peer_par_k"] != 16 || m["peer_par_max"] != 12 || uint64(m["peer_gen"]) != gen ||
		m["peer_seq"] != 42 || m["peer_report_age_ns"] != int64(250*time.Millisecond) {
		t.Fatalf("peer fields %v", m)
	}
	if line(t0.Add(5 * time.Second))["peer_report_age_ns"] != int64(5*time.Second-reportEvery) {
		t.Fatal("age does not grow")
	}
	recv(3, 1, 1, t0.Add(6*time.Second))
	if _, ok := line(t0.Add(6 * time.Second))["peer_seq"]; ok {
		t.Fatal("peer_* while a candidate is pending")
	}
}

// Client (and -pipeline) receive path, with and without -k: both report types apply their
// counters; a tReportT's target is accepted. A receiver that doesn't know tReportT (an older
// build) gets it as a bad packet: the deploy order the README documents.
func TestReportTClientPath(t *testing.T) {
	defer func(o *obfs) { ob = o }(ob)
	from := &net.UDPAddr{IP: net.IPv4(192, 0, 2, 9), Port: 4000}
	for _, key := range []string{"", "secret"} {
		ob = nil
		if key != "" {
			ob = newObfs(key)
		}
		freshPeer(t)
		a := newAdapt(20, 0, 20, defaultTarget)
		x := &rxPath{d: newDecoder(&pool{}), a: a, rw: newWriter(sock{}, nil), rb: make([]byte, reportMax), ra: from, server: unmapped(from)}
		x.rw.bw = discard{}
		send := func(rep []byte, now time.Time) {
			buf := make([]byte, bufSize)
			n := copy(buf, rep)
			if ob != nil {
				n = len(ob.wrap(buf[:0], rep))
			}
			x.batch([]ipv4.Message{{N: n, Addr: from}}, [][]byte{buf}, now, 0, func([]byte) {}, func(int, bool) bool { return true })
		}
		t0 := time.Unix(2e9, 0)
		send(reportOf(100, 0, 0), t0)
		if a.last.Load() != t0.UnixNano() {
			t.Fatalf("k %q: tReport not applied", key)
		}
		send(metaReport(200, 0, 0, 5, 20, 20, 77, 1), t0.Add(reportEvery))
		send(metaReport(300, 0, 0, 5, 20, 20, 77, 2), t0.Add(2*reportEvery))
		if a.last.Load() != t0.Add(2*reportEvery).UnixNano() {
			t.Fatalf("k %q: tReportT counters not applied", key)
		}
		wantShown(t, "client path", 77, 2, 5, t0.Add(2*reportEvery))
		if x.d.bad != 0 {
			t.Fatalf("k %q: %d bad", key, x.d.bad)
		}
	}
	d := newDecoder(&pool{})
	rep := metaReport(1, 0, 0, 0, 20, 20, 1, 1)
	buf := make([]byte, bufSize)
	copy(buf, rep)
	d.packet(buf, len(rep), func([]byte) {})
	if d.bad != 1 {
		t.Fatal("an unknown report type is not counted bad by the decoder")
	}
}

// Server path: a session applies either report type's counters, refreshes its activity, and
// offers the target to the process-wide peer target.
func TestReportTServerPath(t *testing.T) {
	freshPeer(t)
	s := &session{a: newAdapt(20, 0, 20, defaultTarget), d: newDecoder(&pool{})}
	t0 := time.Unix(2e9, 0)
	for i, rep := range [][]byte{reportOf(10, 0, 0), metaReport(20, 0, 0, 2, 20, 20, 9, 1), metaReport(30, 0, 0, 2, 20, 20, 9, 2)} {
		now := t0.Add(time.Duration(i) * reportEvery)
		s.active.Store(0)
		s.takeReport(rep, len(rep), now, 0)
		if s.a.last.Load() != now.UnixNano() || s.active.Load() == 0 {
			t.Fatalf("report %d not applied", i)
		}
	}
	wantShown(t, "server path", 9, 2, 2, t0.Add(2*reportEvery))
}

// TUN path (client side of a TUN link, with and without -k): the hub's tReportT, sealed with its
// instance as the generation, is accepted with no confirmation; a remote restart (new instance)
// clears it and rejects the old instance's reports.
func TestReportTTunPath(t *testing.T) {
	defer func(a *tunTransport) { tunAuth = a }(tunAuth)
	for _, withK := range []bool{false, true} {
		freshPeer(t)
		p := newTunObfsPeers(t, tunGCM)
		p.handshake(t)
		if !withK {
			p.c.ob, p.s.ob = nil, nil
		}
		tunAuth = p.c
		if p.c.remoteInstance.Load() != p.s.instance {
			t.Fatal("client does not know the hub's instance")
		}
		a := newAdapt(20, 0, 20, defaultTarget)
		x := &rxPath{d: newDecoder(&pool{}), a: a, rw: newWriter(sock{}, nil), rb: make([]byte, reportMax)}
		x.rw.bw = discard{}
		send := func(rep []byte, now time.Time) {
			cap := &tunBatchCapture{limit: 1}
			w := &tunWireWriter{t: p.s, bw: cap, ob: p.s.ob}
			if n, err := w.WriteBatch([]ipv4.Message{{Buffers: [][]byte{rep}}}, 0); n != 1 || err != nil {
				t.Fatalf("hub send: %d, %v", n, err)
			}
			buf := make([]byte, bufSize)
			n := copy(buf, cap.packets[0])
			x.batch([]ipv4.Message{{N: n, Addr: p.sAddr}}, [][]byte{buf}, now, 0, func([]byte) {}, func(int, bool) bool { return true })
		}
		t0 := p.now
		send(metaReport(100, 0, 0, 3, 20, 20, p.s.instance, 1), t0)
		if a.last.Load() != t0.UnixNano() {
			t.Fatalf("-k %v: counters not applied", withK)
		}
		wantShown(t, "TUN path", p.s.instance, 1, 3, t0)
		send(metaReport(200, 0, 0, 4, 20, 20, p.s.instance^1, 2), t0.Add(reportEvery))
		wantShown(t, "other generation on TUN", p.s.instance, 1, 3, t0)

		// The hub restarts: the transport reports a new remote instance.
		p.c.remoteInstance.Store(p.s.instance ^ 0xFF)
		send(metaReport(300, 0, 0, 5, 20, 20, p.s.instance, 3), t0.Add(2*reportEvery))
		wantHidden(t, "after a remote restart")
	}
}

// -status-optional: a failing first write is logged and forwarding goes on; the writer recovers
// once writes succeed. Without it, the failure is an error (fatal in main), as before.
func TestStatusOptional(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "missing")
	path := filepath.Join(dir, "status")
	if err := statusStart(path, false, nil); err == nil {
		t.Fatal("first write failed without -status-optional: no error")
	}
	stop := make(chan struct{})
	defer close(stop)
	if err := statusStart(path, true, stop); err != nil {
		t.Fatalf("-status-optional: %v", err)
	}
	if err := os.Mkdir(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	for deadline := time.Now().Add(2 * time.Second); ; time.Sleep(10 * time.Millisecond) {
		if b, err := os.ReadFile(path); err == nil {
			parseStatus(t, b)
			return
		}
		if time.Now().After(deadline) {
			t.Fatal("no status line after the directory appeared")
		}
	}
}

// The client sends its report back as a tReportT, and a class report before it only once it knows
// the peer's k, for as long as that holds.
func TestReportTClientSends(t *testing.T) {
	freshPeer(t)
	withProf(t, 20, 10, false)
	from := &net.UDPAddr{IP: net.IPv4(192, 0, 2, 9), Port: 4000}
	x := &rxPath{d: newDecoder(&pool{}), rw: newWriter(sock{}, nil), rb: make([]byte, reportMax), cb: make([]byte, reportCLen), ra: from, server: unmapped(from)}
	x.rw.bw = discard{}
	seq := uint32(0)
	step := func(what string, want int, report []byte) {
		t.Helper()
		x.lastRep = time.Time{}
		buf := make([]byte, bufSize)
		now := time.Now()
		if report != nil {
			n := copy(buf, report)
			x.batch([]ipv4.Message{{N: n, Addr: from}}, [][]byte{buf}, now, 0, func([]byte) {}, func(int, bool) bool { return true })
		}
		seq++
		n := copy(buf, pipeWire(int(seq), -1)[0])
		x.batch([]ipv4.Message{{N: n, Addr: from}}, [][]byte{buf}, now, 0, func([]byte) {}, func(int, bool) bool { return true })
		if x.rw.n != want {
			t.Fatalf("%s: %d packets queued, want %d", what, x.rw.n, want)
		}
		if rep := x.rw.msgs[want-1].Buffers[0]; len(rep) != reportTLen || rep[0] != tReportT || readMeta(rep).t != 10 {
			t.Fatalf("%s: sent % x", what, rep)
		}
		if want == 2 {
			if c := x.rw.msgs[0].Buffers[0]; !isClassReport(c, len(c)) || readClassReport(c).K != 16 {
				t.Fatalf("%s: class report % x", what, c)
			}
		}
		x.rw.flush()
	}
	step("nothing known", 1, nil)
	step("a 7-byte report", 1, reportOf(1, 0, 0))
	step("a candidate", 1, metaReport(1, 0, 0, 3, 16, 8, 5, 1))
	step("confirmed", 2, metaReport(1, 0, 0, 3, 16, 8, 5, 2))
	step("still", 2, nil)
	x.d.peer.at -= int64(peerFor) + int64(time.Second)
	step("too old", 1, nil)
	step("again", 2, metaReport(1, 0, 0, 3, 16, 8, 5, 3))
}

// A receiver takes both report types whatever its data MTU: with -maxpkt 1 (an inner limit of
// 11 bytes), plain and with -k, a 7- and a 22-byte report arrive whole; data and parity keep
// their limit (counted oversize).
func TestReportSmallMaxpkt(t *testing.T) {
	defer func(o *obfs, mp int) { ob = o; setMaxPayload(mp) }(ob, maxPayload)
	setMaxPayload(1)
	if bufSize < reportTLen+obfsOvh+1 {
		t.Fatalf("bufSize %d: a wrapped tReportT doesn't fit", bufSize)
	}
	from := &net.UDPAddr{IP: net.IPv4(192, 0, 2, 9), Port: 4000}
	for _, key := range []string{"", "secret"} {
		ob = nil
		if key != "" {
			ob = newObfs(key)
		}
		freshPeer(t)
		a := newAdapt(20, 0, 20, defaultTarget)
		x := &rxPath{d: newDecoder(&pool{}), a: a, rw: newWriter(sock{}, nil), rb: make([]byte, reportMax), ra: from, server: unmapped(from)}
		x.rw.bw = discard{}
		wire := func(p []byte) ([]byte, int) {
			buf := make([]byte, bufSize)
			if ob != nil {
				return buf, len(ob.wrap(buf[:0], p))
			}
			return buf, copy(buf, p)
		}
		send := func(p []byte, now time.Time) {
			buf, n := wire(p)
			x.batch([]ipv4.Message{{N: n, Addr: from}}, [][]byte{buf}, now, 0, func([]byte) {}, func(int, bool) bool { return true })
		}
		t0 := time.Unix(2e9, 0)
		send(reportOf(10, 0, 0), t0)
		send(metaReport(20, 0, 0, 1, 20, 20, 5, 1), t0.Add(reportEvery))
		send(metaReport(30, 0, 0, 1, 20, 20, 5, 2), t0.Add(2*reportEvery))
		if a.last.Load() != t0.Add(2*reportEvery).UnixNano() {
			t.Fatalf("k %q: reports not applied at -maxpkt 1", key)
		}
		wantShown(t, "-maxpkt 1", 5, 2, 1, t0.Add(2*reportEvery))

		// A data packet over maxInner (and the report's length) is still refused by unwire.
		for _, n := range []int{maxInner + 1, reportTLen} {
			d := make([]byte, n)
			d[0] = tData
			over := ctr.oversize.Load()
			buf, wn := wire(d)
			if got := unwire(buf, wn); got != -1 || ctr.oversize.Load() != over+1 {
				t.Fatalf("k %q: %d-byte data packet: unwire %d, oversize +%d", key, n, got, ctr.oversize.Load()-over)
			}
		}
	}
}

// A zero generation or sequence is invalid: rejected and counted, the tracker untouched; the
// report's counters still apply.
func TestPeerTargetZeroIdentity(t *testing.T) {
	freshPeer(t)
	t0 := time.Unix(2e9, 0)
	at := confirm(4, 1, 3, t0)
	for _, c := range []struct {
		gen uint64
		seq uint32
	}{{0, 9}, {4, 0}, {0, 0}, {6, 0}} {
		rej := peerT.rejected.Load()
		recv(c.gen, c.seq, 7, at.Add(time.Second))
		if peerT.rejected.Load() != rej+1 || peerT.cand != 0 || peerT.cur != 4 || peerT.curSeq != 2 {
			t.Fatalf("gen %d seq %d: rejected +%d, cand %d cur %d seq %d", c.gen, c.seq, peerT.rejected.Load()-rej, peerT.cand, peerT.cur, peerT.curSeq)
		}
		wantShown(t, "invalid identity", 4, 2, 3, at)
	}
	freshPeer(t)
	peerT.follow(0xA)
	recv(0xA, 0, 1, t0)
	wantHidden(t, "TUN sequence 0")
	s := &session{a: newAdapt(20, 0, 20, defaultTarget), d: newDecoder(&pool{})}
	b := metaReport(10, 0, 0, 1, 20, 20, 0, 0)
	s.takeReport(b, len(b), t0, 0)
	if s.a.last.Load() != t0.UnixNano() {
		t.Fatal("counters of a report with invalid identity not applied")
	}
}

// The client samples the target when it builds the report, not at the batch's read time: a
// controller whose reports expired in between reports max.
func TestReportTSampledAtBuild(t *testing.T) {
	withProf(t, 20, 20, true)
	a := newAdapt(20, 0, 20, defaultTarget)
	a.cur.Store(3)
	last := time.Now().Add(-reportsLost - time.Second)
	a.last.Store(last.UnixNano())
	parSender(t, a)
	from := &net.UDPAddr{IP: net.IPv4(192, 0, 2, 9), Port: 4000}
	x := &rxPath{d: newDecoder(&pool{}), rw: newWriter(sock{}, nil), rb: make([]byte, reportMax), ra: from, server: unmapped(from)}
	x.rw.bw = discard{}
	buf := make([]byte, bufSize)
	n := copy(buf, pipeWire(1, -1)[0])
	read := last.Add(time.Millisecond) // the batch's time: the controller's target was still 3
	x.batch([]ipv4.Message{{N: n, Addr: from}}, [][]byte{buf}, read, 0, func([]byte) {}, func(int, bool) bool { return true })
	if x.rw.n != 1 {
		t.Fatalf("%d reports", x.rw.n)
	}
	if got := readMeta(x.rw.msgs[0].Buffers[0]).t; got != 20 {
		t.Fatalf("reported t %d, want max (sampled at build time)", got)
	}
}
