package main

import (
	"math"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/net/ipv4"

	"github.com/sharneng/fecfwd/internal/pace"
)

var statusKeys = []string{"start", "seq", "time", "data_pkts", "data_bytes", "wire_pkts", "wire_bytes", "eps_wire_bytes",
	"parity_pkts", "m_sum", "escapes", "excess_bytes", "sessions", "pace_queue_bytes", "pace_queue_age_ns",
	"par_target", "par_k", "par_max"}

// peerKeys follow statusKeys when a peer target report has been accepted (issue #62).
var peerKeys = []string{"peer_par_target", "peer_par_k", "peer_par_max", "peer_gen", "peer_seq", "peer_report_age_ns"}

// parseStatus reads a status file's content: every key, once, as an integer, and one line.
func parseStatus(t *testing.T, b []byte) map[string]int64 {
	t.Helper()
	s := string(b)
	if !strings.HasSuffix(s, "\n") || strings.Count(s, "\n") != 1 {
		t.Fatalf("not one whole line: %q", s)
	}
	f := strings.Fields(s)
	keys := statusKeys
	if len(f) == len(statusKeys)+len(peerKeys) { // issue #62: all six peer_* fields, or none
		keys = append(slices.Clone(statusKeys), peerKeys...)
	}
	if len(f) != len(keys) {
		t.Fatalf("%d fields, want %d: %q", len(f), len(keys), s)
	}
	m := map[string]int64{}
	for i, kv := range f {
		k, v, ok := strings.Cut(kv, "=")
		if !ok || k != keys[i] {
			t.Fatalf("field %d %q, want key %s", i, kv, keys[i])
		}
		if k == "peer_gen" {
			g, err := strconv.ParseUint(v, 16, 64)
			if err != nil || len(v) != 16 {
				t.Fatalf("%s: want 16 hex digits (%v)", kv, err)
			}
			m[k] = int64(g)
			continue
		}
		n, err := strconv.ParseInt(v, 10, 64)
		if err != nil {
			t.Fatalf("%s: %v", kv, err)
		}
		m[k] = n
	}
	return m
}

// A reader polling FILE while it is rewritten always sees one whole line, never a part, and
// no temp files are left behind.
func TestStatusFileWholeLines(t *testing.T) {
	path := filepath.Join(t.TempDir(), "status")
	w := newStatusWriter(path, time.Now())
	if err := w.write(status{}, time.Now()); err != nil {
		t.Fatal(err)
	}
	var stop atomic.Bool
	var reads, lastSeq int64
	done := make(chan struct{})
	go func() {
		defer close(done)
		for !stop.Load() {
			b, err := os.ReadFile(path)
			if err != nil {
				t.Errorf("read: %v", err)
				return
			}
			m := parseStatus(t, b)
			if m["seq"] < lastSeq {
				t.Errorf("seq went back: %d after %d", m["seq"], lastSeq)
			}
			lastSeq = m["seq"]
			reads++
		}
	}()
	for i := 0; i < 2000; i++ {
		st := status{dataPkts: uint64(i), dataBytes: uint64(i) * 1_000_000_007, queueAge: int64(i % 7)}
		if err := w.write(st, time.Now()); err != nil {
			t.Fatal(err)
		}
	}
	stop.Store(true)
	<-done
	if reads == 0 {
		t.Fatal("reader read nothing")
	}
	b, _ := os.ReadFile(path)
	if m := parseStatus(t, b); m["seq"] != 2001 || m["data_pkts"] != 1999 {
		t.Errorf("last line %v", m)
	}
	ents, _ := os.ReadDir(filepath.Dir(path))
	if len(ents) != 1 {
		t.Errorf("left in the directory: %v", ents)
	}
}

// A restarted process writes a new start and counts seq from 1 again; within a process seq
// increments on every write and time is the wall clock of the write.
func TestStatusSeqAndStartAcrossRestart(t *testing.T) {
	path := filepath.Join(t.TempDir(), "status")
	t1 := time.Unix(1_700_000_000, 5)
	a := newStatusWriter(path, t1)
	read := func() map[string]int64 {
		b, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		return parseStatus(t, b)
	}
	for i := int64(1); i <= 3; i++ {
		now := t1.Add(time.Duration(i) * statusEvery)
		a.write(status{dataPkts: 100}, now)
		if m := read(); m["start"] != t1.UnixNano() || m["seq"] != i || m["time"] != now.UnixNano() {
			t.Fatalf("write %d: %v", i, m)
		}
	}
	t2 := t1.Add(time.Minute)
	b := newStatusWriter(path, t2)
	b.write(status{dataPkts: 5}, t2)
	if m := read(); m["start"] != t2.UnixNano() || m["seq"] != 1 || m["data_pkts"] != 5 {
		t.Fatalf("after restart: %v", m)
	}
	// An unwritable directory: the error is returned (logged once), and the next good write works.
	bad := newStatusWriter(filepath.Join(t.TempDir(), "missing", "status"), t1)
	if bad.write(status{}, t1) == nil || bad.write(status{}, t1) == nil || !bad.failing {
		t.Fatal("write into a missing directory succeeded")
	}
}

// Counters are process-wide: a reaped session's packets stay counted, and the next session adds
// to them. The sessions gauge follows the live encode loops.
func TestStatusCountersAcrossSessionChurn(t *testing.T) {
	wg, pubc, client := udp(t), udp(t), udp(t)
	pub := newSock(pubc)
	peer := client.LocalAddr().(*net.UDPAddr)
	var mu sync.Mutex
	sessions := newSessionTable(1, 1, defaultSessionRate, defaultSessionBurst)
	open := func() *session {
		c, err := net.DialUDP("udp4", nil, wg.LocalAddr().(*net.UDPAddr))
		if err != nil {
			t.Fatal(err)
		}
		s := newSession(c, pub, &pool{}, peer, fixedGen(2, 1, 1)) // fixed 2:1
		mu.Lock()
		sessions.collectClosed()
		sessions.add(netip.MustParseAddrPort("192.0.2.1:1000"), s)
		mu.Unlock()
		return s
	}
	reapAll := func(s *session) {
		reapIdle(&mu, sessions, unixNow()+1<<40)
		<-s.done
	}
	send := func(s *session, n int) {
		for i := 0; i < n; i++ {
			if _, err := wg.WriteTo(make([]byte, 10), s.local.c.LocalAddr()); err != nil {
				t.Fatal(err)
			}
		}
	}
	waitFor := func(what string, cond func(status) bool) status {
		t.Helper()
		for deadline := time.Now().Add(2 * time.Second); ; {
			st := snapshot(monoNow())
			if cond(st) {
				return st
			}
			if time.Now().After(deadline) {
				t.Fatalf("%s: %+v", what, st)
			}
			time.Sleep(time.Millisecond)
		}
	}
	base := snapshot(monoNow())
	// Per full 2:1 block of two 10-byte packets: data 2 × (8+10+28), parity 8+12+28.
	const block = 2*(hdrLen+10+pace.IPUDP) + hdrLen + 12 + pace.IPUDP

	s1 := open()
	send(s1, 4)
	// Read from WireGuard but not encoded: an empty datagram, and one over mtu (counted as
	// read, at most the read buffer).
	for _, n := range []int{0, maxPayload + 100} {
		if _, err := wg.WriteTo(make([]byte, n), s1.local.c.LocalAddr()); err != nil {
			t.Fatal(err)
		}
	}
	over := uint64(min(maxPayload+100, bufSize-hdrLen))
	st := waitFor("first session's packets", func(st status) bool {
		return st.wirePkts-base.wirePkts == 6 && st.dataPkts-base.dataPkts == 6
	})
	if st.sessions != base.sessions+1 || st.dataBytes-base.dataBytes != 40+over ||
		st.parityPkts-base.parityPkts != 2 || st.mSum-base.mSum != 4 || st.wireBytes-base.wireBytes != 2*block {
		t.Fatalf("first session: %+v, base %+v", st, base)
	}
	reapAll(s1)
	after := waitFor("reaped", func(st status) bool { return st.sessions == base.sessions })
	if after.dataPkts != st.dataPkts || after.wireBytes != st.wireBytes || after.mSum != st.mSum {
		t.Fatalf("reaping changed the counters: %+v, was %+v", after, st)
	}

	s2 := open()
	defer reapAll(s2)
	send(s2, 2)
	st2 := waitFor("second session's packets", func(st status) bool { return st.wirePkts-after.wirePkts == 3 })
	if st2.sessions != base.sessions+1 || st2.dataPkts-base.dataPkts != 8 || st2.wireBytes-base.wireBytes != 3*block {
		t.Fatalf("second session: %+v, base %+v", st2, base)
	}
}

// With pace, the gauges give the queued bytes and the oldest queued packet's age, across
// encode loops, and fall to zero when the queues drain.
func TestStatusPaceGauges(t *testing.T) {
	t.Cleanup(setConf(func(s *settings) {
		s.pace = &pace.Config{Rate: 1e6, Burst: 2000, MaxAge: int64(time.Second), MaxBytes: 1 << 20}
	}))
	var now int64 = 1_000
	mk := func() *sender {
		w := newWriter(sock{}, nil)
		w.bw = &fakeSend{}
		s := newSender(w, &pool{})
		s.now = func() int64 { return now }
		register(s)
		t.Cleanup(func() { unregister(s) })
		return s
	}
	a, b := mk(), mk()
	base := snapshot(now)
	pkt := make([]byte, 1000)
	for i := 0; i < 4; i++ {
		a.push(pkt, nil)
	}
	now += 5_000_000
	b.push(pkt, nil)
	a.send()
	b.send()
	now += 1_000_000
	st := snapshot(now)
	charge := int64(pace.Charge(1000, 0))
	// a sent its burst credit's worth and keeps the rest, queued at 1000; b sent its one.
	q := int64(a.pc.Bytes() + b.pc.Bytes())
	if q == 0 || q != st.queueBytes || st.queueAge != now-1000 || st.sessions != base.sessions {
		t.Fatalf("gauges %+v, want %d bytes, age %d", st, q, now-1000)
	}
	if st.wirePkts-base.wirePkts != 5 || st.wireBytes-base.wireBytes != uint64(5*charge) {
		t.Fatalf("wire %+v, base %+v", st, base)
	}
	now += int64(time.Second)
	a.send()
	b.send()
	if st := snapshot(now); st.queueBytes != 0 || st.queueAge != 0 {
		t.Fatalf("after draining: %+v", st)
	}
}

// blockSend is a batchWriter whose first call blocks until release is closed.
type blockSend struct {
	entered, release chan struct{}
	once             sync.Once
	first            int // messages in the first (blocked) call
}

func newBlockSend() *blockSend {
	return &blockSend{entered: make(chan struct{}), release: make(chan struct{})}
}

func (b *blockSend) WriteBatch(ms []ipv4.Message, _ int) (int, error) {
	b.once.Do(func() {
		b.first = len(ms)
		close(b.entered)
		<-b.release
	})
	return len(ms), nil
}

// Without pace, packets pushed are counted before a send call can block, including the
// writer's implicit flush when its buffer fills mid-batch.
func TestStatusWireCountedBeforeBlockedSend(t *testing.T) {
	t.Cleanup(setConf(func(s *settings) { s.pace = nil }))
	w := newWriter(sock{}, nil)
	bs := newBlockSend()
	w.bw = bs
	s := newSender(w, &pool{})
	base := snapshot(monoNow())
	pkt := make([]byte, 100)
	n := len(w.msgs) // the next push flushes a full buffer of n; it waits outside the writer
	done := make(chan struct{})
	go func() {
		defer close(done)
		for i := 0; i < n+11; i++ {
			s.push(pkt, nil)
		}
		s.send()
	}()
	<-bs.entered
	if bs.first != n {
		t.Fatalf("blocked batch of %d, want %d", bs.first, n)
	}
	charge := uint64(pace.Charge(100, 0))
	if st := snapshot(monoNow()); st.wirePkts-base.wirePkts != uint64(n) || st.wireBytes-base.wireBytes != uint64(n)*charge {
		t.Errorf("during a blocked implicit flush: %d pkts %d bytes, want %d and %d",
			st.wirePkts-base.wirePkts, st.wireBytes-base.wireBytes, n, uint64(n)*charge)
	}
	close(bs.release)
	<-done
	if st := snapshot(monoNow()); st.wirePkts-base.wirePkts != uint64(n+11) {
		t.Errorf("after: %d pkts, want %d", st.wirePkts-base.wirePkts, n+11)
	}
}

// With pace, the queue left after a release is published before the released packets go to
// the writer, so a blocked first send shows the backlog and its age.
func TestStatusQueueBeforeBlockedSend(t *testing.T) {
	t.Cleanup(setConf(func(s *settings) {
		s.pace = &pace.Config{Rate: 1e6, Burst: 2000, MaxAge: int64(time.Second), MaxBytes: 1 << 20}
	}))
	var now atomic.Int64
	now.Store(1_000)
	w := newWriter(sock{}, nil)
	bs := newBlockSend()
	w.bw = bs
	s := newSender(w, &pool{})
	s.now = now.Load
	register(s)
	defer unregister(s)
	pkt := make([]byte, 1000)
	charge := pace.Charge(1000, 0)
	// The same pacer, replayed, says how many are released at once.
	ref := pace.New(*conf.pace)
	for i := 0; i < 4; i++ {
		s.push(pkt, nil)
		ref.Push(charge, 1_000)
	}
	k := ref.Release(1_000)
	if k == 0 || k == 4 {
		t.Fatalf("released %d of 4: want a backlog", k)
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		s.send()
	}()
	<-bs.entered
	now.Store(201_000_000)
	st := snapshot(now.Load())
	if st.queueBytes != int64((4-k)*charge) || st.queueAge != 201_000_000-1_000 {
		t.Errorf("during a blocked send: %d bytes, age %d; want %d bytes, age %d",
			st.queueBytes, st.queueAge, (4-k)*charge, 201_000_000-1_000)
	}
	close(bs.release)
	<-done
}

// The queue gauges come from one sample: a reader never pairs an empty queue with an age, or
// a backlog with no age, while a sender fills and drains its queue.
func TestStatusQueueGaugesCoherent(t *testing.T) {
	t.Cleanup(setConf(func(s *settings) {
		s.pace = &pace.Config{Rate: 1e9, Burst: 2000, MaxAge: int64(time.Second), MaxBytes: 1 << 20}
	}))
	var now atomic.Int64
	now.Store(1)
	w := newWriter(sock{}, nil)
	w.bw = &fakeSend{}
	s := newSender(w, &pool{})
	s.now = func() int64 { return now.Add(1) }
	register(s)
	defer unregister(s)
	var stop atomic.Bool
	done := make(chan struct{})
	go func() {
		defer close(done)
		pkt := make([]byte, 1000)
		for !stop.Load() {
			for i := 0; i < 5; i++ {
				s.push(pkt, nil)
			}
			s.send()
			for s.pc.Len() > 0 { // the credit covers about two packets per send
				now.Add(1 << 20)
				s.send()
			}
		}
	}()
	// Both states must be seen: with one only, there is nothing to mix up.
	var empty, backlog int
	deadline := time.Now().Add(20 * time.Second)
	for i := 0; i < 20000 || empty == 0 || backlog == 0; i++ {
		if time.Now().After(deadline) {
			stop.Store(true)
			<-done
			t.Fatalf("after %d samples: %d with an empty queue, %d with a backlog; want both", i, empty, backlog)
		}
		// The latest time there is, not the fake clock plus a margin: the sender can move that
		// clock past any margin while this goroutine waits for a CPU, and a packet from later
		// than the reader's time has age 0.
		st := snapshot(math.MaxInt64)
		if (st.queueBytes == 0) != (st.queueAge == 0) {
			stop.Store(true)
			<-done
			t.Fatalf("incoherent gauges: %d bytes, age %d", st.queueBytes, st.queueAge)
		}
		if st.queueBytes == 0 {
			empty++
		} else {
			backlog++
		}
	}
	stop.Store(true)
	<-done
}
