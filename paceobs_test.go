package main

import (
	"math"
	"math/rand/v2"
	"net"
	"slices"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/sharneng/fecfwd/internal/pace"
	"github.com/sharneng/fecfwd/internal/pacelat"
	tf "github.com/sharneng/fecfwd/internal/tracefmt"
	"github.com/sharneng/fecfwd/internal/tracejoin"
)

// Every errno class fits KSettle's high nibble.
func TestErrClassNibble(t *testing.T) {
	for _, c := range []byte{tf.ErrNone, tf.ErrConnRefused, tf.ErrUnreachable, tf.ErrNoBufs, tf.ErrPerm, tf.ErrOther} {
		if c > 15 {
			t.Fatalf("errno class %d does not fit 4 bits", c)
		}
	}
}

type callRec struct {
	start, end int64
	n          int
	flags      byte
}

// One KSettle per send call, mixed outcomes included (design v3.1): what each call settles,
// how, and that every packet's settling call start (C) is the start of the call that sent it, or
// gave up on it, also after a retry.
func TestPaceObsSettleOutcomes(t *testing.T) {
	enobufs := &syscallErr{syscall.ENOBUFS}
	refused := &syscallErr{syscall.ECONNREFUSED}
	E, R, P, A := byte(tf.SettleError), byte(tf.SettleRetry), byte(tf.SettlePartial), byte(tf.SettleAbandoned)
	nb, cr := byte(tf.ErrNoBufs)<<4, byte(tf.ErrConnRefused)<<4
	for _, tc := range []struct {
		name  string
		errq  bool
		res   []sendRes
		calls []callRec // n, flags
		sent  string
	}{
		{"k>0 with error, then abandon", false, []sendRes{{2, enobufs}},
			[]callRec{{n: 3, flags: E | A | nb}, {n: 2}}, "abde"},
		{"k>0 with error, retry, success", true, []sendRes{{2, refused}},
			[]callRec{{n: 2, flags: E | R | cr}, {n: 3}}, "abcde"},
		{"k=0 with error, retry, success", true, []sendRes{{0, refused}},
			[]callRec{{n: 0, flags: E | R | cr}, {n: 5}}, "abcde"},
		{"partial without error", false, []sendRes{{2, nil}},
			[]callRec{{n: 2, flags: P}, {n: 3}}, "abcde"},
		{"retry fails again: abandoned", true, []sendRes{{0, refused}, {0, refused}},
			[]callRec{{n: 0, flags: E | R | cr}, {n: 1, flags: E | A | cr}, {n: 4}}, "bcde"},
	} {
		var clk int64 = 1000
		f := &fakeSend{res: tc.res}
		cs := &clockSend{f: f, clk: &clk, cost: 7}
		w := newWriter(sock{errq: tc.errq}, nil)
		w.bw, w.mmsg = cs, true
		w.enq, w.clock = make([]int64, len(w.msgs)), func() int64 { return clk }
		var waits []int64
		w.waited = func(ns int64) { waits = append(waits, ns) }
		var got []callRec
		w.called = func(s, e int64, n int, fl byte) { got = append(got, callRec{s, e, n, fl}) }
		for _, c := range "abcde" {
			w.addAt([]byte{byte(c)}, nil, 0)
		}
		w.flush()
		if string(f.sent) != tc.sent {
			t.Errorf("%s: sent %q, want %q", tc.name, f.sent, tc.sent)
		}
		if len(got) != len(tc.calls) {
			t.Fatalf("%s: %d calls recorded, want %d: %+v", tc.name, len(got), len(tc.calls), got)
		}
		total := 0
		var cs2 []int64 // C per packet, decoded from the calls as pacelat does
		for i, g := range got {
			if g.n != tc.calls[i].n || g.flags != tc.calls[i].flags {
				t.Errorf("%s: call %d settles %d flags %#x, want %d %#x", tc.name, i, g.n, g.flags, tc.calls[i].n, tc.calls[i].flags)
			}
			if g.end-g.start != 7 {
				t.Errorf("%s: call %d took %d", tc.name, i, g.end-g.start)
			}
			total += g.n
			for j := 0; j < g.n; j++ {
				cs2 = append(cs2, g.start)
			}
		}
		if total != 5 {
			t.Fatalf("%s: settled %d of 5", tc.name, total)
		}
		// waited got each packet's wait (C - 0) in settle order: the same C.
		if len(waits) != 5 {
			t.Fatalf("%s: %d waits", tc.name, len(waits))
		}
		for i := range waits {
			if waits[i] != cs2[i] {
				t.Errorf("%s: packet %d settled at %d, decoded %d", tc.name, i, waits[i], cs2[i])
			}
		}
	}
}

// withPaceObs turns on pace with -debug pace-obs and a tracer for a test.
func withPaceObs(t *testing.T, cfg pace.Config) *tracer {
	t.Helper()
	ot, restore := trc, setConf(func(s *settings) { s.pace, s.paceObs = &cfg, true })
	tr := startTracer(t, 64)
	trc = tr
	t.Cleanup(func() { trc = ot; restore(); resetSctr() })
	return tr
}

// loopSim drives a real sender, writer and observer the way encodeLoop does, on a fake clock:
// it waits for the next arrival or the pacer's deadline, oversleeping by stall(), then pushes
// what arrived and sends. Marks a stats line every markEvery wakes.
type loopSim struct {
	s   *sender
	p   *pool
	clk *int64
	cs  *clockSend
}

func newLoopSim(t *testing.T, tx *stream, clk *int64, cost int64, cfg pace.Config) *loopSim {
	cs := &clockSend{f: &fakeSend{}, clk: clk, cost: cost}
	w := newWriter(sock{}, nil)
	w.bw, w.mmsg = cs, true
	w.trace(tx)
	p := &pool{}
	s := newSender(w, p)
	s.now = func() int64 { return *clk }
	if s.obs == nil || s.obs.tx == nil {
		t.Fatal("no observer on the stream")
	}
	return &loopSim{s: s, p: p, clk: clk, cs: cs}
}

func (l *loopSim) run(arr []int64, size []int, stall func() int64, markEvery int) {
	s, o := l.s, l.s.obs
	to := &net.UDPAddr{}
	o.hold()
	i, wakes := 0, 0
	for i < len(arr) || s.pc.Len() > 0 {
		var dl time.Time
		byPacer := false
		nt := int64(math.MaxInt64)
		if i < len(arr) {
			nt = arr[i]
		}
		if at, ok := s.next(); ok {
			dl, byPacer = at, true
			if d := int64(at.Sub(monoStart)); d < nt {
				nt = d
			}
		}
		if markEvery > 0 && wakes%markEvery == 0 {
			paceMarkReq.Add(1)
		}
		wakes++
		o.wait(dl)
		how := uint32(tf.ReadData)
		if byPacer && (i >= len(arr) || int64(dl.Sub(monoStart)) < arr[i]) {
			how = tf.ReadDeadline
		}
		*l.clk = max(nt, *l.clk) + stall()
		o.read(how)
		for i < len(arr) && arr[i] <= *l.clk {
			b := l.p.get()
			b[0] = tData
			s.push(b[:size[i]], to)
			l.p.put(b)
			i++
		}
		s.send()
	}
	o.wait(time.Time{})
}

func paceSets(t *testing.T, dir string) []*tracejoin.Set {
	t.Helper()
	sets, err := tracejoin.Load(files(t, dir))
	if err != nil {
		t.Fatal(err)
	}
	var out []*tracejoin.Set
	for _, s := range sets {
		if s.Kind() == "tx" {
			out = append(out, s)
		}
	}
	return out
}

func arrivals(seed uint64, n int) ([]int64, []int) {
	rng := rand.New(rand.NewPCG(seed, 7))
	var arr []int64
	var size []int
	tm := int64(0)
	for len(arr) < n {
		tm += rng.Int64N(3e6)
		c := rng.IntN(64) + 1
		if rng.IntN(40) == 0 {
			c = 400 // over pace's queue limit now and then: size escapes
		}
		for j := c; j > 0; j-- {
			arr = append(arr, tm)
			size = append(size, 40+rng.IntN(1361))
		}
	}
	return arr, size
}

// The oracle through the whole path (design v2 §D.1): a loop that wakes exactly when the pacer
// says, with instant send calls, is ideal service. Recorded through the trace and replayed by
// fectrace pacelat, every packet's actual release equals its ideal one (L = 0, exact ns), the
// verified late count equals the online counter, and every stats interval compares equal.
func TestPaceObsOracleThroughTrace(t *testing.T) {
	cfg := pace.Config{Rate: 20e6 / 8, Burst: 16 << 10, MaxAge: 8e6, MaxBytes: 300 << 10}
	tr := withPaceObs(t, cfg)
	resetSctr()
	tx := tr.newStream("server", "tx", "l", "r", 1)
	tx.event(tf.EvOpen, 1, 0)
	clk := int64(tr.t0.Sub(monoStart)) + int64(10*time.Second) // trace clock 10 s
	base := clk
	l := newLoopSim(t, tx, &clk, 0, cfg)
	register(l.s)
	arr, size := arrivals(1, 5000)
	for i := range arr {
		arr[i] += base
	}
	l.run(arr, size, func() int64 { return 0 }, 50)
	unregister(l.s)
	tx.close()
	tr.stop()

	sets := paceSets(t, tr.dir)
	if len(sets) != 1 || sets[0].Header.Version != tf.VersionPace || !sets[0].Header.PaceObs {
		t.Fatalf("sets %d, header %+v", len(sets), sets[0].Header)
	}
	o, err := pacelat.Collect(sets[0])
	if err != nil {
		t.Fatal(err)
	}
	rp := o.Analyze()
	if !o.Clean || rp.Classified != len(arr) || o.Settled != uint64(len(arr)) {
		t.Fatalf("clean %v (%s), classified %d settled %d of %d", o.Clean, o.Cut, rp.Classified, o.Settled, len(arr))
	}
	for i, p := range o.Packets {
		if p.R != p.I || p.E != arr[i]+(-int64(tr.t0.Sub(monoStart))) {
			t.Fatalf("packet %d: E %d R %d I %d (arrival %d)", i, p.E, p.R, p.I, arr[i])
		}
	}
	if rp.L.Max != 0 || rp.L.Min != 0 || rp.ServiceLate != 0 || rp.NegL != 0 {
		t.Fatalf("L max %d min %d, service-late %d, early %d", rp.L.Max, rp.L.Min, rp.ServiceLate, rp.NegL)
	}
	if uint64(rp.SettledLate) != sctr.late.Load() {
		t.Fatalf("offline late %d, online %d", rp.SettledLate, sctr.late.Load())
	}
	if l.s.pc.S.Escapes == 0 {
		t.Fatal("fixture doesn't escape")
	}
	cmp := 0
	for _, iv := range rp.Online {
		if !iv.Comparable || iv.Online != iv.Offline {
			t.Fatalf("interval %+v", iv)
		}
		cmp++
	}
	if cmp < 10 {
		t.Fatalf("%d comparable intervals", cmp)
	}
	t.Logf("%d packets, late %d (ideal %d writer %d), escapes %d, intervals %d", len(arr), rp.Late, rp.IdealLate, rp.WriterLate, l.s.pc.S.Escapes, cmp)
}

// With a loop that oversleeps its deadlines and slow send calls, the split still adds up per
// packet (W = Q + L + F, exact), each late packet is in exactly one class, L > 0 is accounted
// to loop phases in full (oversleep and flush, here), and online and offline late agree.
func TestPaceObsLateLoop(t *testing.T) {
	cfg := pace.Config{Rate: 20e6 / 8, Burst: 16 << 10, MaxAge: 8e6, MaxBytes: 300 << 10}
	tr := withPaceObs(t, cfg)
	resetSctr()
	tx := tr.newStream("server", "tx", "l", "r", 1)
	tx.event(tf.EvOpen, 1, 0)
	clk := int64(tr.t0.Sub(monoStart)) + int64(10*time.Second)
	base := clk
	l := newLoopSim(t, tx, &clk, 300_000, cfg) // 0.3 ms per send call
	register(l.s)
	arr, size := arrivals(2, 5000)
	for i := range arr {
		arr[i] += base
	}
	rng := rand.New(rand.NewPCG(3, 4))
	over0, late0, past0 := octr.oversleepNS.Load(), octr.lateWakeNS.Load(), octr.past.Load()
	l.run(arr, size, func() int64 {
		if rng.IntN(10) == 0 {
			return rng.Int64N(12e6) // a stalled vCPU: up to 12 ms late
		}
		return 0
	}, 50)
	unregister(l.s)
	tx.close()
	tr.stop()

	o, err := pacelat.Collect(paceSets(t, tr.dir)[0])
	if err != nil {
		t.Fatal(err)
	}
	rp := o.Analyze()
	if !o.Clean || rp.Classified != len(arr) {
		t.Fatalf("clean %v (%s), classified %d", o.Clean, o.Cut, rp.Classified)
	}
	var posL int64
	for _, p := range o.Packets {
		if (p.I-p.E)+(p.R-p.I)+(p.C-p.R) != p.C-p.E {
			t.Fatal("split doesn't add up")
		}
		if p.R > p.I {
			posL += p.R - p.I
		}
	}
	if rp.IdealLate+rp.ServiceLate+rp.WriterLate != rp.Late || rp.Late != rp.SettledLate {
		t.Fatalf("late %d: ideal %d service %d writer %d, settled-late %d", rp.Late, rp.IdealLate, rp.ServiceLate, rp.WriterLate, rp.SettledLate)
	}
	if rp.ServiceLate == 0 {
		t.Fatal("fixture has no service-late packets")
	}
	var attr int64 = rp.LAllUnattr
	for _, v := range rp.LAll {
		attr += v
	}
	if attr != posL {
		t.Fatalf("L attributed %d, L > 0 sums to %d", attr, posL)
	}
	if rp.LAll[6] == 0 || rp.LAll[tf.PhFlush] == 0 { // oversleep, flush
		t.Fatalf("attribution %v", rp.LAll)
	}
	// Oversleep and late wake are one definition each online and offline: the same totals, to the ns.
	if on := octr.oversleepNS.Load() - over0; on != uint64(rp.PhaseTime[6]) || on == 0 {
		t.Fatalf("oversleep online %d, offline %d", on, rp.PhaseTime[6])
	}
	if on := octr.lateWakeNS.Load() - late0; on != uint64(rp.PhaseTime[7]) || on == 0 {
		t.Fatalf("late wake online %d, offline %d", on, rp.PhaseTime[7])
	}
	if octr.past.Load() == past0 {
		t.Fatal("fixture has no wait whose deadline was already past")
	}
	if uint64(rp.SettledLate) != sctr.late.Load() {
		t.Fatalf("offline late %d, online %d", rp.SettledLate, sctr.late.Load())
	}
	for _, iv := range rp.Online {
		if iv.Comparable && iv.Online != iv.Offline {
			t.Fatalf("interval %+v", iv)
		}
	}
	var sb strings.Builder
	rp.Print(&sb)
	t.Log("\n" + sb.String())
}

// Two paced loops registered: no interval is comparable; the report says unavailable.
func TestPaceObsTwoLoopsNotComparable(t *testing.T) {
	cfg := pace.Config{Rate: 20e6 / 8, Burst: 16 << 10, MaxAge: 8e6, MaxBytes: 300 << 10}
	tr := withPaceObs(t, cfg)
	tx := tr.newStream("server", "tx", "l", "r", 1)
	tx.event(tf.EvOpen, 1, 0)
	clk := int64(tr.t0.Sub(monoStart)) + int64(10*time.Second)
	l := newLoopSim(t, tx, &clk, 0, cfg)
	other := newSender(newWriter(sock{}, nil), &pool{})
	register(l.s)
	register(other)
	arr, size := arrivals(5, 1000)
	for i := range arr {
		arr[i] += clk
	}
	l.run(arr, size, func() int64 { return 0 }, 20)
	unregister(other)
	unregister(l.s)
	tx.close()
	tr.stop()
	o, err := pacelat.Collect(paceSets(t, tr.dir)[0])
	if err != nil {
		t.Fatal(err)
	}
	rp := o.Analyze()
	if len(rp.Online) == 0 {
		t.Fatal("no intervals")
	}
	for _, iv := range rp.Online {
		if iv.Comparable {
			t.Fatalf("comparable with two loops: %+v", iv)
		}
	}
	var sb strings.Builder
	rp.Print(&sb)
	if !strings.Contains(sb.String(), "online/offline late: unavailable") {
		t.Fatalf("report:\n%s", sb.String())
	}
}

// A loop that registers between a mark's snapshot and its record, and counts late packets there,
// doesn't leak them into the mark: the late count is the one seen with loops and gen, and the
// next mark's gen differs, so the interval isn't comparable.
func TestPaceObsMarkRegistrationGap(t *testing.T) {
	cfg := pace.Config{Rate: 20e6 / 8, Burst: 16 << 10, MaxAge: 8e6, MaxBytes: 300 << 10}
	tr := withPaceObs(t, cfg)
	tx := tr.newStream("server", "tx", "l", "r", 1)
	tx.event(tf.EvOpen, 1, 0)
	clk := int64(tr.t0.Sub(monoStart)) + int64(10*time.Second)
	l := newLoopSim(t, tx, &clk, 0, cfg)
	other := newSender(newWriter(sock{}, nil), &pool{})
	register(l.s)
	t.Cleanup(func() { markSnapped = nil })
	late0 := sctr.late.Load()
	markSnapped = func() {
		markSnapped = nil
		register(other)
		sctr.late.Add(5) // the new loop's late packets, settled in the gap
	}
	o := l.s.obs
	o.hold()
	paceMarkReq.Add(1)
	o.wait(time.Time{})
	clk += 1e6
	o.read(tf.ReadData)
	paceMarkReq.Add(1)
	o.wait(time.Time{})
	unregister(other)
	unregister(l.s)
	tx.close()
	tr.stop()
	ob, err := pacelat.Collect(paceSets(t, tr.dir)[0])
	if err != nil {
		t.Fatal(err)
	}
	if len(ob.Marks) != 2 {
		t.Fatalf("marks %+v", ob.Marks)
	}
	m0, m1 := ob.Marks[0], ob.Marks[1]
	if uint64(m0.Late) != late0 || m0.Loops != 1 {
		t.Fatalf("first mark %+v, want late %d with 1 loop", m0, late0)
	}
	if m1.Gen == m0.Gen || m1.Loops != 2 {
		t.Fatalf("second mark %+v after first %+v: want a new generation, 2 loops", m1, m0)
	}
	for _, iv := range ob.Analyze().Online {
		if iv.Comparable {
			t.Fatalf("comparable across a registration: %+v", iv)
		}
	}
}

// A send call straddling an idle rotation (start < rotation < its record): the new part's base
// is the fence, so the call start decodes exactly. A pending observation older than fenceMax is
// not waited for: it's lost with EvPaceClip, and pacelat stops there.
func TestPaceObsFenceRotation(t *testing.T) {
	cfg := pace.Config{Rate: 20e6 / 8, Burst: 16 << 10, MaxAge: 8e6, MaxBytes: 300 << 10}
	tr := withPaceObs(t, cfg)
	s := tr.newStream("server", "tx", "l", "r", 1)
	if !s.obs || s.hdr.Version != tf.VersionPace || s.hdr.Pace == nil || s.hdr.Pace.MaxAgeNS != cfg.MaxAge {
		t.Fatalf("header %+v", s.hdr)
	}
	now := tr.now()
	s.rec(&tf.Record{Kind: tf.KEvent, Idx: tf.EvOpen}, now-traceRotateAt-10) // a file almost an hour old
	// The loop holds the fence and starts a send call 5 µs ago.
	start := (now-5)*1000 + 123
	s.fence.Store(now - 6)
	tr.rotateIdle()
	if s.seg.hdr.Part != 1 || s.seg.baseUS != now-6 {
		t.Fatalf("part %d base %d, want 1 at the fence %d", s.seg.hdr.Part, s.seg.baseUS, now-6)
	}
	s.paceRec(&tf.Record{Kind: tf.KSettle, Seq: 0, B: 10}, start)
	s.fence.Store(fenceNone)
	// An old fence: base is now, the observation is lost.
	s.mu.Lock()
	s.seg.baseUS = tr.now() - traceRotateAt - 10
	s.mu.Unlock()
	s.fence.Store(tr.now() - fenceMax - 1)
	old := (tr.now() - fenceMax) * 1000
	tr.rotateIdle()
	s.paceRec(&tf.Record{Kind: tf.KSettle, Seq: 0, B: 10}, old)
	s.close()
	tr.stop()
	var got []tf.Record
	var exact int64
	for _, p := range files(t, tr.dir) {
		f, err := tf.ReadFile(p)
		if err != nil {
			t.Fatal(err)
		}
		for _, r := range f.Records {
			if r.Kind == tf.KSettle {
				exact = f.Header.PaceNS(&r)
			}
			got = append(got, r)
		}
	}
	if exact != start {
		t.Fatalf("call start decoded %d, want %d", exact, start)
	}
	clip := false
	for _, r := range got {
		clip = clip || (r.Kind == tf.KEvent && r.Idx == tf.EvPaceClip && r.Seq == tf.KSettle)
	}
	if !clip {
		t.Fatal("no pace-clip event")
	}
	o, err := pacelat.Collect(paceSets(t, tr.dir)[0])
	if err != nil {
		t.Fatal(err)
	}
	if o.Clean || !strings.Contains(o.Cut, "pace-clip") {
		t.Fatalf("cut %q clean %v", o.Cut, o.Clean)
	}
}

// Without -debug pace-obs (or on RX streams), headers and base choice are v1's: no pace fields, and a
// fence (were one set) is ignored.
func TestPaceObsV1Unchanged(t *testing.T) {
	cfg := pace.Config{Rate: 20e6 / 8, Burst: 16 << 10, MaxAge: 8e6, MaxBytes: 300 << 10}
	tr := withPaceObs(t, cfg)
	setConf(func(s *settings) { s.paceObs = false })
	tx := tr.newStream("server", "tx", "l", "r", 1)
	setConf(func(s *settings) { s.paceObs = true })
	rx := tr.newStream("server", "rx", "l", "r", 1)
	for _, s := range []*stream{tx, rx} {
		if s.obs || s.hdr.Version != tf.Version || s.hdr.Pace != nil || s.hdr.PaceObs {
			t.Fatalf("%s: %+v", s.hdr.Stream, s.hdr)
		}
		if b := string(tf.EncodeHeader(&s.hdr)); strings.Contains(b, "pace") {
			t.Fatalf("v1 header mentions pace: %s", b)
		}
		s.fence.Store(5)
		if s.baseFor(100) != 100 {
			t.Fatal("v1 stream used a fence")
		}
	}
	tr.stop()
}

func TestSchedBuckets(t *testing.T) {
	if a, b := schedBuckets([]uint64{0, 0, 0}); a != -1 || b != -1 {
		t.Fatalf("empty: %d %d", a, b)
	}
	d := make([]uint64, 10)
	d[2], d[7] = 99, 1
	if a, b := schedBuckets(d); a != 2 || b != 7 {
		t.Fatalf("99/1: %d %d", a, b)
	}
	d[2] = 98
	if a, b := schedBuckets(d); a != 7 || b != 7 {
		t.Fatalf("98/1: %d %d", a, b)
	}
	dd, next := schedDelta([]uint64{5, 7}, []uint64{2, 7})
	if dd[0] != 3 || dd[1] != 0 || next[0] != 5 {
		t.Fatalf("delta %v next %v", dd, next)
	}
	if bound(math.Inf(1)) != "inf" {
		t.Fatal("inf bound")
	}
	if p, m := schedLatency(); p == "" || m == "" {
		t.Fatal("empty latency")
	}
}

// Two paced sessions traced at once: their records interleave in one directory, each stream
// is analyzed on its own and both close cleanly with their own packets.
func TestPaceObsTwoStreams(t *testing.T) {
	cfg := pace.Config{Rate: 20e6 / 8, Burst: 16 << 10, MaxAge: 8e6, MaxBytes: 300 << 10}
	tr := withPaceObs(t, cfg)
	var ls []*loopSim
	var clks [2]int64
	var arrs [2][]int64
	var sizes [2][]int
	for k := range 2 {
		tx := tr.newStream("server", "tx", "l", "r", uint64(k+1))
		tx.event(tf.EvOpen, 1, 0)
		clks[k] = int64(tr.t0.Sub(monoStart)) + int64(10*time.Second)
		ls = append(ls, newLoopSim(t, tx, &clks[k], 0, cfg))
		arrs[k], sizes[k] = arrivals(uint64(10+k), 500*(k+1))
		for i := range arrs[k] {
			arrs[k][i] += clks[k]
		}
	}
	// Alternate the two loops in slices of arrivals, both streams open throughout.
	for step := 0; step < 4; step++ {
		for k, l := range ls {
			n := len(arrs[k])
			a, b := n*step/4, n*(step+1)/4
			if step < 3 {
				l.runPart(arrs[k][a:b], sizes[k][a:b])
			} else {
				l.run(arrs[k][a:b], sizes[k][a:b], func() int64 { return 0 }, 0)
			}
		}
	}
	tr.stop()
	sets := paceSets(t, tr.dir)
	if len(sets) != 2 {
		t.Fatalf("%d sets", len(sets))
	}
	for _, s := range sets {
		o, err := pacelat.Collect(s)
		if err != nil {
			t.Fatal(err)
		}
		rp := o.Analyze()
		k := int(s.Header.Session) - 1
		if !o.Clean || rp.Classified != len(arrs[k]) || rp.L.Max != 0 || rp.L.Min != 0 {
			t.Fatalf("session %d: clean %v (%s) classified %d of %d, L %d..%d", k+1, o.Clean, o.Cut, rp.Classified, len(arrs[k]), rp.L.Min, rp.L.Max)
		}
	}
}

// runPart feeds arrivals but leaves the queue as it is at the last one (the loop goes on later).
func (l *loopSim) runPart(arr []int64, size []int) {
	s, o := l.s, l.s.obs
	to := &net.UDPAddr{}
	o.hold()
	for i := 0; i < len(arr); {
		var dl time.Time
		byPacer := false
		nt := arr[i]
		if at, ok := s.next(); ok {
			dl, byPacer = at, true
			nt = min(nt, int64(at.Sub(monoStart)))
		}
		o.wait(dl)
		how := uint32(tf.ReadData)
		if byPacer && int64(dl.Sub(monoStart)) < arr[i] {
			how = tf.ReadDeadline
		}
		*l.clk = max(nt, *l.clk)
		o.read(how)
		for i < len(arr) && arr[i] <= *l.clk {
			b := l.p.get()
			b[0] = tData
			s.push(b[:size[i]], to)
			l.p.put(b)
			i++
		}
		s.send()
	}
}

// The pacer's observations are in the summary line and the trace (the tests above), never in the
// status file: its fields don't depend on a -debug switch.
func TestPaceObsNotInStatus(t *testing.T) {
	t.Cleanup(setConf(func(s *settings) {
		s.pace = &pace.Config{Rate: 1e6, Burst: 3000, MaxAge: 1e7, MaxBytes: 1 << 20}
	}))
	fields := func() (names []string) {
		st := snapshot(monoNow())
		for _, f := range strings.Fields(string(st.line())) {
			names = append(names, f[:strings.Index(f, "=")])
		}
		return names
	}
	before := fields()
	setConf(func(s *settings) { s.paceObs = true })
	if after := fields(); !slices.Equal(after, before) {
		t.Errorf("fields %v, without the switch %v", after, before)
	}
	if l := paceObsLine(live()); !strings.Contains(l, "pace-obs") && !strings.Contains(l, "late") {
		t.Errorf("summary line part %q", l)
	}
}

// Online oversleep starts no earlier than the wait: a deadline already past at the wait's start
// counts from the start, so oversleep never exceeds the wait (review of #45). Only a read that
// returned on its deadline oversleeps.
func TestPaceObsOversleepBound(t *testing.T) {
	now := int64(10 * time.Millisecond)
	o := &paceObs{s: &sender{now: func() int64 { return now }}}
	const none = math.MinInt64
	for _, tc := range []struct {
		dl, slept  int64 // dl: the deadline relative to the wait's start (none: no deadline)
		how        uint32
		over, late uint64
	}{
		{-9e6, 1000, tf.ReadDeadline, 1000, 0}, // deadline 9 ms in the past
		{500, 2000, tf.ReadDeadline, 1500, 0},  // 500 ns to the deadline, woke 1500 late
		{500, 2000, tf.ReadData, 0, 1500},      // data return past the deadline: late wake
		{-9e6, 1000, tf.ReadError, 0, 1000},    // error return, deadline already past
		{5000, 2000, tf.ReadDeadline, 0, 0},    // back before the deadline
		{5000, 2000, tf.ReadData, 0, 0},
		{none, 2000, tf.ReadData, 0, 0},   // no deadline
		{5e9, 6e9, tf.ReadDeadline, 0, 0}, // beyond PhWait's range: WaitFar, not split
		{5e9, 6e9, tf.ReadData, 0, 0},
	} {
		over, late, wait := octr.oversleepNS.Load(), octr.lateWakeNS.Load(), octr.phaseNS[tf.PhWait].Load()
		var dl time.Time
		if tc.dl != none {
			dl = monoStart.Add(time.Duration(now + tc.dl))
		}
		o.wait(dl)
		now += tc.slept
		o.read(tc.how)
		got, gl, w := octr.oversleepNS.Load()-over, octr.lateWakeNS.Load()-late, octr.phaseNS[tf.PhWait].Load()-wait
		if got != tc.over || gl != tc.late || got+gl > w {
			t.Errorf("deadline %d slept %d how %d: oversleep %d late-wake %d (want %d, %d), wait %d", tc.dl, tc.slept, tc.how, got, gl, tc.over, tc.late, w)
		}
	}
}
