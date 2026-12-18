package pacelat

import (
	"errors"
	"strings"
	"testing"

	"github.com/sharneng/fecfwd/internal/pace"
	tf "github.com/sharneng/fecfwd/internal/tracefmt"
	"github.com/sharneng/fecfwd/internal/tracejoin"
)

const ms = int64(1e6)

var cfg = pace.Config{Rate: 1e6, Burst: 3000, MaxAge: 10 * ms, MaxBytes: 1 << 20} // 1 byte/µs

func hdr(part int, baseUS int64) tf.Header {
	return tf.Header{Version: tf.VersionPace, Role: "server", Stream: "tx", Host: "h", Start: "s", PID: 1, Session: 1,
		Part: part, BaseMonoUS: baseUS, BaseWallNS: baseUS * 1000, PaceObs: true,
		Pace: &tf.PaceConfig{RateBps: cfg.Rate, Burst: cfg.Burst, MaxAgeNS: cfg.MaxAge, MaxBytes: cfg.MaxBytes}}
}

// builder writes one part's records; times are absolute ns.
type builder struct {
	f *tf.File
}

func newPart(part int, baseUS int64) *builder {
	return &builder{&tf.File{Header: hdr(part, baseUS)}}
}

func (b *builder) pace(kind byte, a, bv uint32, idx byte, ns int64) *builder {
	r := tf.Record{Kind: kind, Seq: a, B: bv, Idx: idx}
	us := ns/1000 - b.f.Header.BaseMonoUS
	r.Time = uint32(us)
	r.SetRem(ns)
	b.f.Records = append(b.f.Records, r)
	return b
}

func (b *builder) ev(typ byte, a, bv uint32, ns int64) *builder {
	b.f.Records = append(b.f.Records, tf.Record{Kind: tf.KEvent, Idx: typ, Seq: a, B: bv, Time: uint32(ns/1000 - b.f.Header.BaseMonoUS)})
	return b
}

// mark adds an EvPaceMark with one paced loop registered.
func (b *builder) mark(late, gen uint32, ns int64) *builder {
	b.ev(tf.EvPaceMark, late, gen, ns)
	b.f.Records[len(b.f.Records)-1].H0 = 1
	return b
}

func set(parts ...*builder) *tracejoin.Set {
	s := &tracejoin.Set{ID: "t"}
	for _, p := range parts {
		s.Parts = append(s.Parts, p.f)
	}
	s.Header = s.Parts[0].Header
	return s
}

// basic is part 0 of a stream: open, three 1000-byte packets queued at 1 ms (all on credit,
// ideal release 1 ms), released at relAt and settled by one call at setAt, phases around them,
// and with close a clean close.
func basic(relAt, setAt int64, close bool) *builder {
	b := newPart(0, 0).ev(tf.EvOpen, 1, 0, 0)
	b.pace(tf.KPhase, tf.PhProc, tf.ReadData, 0, 1*ms)
	for i := uint32(1); i <= 3; i++ {
		b.pace(tf.KEnq, i, 1000, 0, 1*ms)
	}
	b.pace(tf.KPhase, tf.PhRel, 0, 0, 1*ms)
	b.pace(tf.KRelease, 3, 0, 0, relAt)
	b.pace(tf.KPhase, tf.PhFlush, 0, 0, relAt)
	b.pace(tf.KSettle, 3, 500, 0, setAt)
	b.pace(tf.KPhase, tf.PhWait, tf.WaitNone, 0, setAt+1000)
	if close {
		b.ev(tf.EvClose, 0, 0, setAt+2000)
	}
	return b
}

func TestDecompose(t *testing.T) {
	// Ideal release 1 ms, actual 4 ms (L = 3 ms, all in the rel phase from 1 ms), settled at
	// 5 ms (F = 1 ms).
	o, err := Collect(set(basic(4*ms, 5*ms, true)))
	if err != nil {
		t.Fatal(err)
	}
	rp := o.Analyze()
	if !o.Clean || rp.Classified != 3 {
		t.Fatalf("clean %v cut %q classified %d", o.Clean, o.Cut, rp.Classified)
	}
	for _, p := range o.Packets {
		if p.E != 1*ms || p.I != 1*ms || p.R != 4*ms || p.C != 5*ms {
			t.Fatalf("packet %+v", p)
		}
	}
	if rp.L.Sum != 9*ms || rp.F.Sum != 3*ms || rp.Q.Sum != 0 {
		t.Fatalf("sums Q %d L %d F %d", rp.Q.Sum, rp.L.Sum, rp.F.Sum)
	}
	// L = [1 ms, 4 ms] lies in rel [1, 4) ms: all of it.
	if rp.LAll[tf.PhRel] != 9*ms || rp.LAllUnattr != 0 {
		t.Fatalf("attribution %v unattr %d", rp.LAll, rp.LAllUnattr)
	}
}

// Late is strict: W = MaxAge is not late, MaxAge + 1 ns is; precedence ideal > service > writer.
func TestLateBoundaries(t *testing.T) {
	for _, tc := range []struct {
		relAt, setAt          int64
		late, service, writer int
	}{
		{1 * ms, 11 * ms, 0, 0, 0},      // W = 10 ms exactly
		{1 * ms, 11*ms + 1, 3, 0, 3},    // writer-late by 1 ns
		{11*ms + 1, 11*ms + 1, 3, 3, 0}, // released late: service-late
		{5 * ms, 12 * ms, 3, 0, 3},      // R - E = 4 ms: writer-late
	} {
		o, _ := Collect(set(basic(tc.relAt, tc.setAt, true)))
		rp := o.Analyze()
		if rp.Late != tc.late || rp.ServiceLate != tc.service || rp.WriterLate != tc.writer || rp.IdealLate != 0 {
			t.Errorf("rel %d set %d: late %d service %d writer %d ideal %d", tc.relAt, tc.setAt, rp.Late, rp.ServiceLate, rp.WriterLate, rp.IdealLate)
		}
	}
}

// The ideal pacer never waits beyond MaxAge: Next wakes it at the head's age bound, where it
// escapes. So with this pacer Q <= MaxAge, ideal-late is always 0, and lateness is the loop's or
// the writer's. Here 30 packets arrive at once at 1 byte/µs; the tail escapes by age at exactly
// MaxAge (L = 0, not late); settled 1 ns later, they're writer-late, not service-late.
func TestIdealNeverLate(t *testing.T) {
	b := newPart(0, 0).ev(tf.EvOpen, 1, 0, 0)
	n := 30
	for i := 1; i <= n; i++ {
		b.pace(tf.KEnq, uint32(i), 1000, 0, 0)
	}
	at, sz := make([]int64, n), make([]int, n)
	for i := range at {
		sz[i] = 1000
	}
	rel, esc, _ := pace.ReplayDetail(cfg, at, sz)
	for i := 0; i < n; { // release exactly as the ideal pacer, settle 1 ns later
		j := i
		for j < n && rel[j] == rel[i] {
			j++
		}
		e := 0
		for k := i; k < j; k++ {
			if esc[k] {
				e++
			}
		}
		b.pace(tf.KRelease, uint32(j), uint32(e), 0, rel[i])
		b.pace(tf.KSettle, uint32(j), 1, 0, rel[i]+1)
		i = j
	}
	b.ev(tf.EvClose, 0, 0, rel[n-1]+1000)
	o, err := Collect(set(b))
	if err != nil {
		t.Fatal(err)
	}
	rp := o.Analyze()
	if rp.Q.Max != cfg.MaxAge || rp.L.Max != 0 || rp.L.Min != 0 {
		t.Fatalf("Q max %d L %d..%d", rp.Q.Max, rp.L.Min, rp.L.Max)
	}
	if rp.IdealLate != 0 || rp.ServiceLate != 0 || rp.WriterLate == 0 || rp.Late != rp.WriterLate {
		t.Fatalf("late %d ideal %d service %d writer %d", rp.Late, rp.IdealLate, rp.ServiceLate, rp.WriterLate)
	}
	if rp.Reasons[1][1] == 0 || rp.Reasons[0][0] == 0 {
		t.Fatalf("reasons %v", rp.Reasons)
	}
}

// Coverage cuts.
func TestCuts(t *testing.T) {
	// A gap after the settle: everything before is verified, the horizon is the last observation.
	g := basic(4*ms, 5*ms, false).ev(tf.EvGap, 10, 100, 7*ms)
	o, _ := Collect(set(g))
	if o.Clean || !strings.Contains(o.Cut, "gap") || o.Horizon != 5*ms+1000 {
		t.Fatalf("gap: cut %q horizon %d", o.Cut, o.Horizon)
	}
	// A dropped KRelease: the settle covers an unreleased ordinal.
	b := newPart(0, 0).ev(tf.EvOpen, 1, 0, 0)
	b.pace(tf.KEnq, 1, 1000, 0, 1*ms).pace(tf.KSettle, 1, 10, 0, 2*ms)
	o, _ = Collect(set(b))
	if !strings.Contains(o.Cut, "settle to ordinal") || o.Settled != 0 {
		t.Fatalf("dropped release: cut %q", o.Cut)
	}
	// A release while the previous one isn't settled (its settles lost).
	b = newPart(0, 0).ev(tf.EvOpen, 1, 0, 0)
	b.pace(tf.KEnq, 1, 1000, 0, 1*ms).pace(tf.KEnq, 2, 1000, 0, 1*ms).pace(tf.KRelease, 1, 0, 0, 1*ms).pace(tf.KRelease, 2, 0, 0, 2*ms)
	o, _ = Collect(set(b))
	if !strings.Contains(o.Cut, "previous one settled") || o.Released != 1 {
		t.Fatalf("unsettled release: cut %q released %d", o.Cut, o.Released)
	}
	// An enqueue ordinal jump.
	b = newPart(0, 0).ev(tf.EvOpen, 1, 0, 0)
	b.pace(tf.KEnq, 1, 1000, 0, 1*ms).pace(tf.KEnq, 3, 1000, 0, 1*ms)
	o, _ = Collect(set(b))
	if !strings.Contains(o.Cut, "enqueue ordinal") || len(o.Packets) != 1 {
		t.Fatalf("jump: cut %q", o.Cut)
	}
	// Times that go back: a release, a send call, a send call before its packets' release.
	b = newPart(0, 0).ev(tf.EvOpen, 1, 0, 0)
	b.pace(tf.KEnq, 1, 1000, 0, 1*ms).pace(tf.KEnq, 2, 1000, 0, 1*ms).pace(tf.KRelease, 1, 0, 0, 3*ms).pace(tf.KSettle, 1, 10, 0, 3*ms).pace(tf.KRelease, 2, 0, 0, 2*ms)
	o, _ = Collect(set(b))
	if !strings.Contains(o.Cut, "release time went back") || o.Released != 1 {
		t.Fatalf("release back: cut %q released %d", o.Cut, o.Released)
	}
	b = newPart(0, 0).ev(tf.EvOpen, 1, 0, 0)
	b.pace(tf.KEnq, 1, 1000, 0, 1*ms).pace(tf.KEnq, 2, 1000, 0, 1*ms).pace(tf.KRelease, 2, 0, 0, 3*ms).pace(tf.KSettle, 1, 10, 0, 5*ms).pace(tf.KSettle, 2, 10, 0, 4*ms)
	o, _ = Collect(set(b))
	if !strings.Contains(o.Cut, "send call time went back") || o.Settled != 1 {
		t.Fatalf("settle back: cut %q settled %d", o.Cut, o.Settled)
	}
	b = newPart(0, 0).ev(tf.EvOpen, 1, 0, 0)
	b.pace(tf.KEnq, 1, 1000, 0, 1*ms).pace(tf.KRelease, 1, 0, 0, 3*ms).pace(tf.KSettle, 1, 10, 0, 2*ms)
	o, _ = Collect(set(b))
	if !strings.Contains(o.Cut, "before its packets' release") || o.Settled != 0 {
		t.Fatalf("settle before release: cut %q settled %d", o.Cut, o.Settled)
	}
	// A missing part 1 (part 0 ended, part 2 follows).
	p0 := basic(4*ms, 5*ms, false).ev(tf.EvPartEnd, 0, 0, 6*ms)
	p2 := newPart(2, 7000).pace(tf.KPhase, tf.PhProc, 0, 0, 8*ms)
	o, _ = Collect(set(p0, p2))
	if !strings.Contains(o.Cut, "part 1 missing") || o.Settled != 3 {
		t.Fatalf("missing part: cut %q", o.Cut)
	}
	// Part 0 without its part-end, not vouched for: incomplete.
	p0 = basic(4*ms, 5*ms, false)
	p1 := newPart(1, 7000).pace(tf.KPhase, tf.PhProc, 0, 0, 8*ms)
	o, _ = Collect(set(p0, p1))
	if !strings.Contains(o.Cut, "part 0 incomplete") {
		t.Fatalf("incomplete: cut %q", o.Cut)
	}
	// ... vouched for by PrevRecords: goes on, and a rotation across 3 parts is one stream.
	p1.f.Header.PrevRecords = uint64(len(p0.f.Records))
	p1.ev(tf.EvPartEnd, 0, 0, 9*ms)
	p2 = newPart(2, 10000).ev(tf.EvClose, 0, 0, 11*ms)
	o, _ = Collect(set(p0, p1, p2))
	if !o.Clean {
		t.Fatalf("vouched: cut %q", o.Cut)
	}
	// Suspend, resume, pace-clip, unknown call duration.
	for _, tc := range []struct {
		name string
		b    *builder
	}{
		{"suspend", basic(4*ms, 5*ms, false).ev(tf.EvSuspend, 1, 0, 6*ms)},
		{"resume", basic(4*ms, 5*ms, false).ev(tf.EvResume, 3, 1000, 6*ms)},
		{"pace-clip", basic(4*ms, 5*ms, false).ev(tf.EvPaceClip, tf.KEnq, 0, 6*ms)},
	} {
		o, _ := Collect(set(tc.b))
		if !strings.Contains(o.Cut, tc.name) || o.Settled != 3 {
			t.Errorf("%s: cut %q", tc.name, o.Cut)
		}
	}
	b = newPart(0, 0).ev(tf.EvOpen, 1, 0, 0)
	b.pace(tf.KEnq, 1, 1000, 0, 1*ms).pace(tf.KRelease, 1, 0, 0, 1*ms).pace(tf.KSettle, 1, tf.DurUnknown, 0, 1*ms)
	o, _ = Collect(set(b))
	if !strings.Contains(o.Cut, "unknown duration") || o.Settled != 0 {
		t.Fatalf("unknown duration: cut %q", o.Cut)
	}
	// No open event in part 0.
	b = newPart(0, 0)
	b.pace(tf.KEnq, 1, 1000, 0, 1*ms)
	o, _ = Collect(set(b))
	if !strings.Contains(o.Cut, "before the open") {
		t.Fatalf("no open: cut %q", o.Cut)
	}
	// Part 0 missing altogether.
	o, _ = Collect(set(newPart(1, 0).ev(tf.EvClose, 0, 0, 1*ms)))
	if !strings.Contains(o.Cut, "part 0 missing") {
		t.Fatalf("no part 0: cut %q", o.Cut)
	}
}

// At a cut, a packet that settled before it but whose ideal release is at or after the horizon is
// unknown (a later, unseen enqueue could change it): excluded from the split, though its actual
// lateness is still counted.
func TestHorizonExclusion(t *testing.T) {
	// Burst 3000: packets 1-4 leave on credit at 1 ms (the 4th takes it to -1000); packet 5 is
	// ideal at 2 ms, when the credit is back to 0.
	b := newPart(0, 0).ev(tf.EvOpen, 1, 0, 0)
	for i := uint32(1); i <= 5; i++ {
		b.pace(tf.KEnq, i, 1000, 0, 1*ms)
	}
	b.pace(tf.KRelease, 5, 1, 0, 1*ms) // the live loop let packet 5 go at once too
	b.pace(tf.KSettle, 5, 10, 0, 1*ms+500)
	b.ev(tf.EvGap, 1, 10, 3*ms) // horizon: the settle at 1 ms + 500 ns
	o, _ := Collect(set(b))
	rp := o.Analyze()
	if o.Horizon != 1*ms+500 {
		t.Fatalf("horizon %d", o.Horizon)
	}
	if rp.Classified != 4 || rp.BeyondHorizon != 1 || o.Settled != 5 || o.Packets[4].I != 2*ms {
		t.Fatalf("classified %d beyond %d settled %d (I of 5: %d)", rp.Classified, rp.BeyondHorizon, o.Settled, o.Packets[4].I)
	}
	// Equal-time group at the horizon: ideal release exactly at the horizon is excluded too.
	b = newPart(0, 0).ev(tf.EvOpen, 1, 0, 0)
	b.pace(tf.KEnq, 1, 1000, 0, 1*ms).pace(tf.KRelease, 1, 0, 0, 1*ms).pace(tf.KSettle, 1, 10, 0, 1*ms)
	b.ev(tf.EvGap, 1, 10, 3*ms)
	o, _ = Collect(set(b))
	rp = o.Analyze()
	if rp.Classified != 0 || rp.BeyondHorizon != 1 {
		t.Fatalf("at horizon: classified %d beyond %d", rp.Classified, rp.BeyondHorizon)
	}
}

// A session that closes with packets still queued: they're replayed, not classified.
func TestCloseWithQueue(t *testing.T) {
	b := newPart(0, 0).ev(tf.EvOpen, 1, 0, 0)
	for i := uint32(1); i <= 5; i++ {
		b.pace(tf.KEnq, i, 1000, 0, 1*ms)
	}
	b.pace(tf.KRelease, 3, 0, 0, 1*ms).pace(tf.KSettle, 3, 10, 0, 1*ms)
	b.ev(tf.EvClose, 0, 0, 2*ms)
	o, _ := Collect(set(b))
	rp := o.Analyze()
	if !o.Clean || rp.Classified != 3 || rp.Unsettled != 2 || rp.Enqueued != 5 {
		t.Fatalf("clean %v classified %d unsettled %d", o.Clean, rp.Classified, rp.Unsettled)
	}
}

// Mixed send outcomes decode to each packet's own call start (retry and abandon included).
func TestSettleDecode(t *testing.T) {
	b := newPart(0, 0).ev(tf.EvOpen, 1, 0, 0)
	for i := uint32(1); i <= 5; i++ {
		b.pace(tf.KEnq, i, 100, 0, 1*ms)
	}
	b.pace(tf.KRelease, 5, 0, 0, 1*ms)
	E, R, A := byte(tf.SettleError), byte(tf.SettleRetry), byte(tf.SettleAbandoned)
	b.pace(tf.KSettle, 2, 10, E|R|tf.ErrConnRefused<<4, 2*ms) // 2 sent, the 3rd retried
	b.pace(tf.KSettle, 3, 10, E|A|tf.ErrNoBufs<<4, 3*ms)      // the 3rd given up on
	b.pace(tf.KSettle, 5, 10, 0, 4*ms)
	b.ev(tf.EvClose, 0, 0, 5*ms)
	o, _ := Collect(set(b))
	want := []int64{2 * ms, 2 * ms, 3 * ms, 4 * ms, 4 * ms}
	for i, p := range o.Packets {
		if p.C != want[i] || p.Abandoned != (i == 2) {
			t.Fatalf("packet %d: C %d abandoned %v", i, p.C, p.Abandoned)
		}
	}
	if o.Retries != 1 || o.Abandoned != 1 || o.Errors != 2 || o.Calls != 3 {
		t.Fatalf("retries %d abandoned %d errors %d calls %d", o.Retries, o.Abandoned, o.Errors, o.Calls)
	}
}

// Oversleep: L inside a wait past its deadline is attributed to oversleep, not wait.
func TestOversleepAttribution(t *testing.T) {
	b := newPart(0, 0).ev(tf.EvOpen, 1, 0, 0)
	b.pace(tf.KPhase, tf.PhProc, 0, 0, 0)
	for i := uint32(1); i <= 5; i++ {
		b.pace(tf.KEnq, i, 1000, 0, 0)
	}
	b.pace(tf.KPhase, tf.PhRel, 0, 0, 0)
	b.pace(tf.KRelease, 4, 0, 0, 0)
	b.pace(tf.KSettle, 4, 10, 0, 0)
	// Packet 5 is ideal at 1 ms; the loop sets a 1 ms deadline and wakes at 3 ms.
	b.pace(tf.KPhase, tf.PhWait, uint32(ms), 0, 0)
	b.pace(tf.KPhase, tf.PhProc, tf.ReadDeadline, 0, 3*ms)
	b.pace(tf.KPhase, tf.PhRel, 0, 0, 3*ms)
	b.pace(tf.KRelease, 5, 0, 0, 3*ms)
	b.pace(tf.KSettle, 5, 10, 0, 3*ms)
	b.pace(tf.KPhase, tf.PhWait, tf.WaitNone, 0, 3*ms)
	b.ev(tf.EvClose, 0, 0, 4*ms)
	o, _ := Collect(set(b))
	rp := o.Analyze()
	if o.Packets[4].I != 1*ms || rp.LAll[catOversleep] != 2*ms || rp.LAll[tf.PhWait] != 0 {
		t.Fatalf("I %d, attribution %v", o.Packets[4].I, rp.LAll)
	}
	if rp.PhaseTime[tf.PhWait] != 1*ms || rp.PhaseTime[catOversleep] != 2*ms {
		t.Fatalf("phase time %v", rp.PhaseTime)
	}
}

// Marks: comparable only with one loop and an unchanged generation.
func TestOnlineMarks(t *testing.T) {
	b := basic(4*ms, 20*ms, false) // W = 19 ms: 3 late
	// A mark before the settle, and after.
	recs := b.f.Records
	var out []tf.Record
	for _, r := range recs {
		if r.Kind == tf.KSettle {
			out = append(out, tf.Record{Kind: tf.KEvent, Idx: tf.EvPaceMark, Seq: 100, B: 7, H0: 1, Time: 3000})
		}
		out = append(out, r)
	}
	b.f.Records = out
	b.mark(103, 7, 21*ms)
	b.mark(110, 7, 22*ms) // 7 more online: not this loop's
	b.mark(110, 8, 23*ms) // registration changed
	b.ev(tf.EvClose, 0, 0, 24*ms)
	o, _ := Collect(set(b))
	rp := o.Analyze()
	if len(rp.Online) != 3 {
		t.Fatalf("%d intervals", len(rp.Online))
	}
	if iv := rp.Online[0]; !iv.Comparable || iv.Online != 3 || iv.Offline != 3 {
		t.Fatalf("first %+v", iv)
	}
	if iv := rp.Online[1]; !iv.Comparable || iv.Online != 7 || iv.Offline != 0 {
		t.Fatalf("second %+v", iv)
	}
	if rp.Online[2].Comparable {
		t.Fatal("third comparable across a registration change")
	}
	var sb strings.Builder
	rp.Print(&sb)
	if !strings.Contains(sb.String(), "mismatch") {
		t.Fatalf("no mismatch shown:\n%s", sb.String())
	}
}

// v1 traces, and v2 without pace_obs, have no observations.
func TestNoObs(t *testing.T) {
	p := basic(4*ms, 5*ms, true)
	p.f.Header.Version, p.f.Header.PaceObs, p.f.Header.Pace = tf.Version, false, nil
	if _, err := Collect(set(p)); !errors.Is(err, ErrNoObs) {
		t.Fatalf("v1: %v", err)
	}
	p.f.Header.Version = tf.VersionPace
	if _, err := Collect(set(p)); !errors.Is(err, ErrNoObs) {
		t.Fatalf("v2 without pace_obs: %v", err)
	}
}

// Pace records round-trip with their ns remainder and B.
func TestPaceRecordRoundTrip(t *testing.T) {
	var buf [tf.RecordLen]byte
	for _, k := range []byte{tf.KEnq, tf.KRelease, tf.KSettle, tf.KPhase} {
		r := tf.Record{Kind: k, Seq: 0xfedcba98, Idx: 0xa7, B: 0x12345678, Time: 99}
		r.SetRem(1_000_000_999)
		r.Put(buf[:])
		g := tf.Get(buf[:])
		if g != r || g.Rem() != 999 {
			t.Fatalf("kind %#x: put %+v got %+v", k, r, g)
		}
	}
	h := tf.Header{BaseMonoUS: 5}
	r := tf.Record{Time: 3}
	r.SetRem(42)
	if h.PaceNS(&r) != 8042 {
		t.Fatalf("PaceNS %d", h.PaceNS(&r))
	}
}

// The offline split matches the live counters: a wait's part past its deadline (from the
// wait's start if the deadline was already past) is oversleep when the read returned on the
// deadline and late wake when it returned otherwise (review of #45).
func TestTimelineOversleep(t *testing.T) {
	for _, tc := range []struct {
		name       string
		arg        uint32 // the wait's time to its deadline
		how        uint32
		over, late int64
	}{
		{"deadline return", 100, tf.ReadDeadline, 200, 0},
		{"data return past the deadline", 100, tf.ReadData, 0, 200},
		{"error return past the deadline", 100, tf.ReadError, 0, 200},
		{"close past the deadline", 100, tf.ReadClosed, 0, 200},
		{"deadline already past", 0, tf.ReadDeadline, 300, 0},
		{"data, deadline already past", 0, tf.ReadData, 0, 300},
		{"data before the deadline", 500, tf.ReadData, 0, 0},
		{"no deadline", tf.WaitNone, tf.ReadData, 0, 0},
		{"deadline too far to record", tf.WaitFar, tf.ReadDeadline, 0, 0},
	} {
		ph := []Phase{{At: 0, Ph: tf.PhWait, Arg: tc.arg}, {At: 300, Ph: tf.PhProc, Arg: tc.how}}
		var by [nCat]int64
		var all int64
		for _, g := range timeline(ph) {
			all += g.to - g.from
			by[g.cat] += g.to - g.from
		}
		if by[catOversleep] != tc.over || by[catLateWake] != tc.late || by[tf.PhWait] != 300-tc.over-tc.late || all != 300 {
			t.Errorf("%s: wait %d oversleep %d late-wake %d (want %d, %d), total %d", tc.name, by[tf.PhWait], by[catOversleep], by[catLateWake], tc.over, tc.late, all)
		}
	}
	// A wait the trace ends in, with no return seen, stays wait.
	if g := timeline([]Phase{{At: 0, Ph: tf.PhWait, Arg: 100}, {At: 300, Ph: tf.PhFlush}}); len(g) != 1 || g[0].cat != tf.PhWait {
		t.Errorf("no return: %+v", g)
	}
}
