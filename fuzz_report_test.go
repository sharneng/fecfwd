package main

// Fuzz targets for loss reports and the obfs wire wrapping (issue #68, part 2). See fuzz_test.go
// for how inputs are read.

import (
	"bytes"
	"encoding/binary"
	"math"
	"sync"
	"testing"
	"time"

	fm "github.com/sharneng/fecfwd/internal/fecmodel"
)

// ---------------------------------------------------------------- reports

// FuzzReport op bytes (op%4).
const (
	frReport  = 0 // a report: type, length, counters and target fields from the input
	frTime    = 1 // time moves on
	frFollow  = 2 // TUN: the transport's remote instance changes (non-TUN: a report)
	frRestart = 3 // the peer restarted (restartPeer)
)

// fuzzShortTables caches short-target tables (fm.NewShortTable takes milliseconds) for the few
// k:max pairs FuzzReport uses with it.
var fuzzShortTables struct {
	sync.Mutex
	m map[[2]int]fm.ShortTable
}

func fuzzShortTable(k, max int) fm.ShortTable {
	fuzzShortTables.Lock()
	defer fuzzShortTables.Unlock()
	if fuzzShortTables.m == nil {
		fuzzShortTables.m = map[[2]int]fm.ShortTable{}
	}
	t, ok := fuzzShortTables.m[[2]int{k, max}]
	if !ok {
		t = fm.NewShortTable(k, max, 0.01)
		fuzzShortTables.m[[2]int{k, max}] = t
	}
	return t
}

// peerSnap is peerTarget's state, comparable.
type peerSnap struct {
	tun                    bool
	tunGen                 uint64
	cur, cand              uint64
	curSeq, candSeq        uint32
	candAt                 int64
	retired                [retiredN]uint64
	nRetired               int
	shown                  peerMeta
	hasShown               bool
	accepted, rej, pending uint64
}

func snapPeer(p *peerTarget) peerSnap {
	p.mu.Lock()
	defer p.mu.Unlock()
	s := peerSnap{tun: p.tun, tunGen: p.tunGen, cur: p.cur, cand: p.cand, curSeq: p.curSeq,
		candSeq: p.candSeq, candAt: p.candAt, retired: p.retired, nRetired: p.nRetired,
		accepted: p.accepted.Load(), rej: p.rejected.Load(), pending: p.pending.Load()}
	if m := p.shown.Load(); m != nil {
		s.shown, s.hasShown = *m, true
	}
	return s
}

func (s *peerSnap) isRetired(g uint64) bool {
	for i := range min(s.nRetired, retiredN) {
		if s.retired[i] == g {
			return true
		}
	}
	return false
}

// FuzzReport feeds reports, valid or not, to the parity controller (adapt.report) and the peer
// target (peerTarget.report), as takeReport does, with time, restarts and (TUN) instance
// changes between them. It checks that:
//   - m stays within [min, max]: the chosen m, the floor, target(now) and every short-block
//     bound; the loss estimate stays a probability.
//   - only a tReportT of 22 bytes reaches the peer target; it is counted exactly once, as
//     accepted, pending or rejected.
//   - a rejected report changes no state (a timed-out candidate may be dropped).
//   - an accepted report is valid, of the current (TUN: followed) generation or the pending
//     candidate, never of a retired one, and its sequence is above the last accepted for that
//     generation.
//   - the target shown is valid, the latest accepted, and hidden while a candidate is pending.
func FuzzReport(f *testing.F) {
	rep := func(typ, n byte, e, l, u uint16, t, k, mx, gen, seq byte) []byte {
		return []byte{frReport, typ, n, byte(e >> 8), byte(e), byte(l >> 8), byte(l), byte(u >> 8), byte(u), t, k, mx, gen, seq}
	}
	cat := func(parts ...[]byte) []byte { return bytes.Join(parts, nil) }
	// config: k, min, max, flags (bit0 short-target, bit1 TUN, bit2 steering), then with TUN the instance
	f.Add([]byte{18, 0, 10, 0})
	// counters that grow, with loss: m climbs, the floor rises
	f.Add(cat([]byte{18, 0, 10, 0},
		rep(0, 0, 100, 0, 0, 0, 0, 0, 0, 0), []byte{frTime, 50},
		rep(0, 0, 200, 30, 10, 0, 0, 0, 0, 0), []byte{frTime, 50},
		rep(0, 0, 400, 90, 40, 0, 0, 0, 0, 0), []byte{frTime, 50},
		rep(0, 0, 65000, 9000, 4000, 0, 0, 0, 0, 0)))
	// steering: loss that raises the correction, then none
	f.Add(cat([]byte{18, 0, 10, 4},
		rep(0, 0, 100, 0, 0, 0, 0, 0, 0, 0), []byte{frTime, 50},
		rep(0, 0, 400, 90, 40, 0, 0, 0, 0, 0), []byte{frTime, 50},
		rep(0, 0, 30000, 90, 40, 0, 0, 0, 0, 0)))
	// short-target, counters that wrap, a restart, reports lost (target max)
	f.Add(cat([]byte{20, 1, 10, 1},
		rep(0, 0, 65500, 10, 0, 0, 0, 0, 0, 0), []byte{frTime, 50},
		rep(0, 0, 300, 50, 5, 0, 0, 0, 0, 0), []byte{frRestart},
		rep(0, 0, 10, 0, 0, 0, 0, 0, 0, 0), []byte{frTime, 0xff}))
	// target reports: a generation is a candidate, confirmed, replaced, and the old one refused
	f.Add(cat([]byte{18, 0, 10, 0},
		rep(1, 0, 1, 0, 0, 4, 18, 10, 1, 1), rep(1, 0, 2, 0, 0, 4, 18, 10, 1, 2),
		rep(1, 0, 3, 0, 0, 5, 18, 10, 1, 2), // replayed sequence
		rep(1, 0, 4, 0, 0, 5, 18, 10, 2, 1), rep(1, 0, 5, 0, 0, 5, 18, 10, 2, 2),
		rep(1, 0, 6, 0, 0, 5, 18, 10, 1, 9),                      // retired
		rep(1, 0, 7, 0, 0, 11, 18, 10, 2, 3),                     // t > max: invalid
		rep(1, 0, 8, 0, 0, 3, 18, 10, 3, 1), []byte{frTime, 120}, // candidate times out
		rep(1, 0, 9, 0, 0, 3, 18, 10, 2, 4), rep(1, 3, 10, 0, 0, 3, 18, 10, 2, 5))) // a short tReportT
	// the current generation reports while a new one is pending: the target stays hidden
	f.Add(cat([]byte{18, 0, 10, 0},
		rep(1, 0, 1, 0, 0, 4, 18, 10, 1, 1), rep(1, 0, 2, 0, 0, 4, 18, 10, 1, 2),
		rep(1, 0, 3, 0, 0, 4, 18, 10, 2, 1), rep(1, 0, 4, 0, 0, 4, 18, 10, 1, 3)))
	// TUN: reports of other instances are refused; following a new one clears the target
	f.Add(cat([]byte{18, 0, 10, 2, 1},
		rep(1, 0, 1, 0, 0, 4, 18, 10, 1, 1), rep(1, 0, 2, 0, 0, 4, 18, 10, 2, 2),
		[]byte{frFollow, 2}, rep(1, 0, 3, 0, 0, 4, 18, 10, 2, 1), rep(1, 0, 4, 0, 0, 4, 18, 10, 2, 1),
		[]byte{frFollow, 1}, rep(1, 0, 5, 0, 0, 4, 18, 10, 1, 1)))
	f.Fuzz(func(t *testing.T, data []byte) {
		r := &fuzzIn{b: data}
		k := 2 + int(r.byte())%30
		mn := int(r.byte()) % 8
		mx := mn + int(r.byte())%max(1, min(20, maxShards-k-mn))
		flags := r.byte()
		a := newAdapt(k, mn, mx, defaultTarget)
		if flags&1 != 0 {
			// The table depends on k and max only: keep to a few pairs so the cache stays small.
			k, mx = []int{4, 10, 20}[k%3], []int{4, 10}[mx%2]
			mn = min(mn, mx)
			a = newAdapt(k, mn, mx, defaultTarget)
			a.useShortTable(0.01, fuzzShortTable(k, mx))
		}
		if flags&4 != 0 {
			a.setSteer()
		}
		p := &peerTarget{}
		if flags&2 != 0 {
			p.follow(uint64(r.byte()) % 4)
		}
		now := time.Unix(1_800_000_000, 0)
		buf := make([]byte, reportMax+8)

		for i := 0; r.more() && i < 400; i++ {
			op := r.byte()
			switch {
			case op%4 == frTime:
				// Steps of 10 ms to 25 s: reportsLost and candWindow are crossed often.
				d := time.Duration(r.byte()) * 10 * time.Millisecond
				if op&0x80 != 0 {
					d *= 10
				}
				now = now.Add(d)
			case op%4 == frRestart:
				a.restartPeer()
			case op%4 == frFollow && p.tun:
				before := snapPeer(p)
				inst := uint64(r.byte()) % 4
				p.follow(inst)
				after := snapPeer(p)
				if after.tunGen != inst || (inst != before.tunGen && (after.hasShown || after.curSeq != 0)) {
					t.Fatalf("follow %d: %+v -> %+v", inst, before, after)
				}
			default:
				fuzzOneReport(t, r, a, p, buf, now)
			}
			fuzzAdaptInvariants(t, a, now)
			fuzzPeerInvariants(t, p)
		}
	})
}

// fuzzOneReport builds one report from the input and gives it to a and p.
func fuzzOneReport(t *testing.T, r *fuzzIn, a *adapt, p *peerTarget, buf []byte, now time.Time) {
	typ := r.byte()
	n := reportTLen
	switch typ % 4 {
	case 0:
		buf[0], n = tReport, reportLen
	case 1:
		buf[0] = tReportT
	case 2:
		buf[0] = typ // any type
	case 3:
		buf[0] = []byte{tReport, tReportT}[typ>>7]
	}
	if nb := r.byte(); nb != 0 { // a length that may not match the type
		n = int(nb) % (reportMax + 9) // past either report length too
	}
	copy(buf[1:7], r.bytes(6))
	buf[7], buf[8], buf[9] = r.byte(), r.byte(), r.byte()
	// Few generations and small sequences, so they repeat and collide; a high bit picks any.
	g := uint64(r.byte())
	if g&0x80 == 0 {
		g %= 6 // 0 is invalid
	} else {
		g = binary.BigEndian.Uint64(r.bytes(8))
	}
	s := uint32(r.byte())
	if s&0x80 != 0 {
		s = uint32(r.u16())<<16 | uint32(r.u16())
	}
	binary.BigEndian.PutUint64(buf[10:18], g)
	binary.BigEndian.PutUint32(buf[18:22], s)

	before, aBefore := snapPeer(p), snapAdapt(a)
	routeReport(a, p, buf, n, now)
	after := snapPeer(p)

	if wire := wireReport(buf, n); isReport(buf, n) != wire {
		t.Fatalf("type %#x length %d: isReport %v, wire format says %v", buf[0], n, !wire, wire)
	} else if !wire && snapAdapt(a) != aBefore {
		t.Fatalf("type %#x length %d is no report, but changed the controller: %+v -> %+v", buf[0], n, aBefore, snapAdapt(a))
	}
	if n != reportTLen || buf[0] != tReportT {
		if after != before {
			t.Fatalf("type %#x length %d reached the peer target: %+v -> %+v", buf[0], n, before, after)
		}
		return
	}
	m := readMeta(buf)
	m.at = now.UnixNano()
	da, dr, dp := after.accepted-before.accepted, after.rej-before.rej, after.pending-before.pending
	if da+dr+dp != 1 {
		t.Fatalf("report %+v counted %d accepted, %d rejected, %d pending", m, da, dr, dp)
	}
	timedOut := before.cand != 0 && m.at-before.candAt > int64(candWindow)
	switch {
	case dr == 1:
		want := before
		want.rej++
		if !before.tun && timedOut {
			want.cand = after.cand // dropped (0), or left: both are fine
			if after.cand != 0 && after.cand != before.cand {
				t.Fatalf("rejected report %+v changed the candidate: %+v -> %+v", m, before, after)
			}
		}
		if after != want {
			t.Fatalf("rejected report %+v changed state: %+v -> %+v", m, before, after)
		}
	case da == 1:
		if !m.valid() {
			t.Fatalf("invalid report %+v accepted", m)
		}
		if !after.hasShown && after.cand == 0 {
			t.Fatalf("report %+v accepted but nothing shown: %+v", m, after)
		}
		switch {
		case before.tun:
			if m.gen != before.tunGen || m.seq <= before.curSeq {
				t.Fatalf("TUN report %+v accepted, following %d after seq %d", m, before.tunGen, before.curSeq)
			}
		case before.isRetired(m.gen):
			t.Fatalf("report %+v of a retired generation accepted: %+v", m, before)
		case m.gen == before.cur:
			if m.seq <= before.curSeq {
				t.Fatalf("report %+v accepted after seq %d", m, before.curSeq)
			}
		case m.gen == before.cand && !timedOut:
			if m.seq <= before.candSeq {
				t.Fatalf("candidate report %+v accepted after seq %d", m, before.candSeq)
			}
			if after.cur != m.gen || (before.cur != 0 && !after.isRetired(before.cur)) {
				t.Fatalf("candidate %+v confirmed: %+v -> %+v", m, before, after)
			}
		default:
			t.Fatalf("report %+v of an unfamiliar generation accepted: %+v", m, before)
		}
	case dp == 1:
		if before.tun || !m.valid() || before.isRetired(m.gen) || m.gen == before.cur || (m.gen == before.cand && !timedOut) {
			t.Fatalf("report %+v made a candidate: %+v -> %+v", m, before, after)
		}
		if after.cand != m.gen || after.hasShown {
			t.Fatalf("candidate %+v: %+v", m, after)
		}
	}
}

// wireReport is the report wire format, written out independently of isReport: a tReport is
// exactly reportLen (7) bytes, a tReportT exactly reportTLen (22). Anything else is not a
// report: it reaches neither the controller nor the peer target.
func wireReport(b []byte, n int) bool {
	return n == 7 && b[0] == 0xA7 || n == 22 && b[0] == 0xA8
}

// routeReport gives a received datagram to a and p as the receive loops do (main.go, the client
// and server decode loops): isReport admits it, the controller takes its counters, and the peer
// target judges its metadata (only a tReportT carries any).
func routeReport(a *adapt, p *peerTarget, b []byte, n int, now time.Time) {
	if isReport(b, n) {
		a.report(b, now)
		p.report(b, n, now)
	}
}

// adaptSnap is the controller's state, comparable.
type adaptSnap struct {
	cur        int32
	last       int64
	floor      int
	floorAt    time.Time
	uAcc, dAcc float64
	z          float64
	fb         fm.Feedback
	short      *shortTable
}

func snapAdapt(a *adapt) adaptSnap {
	z := 0.0
	if a.steer != nil {
		z = a.steer.Z
	}
	return adaptSnap{z: z, cur: a.cur.Load(), last: a.last.Load(), floor: a.floor, floorAt: a.floorAt,
		uAcc: a.uAcc, dAcc: a.dAcc, fb: *a.fb, short: a.short.Load()}
}

func fuzzAdaptInvariants(t *testing.T, a *adapt, now time.Time) {
	in := func(what string, m int) {
		if m < a.min || m > a.max {
			t.Fatalf("%s %d outside [%d, %d] (k %d)", what, m, a.min, a.max, a.k)
		}
	}
	in("m", int(a.cur.Load()))
	in("floor", a.floor)
	in("target", a.target(now))
	if s := a.steer; s != nil && !(s.Z >= float64(a.min-a.max) && s.Z <= float64(a.max-a.min)) {
		t.Fatalf("correction %v outside ±%d", s.Z, a.max-a.min)
	}
	if e := a.fb.Est; math.IsNaN(e) || e < 0 || e > 1 {
		t.Fatalf("loss estimate %v", e)
	}
	for k := 1; k < a.k; k++ {
		if m := a.shortBound(k, now); m < 0 || m > a.max {
			t.Fatalf("short-block bound for k %d: %d, max %d", k, m, a.max)
		}
	}
}

func fuzzPeerInvariants(t *testing.T, p *peerTarget) {
	s := snapPeer(p)
	if !s.hasShown {
		return
	}
	gen := s.cur
	if s.tun {
		gen = s.tunGen
	}
	if !s.shown.valid() || s.shown.gen != gen || s.shown.seq != s.curSeq || (!s.tun && s.cand != 0) {
		t.Fatalf("shown target %+v: %+v", s.shown, s)
	}
}

// TestReportWireRejection: a datagram that is not a report by the wire format (wrong type, or a
// report type at any other length) changes neither the controller nor the peer target; a
// report changes the controller, and only a tReportT reaches the peer target, which judges its
// metadata on its own (a refused target still leaves the controller's counters taken).
func TestReportWireRejection(t *testing.T) {
	a := newAdapt(20, 0, 10, defaultTarget)
	a.useShortTable(0.01, fuzzShortTable(20, 10))
	p := &peerTarget{}
	now := time.Unix(1_800_000_000, 0)
	buf := make([]byte, reportMax+8)
	fill := func(typ byte, e uint16, gen uint64, t int) {
		clear(buf)
		buf[0] = typ
		binary.BigEndian.PutUint16(buf[1:3], e)
		binary.BigEndian.PutUint16(buf[3:5], e/10) // 10% lost: a sample moves the estimate
		buf[7], buf[8], buf[9] = byte(t), 20, 10
		binary.BigEndian.PutUint64(buf[10:18], gen)
		binary.BigEndian.PutUint32(buf[18:22], uint32(e))
	}
	e := uint16(100)
	report := func() { // a real report, so the controller has a baseline and an estimate
		e += 100
		now = now.Add(100 * time.Millisecond)
		fill(tReport, e, 0, 0)
		routeReport(a, p, buf, reportLen, now)
	}
	report()
	report()
	if !a.fb.Valid() || a.short.Load() == nil {
		t.Fatal("controller has no estimate to keep")
	}
	for _, typ := range []byte{tReport, tReportT, tData, tParity, 0, 0xA6, 0xA9, 0xff} {
		for n := 0; n <= reportMax+8; n++ {
			report()
			e += 100 // counters that would move the estimate if taken
			now = now.Add(100 * time.Millisecond)
			fill(typ, e, 7, 4)
			aBefore, pBefore := snapAdapt(a), snapPeer(p)
			routeReport(a, p, buf, n, now)
			aAfter, pAfter := snapAdapt(a), snapPeer(p)
			switch {
			case !wireReport(buf, n):
				if isReport(buf, n) || aAfter != aBefore || pAfter != pBefore {
					t.Fatalf("type %#x length %d: not a report, but taken (controller %v, peer target %v)",
						typ, n, aAfter != aBefore, pAfter != pBefore)
				}
			case aAfter.last != now.UnixNano() || aAfter.fb == aBefore.fb:
				t.Fatalf("type %#x length %d: report not taken by the controller", typ, n)
			case typ == tReport && pAfter != pBefore:
				t.Fatalf("tReport changed the peer target: %+v -> %+v", pBefore, pAfter)
			case typ == tReportT && pAfter.accepted+pAfter.pending == pBefore.accepted+pBefore.pending:
				t.Fatalf("valid tReportT not taken by the peer target: %+v -> %+v", pBefore, pAfter)
			}
		}
	}
	// Metadata the peer target refuses (t over max) is still a report: the controller takes its
	// counters, and the peer target counts a rejection and changes nothing else.
	report()
	e += 100
	now = now.Add(100 * time.Millisecond)
	fill(tReportT, e, 7, 11)
	aBefore, pBefore := snapAdapt(a), snapPeer(p)
	routeReport(a, p, buf, reportTLen, now)
	aAfter, pAfter := snapAdapt(a), snapPeer(p)
	want := pBefore
	want.rej++
	if aAfter.last != now.UnixNano() || aAfter.fb == aBefore.fb || pAfter != want {
		t.Fatalf("refused target: controller taken %v, peer target %+v -> %+v", aAfter.last == now.UnixNano(), pBefore, pAfter)
	}
}

// ---------------------------------------------------------------- obfs wrapping

// FuzzObfsUnwrap checks unmask and unwrap, which run on every datagram that reaches a port with obfs,
// before anything else looks at it:
//   - on any bytes, any length and any least: the result is -1 or an inner length in [least,
//     n-3], -1 if n is outside [least+3, len(buf)], and nothing past buf[:n] is touched.
//   - unwrap accepts only fecfwd's own inner types, at least a report long.
//   - wrapPad then unmask gives back the inner packet, for every length and padding.
func FuzzObfsUnwrap(f *testing.F) {
	// mode, then: (0) buf length (u16), n (int16), least, bytes; (1) padding, inner bytes
	f.Add([]byte{0, 0, 40, 0, 40, 7})
	f.Add([]byte{0, 0, 3, 0, 3, 0, 0, 0, 0})
	f.Add([]byte{0, 0, 30, 0, 31, 0})      // n past the end
	f.Add([]byte{0, 0, 10, 0xff, 0xff, 0}) // n negative
	f.Add([]byte{0, 0, 200, 0, 120, 7, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10})
	f.Add([]byte{1, 0})
	f.Add([]byte{1, 15, tData, 0, 9, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23, 24, 25, 26})
	f.Add([]byte{1, 3, tReport, 0, 0, 0, 0, 0, 0})
	f.Add([]byte{1, 0, 0x37, 0, 0, 0, 0, 0, 0}) // not one of fecfwd's types
	f.Fuzz(func(t *testing.T, data []byte) {
		o := fuzzTunObfs()
		r := &fuzzIn{b: data}
		if r.byte()%2 == 0 {
			size := int(r.u16()) % 1600
			n := int(int16(r.u16())) // negative and past the end included
			if n >= 0 {
				n %= size + 8
			}
			least := int(r.byte()) % 64
			buf := r.bytes(size)
			orig := bytes.Clone(buf)
			for _, check := range []bool{false, true} {
				b := bytes.Clone(orig)
				var got, lo int
				if check {
					got, lo = o.unwrap(b, n), reportLen
				} else {
					got, lo = o.unmask(b, n, least), least
				}
				switch {
				case n < obfsPre+lo+1 || n > size:
					if got != -1 {
						t.Fatalf("n %d of %d bytes, least %d: got %d, want -1", n, size, lo, got)
					}
				case got != -1 && (got < lo || got > n-obfsPre-1):
					t.Fatalf("n %d, least %d: inner length %d", n, lo, got)
				}
				if got != -1 && check {
					if x := b[0]; x != tData && x != tParity && x != tReport && x != tReportT && x != tReportC {
						t.Fatalf("unwrap accepted inner type %#x", x)
					}
				}
				if n >= 0 && n < size && !bytes.Equal(b[n:], orig[n:]) {
					t.Fatalf("n %d: bytes past n changed", n)
				}
				if got == -1 && !check && !bytes.Equal(b, orig) { // unwrap may unmask, then refuse the type
					t.Fatalf("n %d, least %d: refused, but the buffer changed", n, lo)
				}
			}
			return
		}
		pad := int(r.byte()) % obfsMax
		inner := r.b[r.i:]
		dst := make([]byte, len(inner)+obfsOvh+1)
		w := o.wrapPad(dst, inner, pad)
		if len(w) != obfsPre+len(inner)+pad+1 {
			t.Fatalf("inner %d, padding %d: wire length %d", len(inner), pad, len(w))
		}
		b := bytes.Clone(w)
		if got := o.unmask(b, len(b), 0); got != len(inner) || !bytes.Equal(b[:got], inner) {
			t.Fatalf("inner %d, padding %d: unmask gave %d", len(inner), pad, got)
		}
		b = bytes.Clone(w)
		got := o.unwrap(b, len(b))
		ours := len(inner) >= reportLen && (inner[0] == tData || inner[0] == tParity || inner[0] == tReport || inner[0] == tReportT || inner[0] == tReportC)
		if ours && (got != len(inner) || !bytes.Equal(b[:got], inner)) || !ours && got != -1 {
			t.Fatalf("inner %d (type %#x), padding %d: unwrap gave %d", len(inner), inner[0:min(1, len(inner))], pad, got)
		}
	})
}

// FuzzClassReport feeds class reports (issue #82), valid or not, mixed with loss reports, to a
// controller with steering and short-target. m, the bounds and the estimate stay within their limits,
// and so do both corrections, whatever the counters say.
func FuzzClassReport(f *testing.F) {
	one := func(c ...byte) []byte { return append([]byte{0, 20, 1, 1}, c...) }
	f.Add(append(one(0, 1, 2, 3, 4, 5, 6, 7), one(9, 9, 9, 9, 9, 9, 9, 9)...))
	f.Add(append([]byte{1, 20, 1, 0xff, 0xff, 0, 0xff, 0xff}, one(0xff, 0xff, 0xff, 0, 0, 0, 0, 0)...))
	f.Fuzz(func(t *testing.T, data []byte) {
		r := &fuzzIn{b: data}
		a := newAdapt(20, 0, 10, defaultTarget)
		a.useShortTable(0.01, fuzzShortTable(20, 10))
		a.setSteer()
		now := time.Unix(1_800_000_000, 0)
		b := make([]byte, reportCLen)
		var e, l, u int
		for i := 0; r.more() && i < 400; i++ {
			op := r.byte()
			now = now.Add(time.Duration(op>>4) * 100 * time.Millisecond)
			b[0], b[1] = tReportC, r.byte()
			b[5], b[9] = r.byte(), r.byte()
			for j := 10; j < reportCLen; j += 4 {
				b[j+int(op)%4] = r.byte()
			}
			a.countMix(fm.SentBlock{K: int(b[10]) % 21, M: int(b[11]) % 11, Full: b[12]&1 == 0, Alone: b[12]&2 != 0, Floor: int(b[13]) % 11, Max: 10}, now)
			a.classReport(b, now, nil, 0)
			if op&1 == 0 {
				e, l, u = e+int(b[13]), l+int(b[13])/8, u+int(b[13])/16
				a.report(reportOf(e, l, u), now)
			}
			fuzzAdaptInvariants(t, a, now)
			if z := a.shortSteer.Z; !(math.Abs(z) < 2) {
				t.Fatalf("short blocks' correction %v", z)
			}
			if z := a.steer.Z; !(math.Abs(z) <= 10) {
				t.Fatalf("full blocks' correction %v", z)
			}
		}
	})
}
