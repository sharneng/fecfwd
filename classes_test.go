package main

import (
	"encoding/binary"
	"math"
	"math/rand/v2"
	"testing"
	"time"

	"golang.org/x/net/ipv4"

	fm "github.com/sharneng/fecfwd/internal/fecmodel"
)

// classLoop runs encoder, lossy channel, decoder, reports and controller over blocks of the given
// sizes, and counts what became of each block from what was really sent.
type classLoop struct {
	size  func() int           // data packets of the next block (k: closed by count, else by timeout)
	gap   func() time.Duration // time to the next block
	ch    channel
	steer bool
	cls   int // -report-classes at the receiver
	// -peer-max there, and whether the last packet was lost in a long run: blocks with such a
	// packet are left out of fullLost and shortFailed
	peerMax int
	inRun   func() bool
	warm    time.Duration
	dur     time.Duration
}

type classResult struct {
	fullLost, shortFailed, lost float64 // shares: data in full blocks lost, short blocks failed, all data lost
	parity, shortData, unk      float64 // parity per data packet, short blocks' data share, blocks of unknown size
	fullM, z, zs, zsMax         float64
	builds                      float64 // codecs built per second
	noPar                       float64 // share of data sent in short blocks without parity
}

func (l classLoop) run(t *testing.T, goal, eps float64) (r classResult) {
	const k, hi, minpar, seq0 = 20, 25, 2, 7
	defer func(s bool, g float64, c, mp int) { *fSteer, *fTarget, *fReportClasses, *fMinPar = s, g, c, mp }(*fSteer, *fTarget, *fReportClasses, *fMinPar)
	*fSteer, *fTarget, *fReportClasses, *fMinPar = l.steer, 100*goal, l.cls, minpar
	c := &clock{time.Unix(1e9, 0)}
	ep, dp := &pool{}, &pool{}
	a := adaptFor(k, 0, hi)
	a.setShortEps(eps)
	e := newEncoder(k, hi, seq0, ep, a)
	e.now, e.minpar = c.now, minpar
	d := newDecoder(dp)
	d.rep = newLossReport(l.peerMax)
	// Simulated minutes take seconds, and codecs are built within a budget per second: lift it, and
	// count what is built.
	d.cs.build = newWorkBudget(1e9, 1<<61)
	d.cs.build.updated = time.Now().Add(24 * time.Hour) // no refill: what is spent is what was built
	credit := d.cs.build.credit
	type block struct {
		k, m, got int
		cut       bool
	}
	var blocks []block
	var wire [][]byte
	emit := func(b []byte) {
		if b[0] == tParity {
			blocks[len(blocks)-1].m++
		}
		wire = append(wire, append([]byte(nil), b...))
	}
	type report struct {
		at  time.Time
		cls bool
		b   []byte
	}
	var reports []report
	out := func(p []byte) { blocks[binary.BigEndian.Uint32(p)].got++ }
	start, last := c.now().Add(l.warm), c.now()
	first := -1
	var u0 classTotals
	for c.now().Before(start.Add(l.dur)) {
		if first < 0 && !c.now().Before(start) {
			first, u0 = len(blocks), d.cls.n
		}
		n := l.size()
		for i := 0; i < n; i++ {
			if e.n == 0 {
				blocks = append(blocks, block{})
			}
			blocks[len(blocks)-1].k++
			b := ep.get()
			binary.BigEndian.PutUint32(b[hdrLen:], uint32(len(blocks)-1))
			e.add(b, 100, emit)
		}
		if e.n > 0 {
			e.flush(emit)
		}
		ep.release()
		for _, w := range wire {
			if l.ch(0) {
				if l.inRun != nil && l.inRun() {
					blocks[binary.BigEndian.Uint32(w[1:])-seq0].cut = true
				}
				continue
			}
			x := dp.get()
			copy(x, w)
			if !d.packet(x, len(w), out) {
				dp.put(x)
			}
			dp.release()
		}
		wire = wire[:0]
		c.step(l.gap())
		if c.now().Sub(last) >= reportEvery {
			last = c.now()
			cb, rb := make([]byte, reportCLen), make([]byte, reportMax)
			if l.cls > 0 {
				d.buildClasses(cb, nil, 0)
				if rand.Float64() >= 0.15 { // the report path loses too
					reports = append(reports, report{last.Add(230 * time.Millisecond), true, cb})
				}
			}
			d.encodeReport(rb)
			if rand.Float64() >= 0.15 {
				reports = append(reports, report{last.Add(230 * time.Millisecond), false, rb})
			}
		}
		for len(reports) > 0 && !reports[0].at.After(c.now()) {
			if x := reports[0]; x.cls {
				a.classReport(x.b, c.now(), nil, 0)
			} else {
				a.takeShare(c.now())
				a.report(x.b, c.now())
				r.zsMax = max(r.zsMax, a.shortSteer.Z)
			}
			reports = reports[1:]
		}
	}
	var data, par, full, fl, short, sb, sf, fullB float64
	for _, b := range blocks[first:max(first, len(blocks)-2*holdBlocks)] {
		lost := float64(b.k - b.got)
		data += float64(b.k)
		par += float64(b.m)
		r.lost += lost
		if b.m == 0 && b.k < k {
			r.noPar += float64(b.k)
		}
		if b.cut {
			continue
		}
		if b.k == k {
			full += float64(b.k)
			fl += lost
			fullB++
			r.fullM += float64(b.m)
		} else {
			short += float64(b.k)
			sb++
			if lost > 0 {
				sf++
			}
		}
	}
	div := func(a, b float64) float64 { return a / max(1, b) }
	n := d.cls.n
	r.fullLost, r.shortFailed, r.lost, r.parity, r.shortData = div(fl, full), div(sf, sb), div(r.lost, data), div(par, data), div(short, data)
	r.fullM, r.noPar = div(r.fullM, fullB), div(r.noPar, data)
	r.unk = div(float64(n[4]-u0[4]), float64(len(blocks)-first))
	r.builds = float64((credit-d.cs.build.credit)/time.Duration(codecWork(1, 1))) / (l.warm + l.dur).Seconds()
	if d.codecLimited > 0 {
		t.Errorf("%d repairs skipped for want of a codec", d.codecLimited)
	}
	r.z, r.zs = a.steer0(), a.shortSteer.Z
	return r
}

func (a *adapt) steer0() float64 {
	if a.steer == nil {
		return 0
	}
	return a.steer.Z
}

// Block sizes as recorded on a link of about 3,000 packets/s at -timeout 4ms (#82): at full load,
// a fifth to two fifths of the data in full blocks, most of the rest in blocks of 13 to 19.
func bulkSizes() int {
	switch x := rand.IntN(100); {
	case x < 27:
		return 20
	case x < 87:
		return 13 + rand.IntN(7)
	default:
		return 4 + rand.IntN(9)
	}
}

func quietSizes() int { return 1 + rand.IntN(1+rand.IntN(4)) }

// withRuns adds a run of 40 to 400 lost packets, about every 10,000.
func withRuns(ch channel) channel {
	left := 0
	return func(o float64) bool {
		if left > 0 {
			left--
			return true
		}
		if rand.IntN(10000) == 0 {
			left = 40 + rand.IntN(360)
		}
		return ch(o)
	}
}

// With class reports (issue #82), -steer holds full blocks to -target and short blocks to
// -shorteps, each measured on the blocks really sent.
func TestSteerClasses(t *testing.T) {
	if testing.Short() {
		t.Skip("slow")
	}
	bulk := func() time.Duration { return 5 * time.Millisecond }
	quiet := func() time.Duration { return time.Duration(rand.IntN(20)) * time.Millisecond }
	random := func(p float64) func() channel { return func() channel { return randomLoss(p) } }
	for _, c := range []struct {
		name      string
		size      func() int
		gap       func() time.Duration
		ch        func() channel
		goal, eps float64
		tol       float64 // over the goal
	}{
		{"bulk, random 15%", bulkSizes, bulk, random(0.15), 0.02, 0.02, 1.25},
		{"bulk, random 15%", bulkSizes, bulk, random(0.15), 0.02, 0.01, 1.25},
		{"bulk, random 8%", bulkSizes, bulk, random(0.08), 0.01, 0.01, 1.25},
		{"bulk, uneven 13%", bulkSizes, bulk, func() channel { return uneven(0.13) }, 0.02, 0.02, 1.25},
		{"bulk, 10%, long runs", bulkSizes, bulk, func() channel { return withRuns(randomLoss(0.1)) }, 0.03, 0.03, 1.5},
		{"quiet, random 15%", quietSizes, quiet, random(0.15), 0.02, 0.02, 1.25},
		{"quiet, uneven 13%", quietSizes, quiet, func() channel { return uneven(0.13) }, 0.02, 0.02, 1.25},
		// Only small blocks: the bound of the largest size is nothing to go by.
		{"small and full, 15%", func() int { return []int{3, 4, 5, 20}[rand.IntN(4)] }, bulk, random(0.15), 0.02, 0.02, 1.25},
		// The full blocks need no parity, the short ones do.
		{"quiet, 1%, strict short", quietSizes, quiet, random(0.01), 0.02, 0.001, 1.25},
		{"bulk, 1%, strict short", bulkSizes, bulk, random(0.01), 0.02, 0.001, 1.6},
	} { // long runs are lost whatever the parity, and few make up most of the loss: less exact
		t.Run(c.name, func(t *testing.T) {
			var off classResult
			for _, mode := range []string{"off", "steer", "classes"} {
				l := classLoop{size: c.size, gap: c.gap, ch: c.ch(), steer: mode != "off", warm: time.Minute, dur: 5 * time.Minute, cls: 20}
				if mode != "classes" {
					l.cls = 0
				}
				r := l.run(t, c.goal, c.eps)
				t.Logf("%-20s goals %.0f/%.1f%% %-7s full lost %.2f%%, short failed %.2f%% | all lost %.2f%%, parity %.0f%%, full m %.1f, Z %.1f, x%.2f | short data %.0f%%, unknown blocks %.2f%%, no parity %.2f%%, codecs built %.1f/s",
					c.name, 100*c.goal, 100*c.eps, mode, 100*r.fullLost, 100*r.shortFailed, 100*r.lost, 100*r.parity, r.fullM, r.z, math.Exp(r.zs), 100*r.shortData, 100*r.unk, 100*r.noPar, r.builds)
				if mode == "off" {
					off = r
				}
				if mode != "classes" {
					continue
				}
				near := func(what string, got, goal, lo float64) {
					if got > c.tol*goal || got < lo*goal {
						t.Errorf("%s: %.2f%%, goal %.1f%%", what, 100*got, 100*goal)
					}
				}
				if c.name == "bulk, 1%, strict short" { // full blocks: without parity, 1% is lost
					if r.fullM > 0.5 {
						t.Errorf("full blocks' m %.2f", r.fullM)
					}
					near("short blocks failed", r.shortFailed, c.eps, 0)
				} else if r.shortData < 1 {
					near("data lost in full blocks", r.fullLost, c.goal, 0.75)
					near("short blocks failed", r.shortFailed, c.eps, 0.7)
				} else { // no full block tells what those would need: a short one keeps at least its share of the model's m
					near("short blocks failed", r.shortFailed, c.eps, 0)
				}
				if r.parity >= off.parity && c.eps >= c.goal/2 {
					t.Errorf("parity %.0f%%, not steered %.0f%%", 100*r.parity, 100*off.parity)
				}
				if r.noPar > 0 {
					t.Errorf("%.2f%% of the data sent without parity", 100*r.noPar)
				}
			}
		})
	}
}

// A receiver's class counters: by size, what can't be told apart, and packets that arrive late.
func TestClassCount(t *testing.T) {
	defer func(n int) { *fReportClasses = n }(*fReportClasses)
	*fReportClasses = 4
	p := &pool{}
	d := newDecoder(p)
	send := func(typ byte, seq uint32, idx, k, m int) {
		b := p.get()
		b[0], b[5] = typ, byte(idx)
		binary.BigEndian.PutUint32(b[1:5], seq)
		if typ == tData {
			binary.BigEndian.PutUint16(b[6:8], 10)
		} else {
			b[6], b[7] = byte(k), byte(m)
		}
		if n := hdrLen + 10 + 2*int(b2i(typ == tParity)); !d.packet(b, n, func([]byte) {}) {
			p.put(b)
		}
	}
	block := func(seq uint32, k, m int, got ...int) {
		for _, i := range got {
			if i < k {
				send(tData, seq, i, 0, 0)
			} else {
				send(tParity, seq, i, k, m)
			}
		}
	}
	block(0, 4, 2, 0, 1, 2, 3, 4, 5) // full, whole
	block(1, 4, 2, 0, 1, 4)          // full, 2 lost
	block(2, 3, 2, 0, 3)             // short, failed
	block(3, 3, 2, 0, 1, 2, 3)       // short, whole
	block(4, 4, 2, 0, 3)             // no parity, but its last packet: full, 2 lost
	block(5, 4, 2, 0, 2)             // no parity: 3 packets as far as one can tell, 1 lost
	// 6: lost whole, sized like 5
	block(7, 4, 0, 0)
	for s := uint32(8); s < 8+holdBlocks; s++ {
		block(s, 4, 0, 0)
	}
	want := func(w [fm.NClass]uint32) {
		t.Helper()
		if d.cls.c != w {
			t.Fatalf("counters %v, want %v", d.cls.c, w)
		}
	}
	want([fm.NClass]uint32{12, 4, 2, 1, 3, 2, 7, 4})
	block(1, 4, 2, 2) // late: one of two
	block(2, 3, 2, 1)
	want([fm.NClass]uint32{12, 3, 2, 1, 3, 2, 7, 4})
	block(2, 3, 2, 2) // now whole
	block(5, 4, 2, 1)
	block(2, 3, 2, 2) // a duplicate changes nothing
	want([fm.NClass]uint32{12, 3, 2, 0, 3, 1, 7, 3})
	if d.unrecovered-d.lateData != 3+3 {
		t.Fatalf("unrecovered %d late %d", d.unrecovered, d.lateData)
	}

	r := fm.ClassReport{K: 20, Gen: 0x01020304, Seq: 7, C: [fm.NClass]uint32{1, 2, 3, 4, 5, 6, 1 << 31, 1<<32 - 1}}
	b := make([]byte, reportCLen)
	putClassReport(b, &r)
	if got := readClassReport(b); got != r || !isClassReport(b, len(b)) || isReport(b, len(b)) {
		t.Fatalf("read back %+v, want %+v", got, r)
	}
	// What a peer without -report-classes does with it: bad, and nothing else.
	bad := d.bad
	if validFrame(b, len(b)) || d.packet(b, len(b), func([]byte) { t.Fatal("delivered") }) || d.bad != bad+1 {
		t.Fatal("a class report passed as a data or parity packet")
	}
}

func b2i(b bool) byte {
	if b {
		return 1
	}
	return 0
}

// Without class reports, or for another block size, or once they stop, -steer does what it did.
func TestClassesFallback(t *testing.T) {
	for _, tc := range []string{"other k", "stopped", "no -shorteps"} {
		t.Run(tc, func(t *testing.T) {
			eps := 0.02
			if tc == "no -shorteps" {
				eps = 0
			}
			mk := func() *adapt {
				a := newAdapt(20, 0, 25, 0.02)
				a.setShortEps(eps)
				a.setSteer()
				return a
			}
			a, ref := mk(), mk()
			now := time.Unix(1e9, 0)
			b := make([]byte, reportCLen)
			var e, l, u int
			for i := 0; i < 600; i++ {
				now = now.Add(reportEvery)
				e, l, u = e+300, l+30, u+rand.IntN(6)
				k := 20
				if tc == "other k" {
					k = 10
				}
				if tc != "stopped" {
					putClassReport(b, &fm.ClassReport{K: k, Gen: 1, Seq: uint32(i + 1), C: [fm.NClass]uint32{uint32(100 * i), uint32(9 * i), uint32(7 * i), uint32(i)}})
					a.classReport(b, now, nil, 0)
				}
				a.report(reportOf(e, l, u), now)
				ref.report(reportOf(e, l, u), now)
				if a.cur.Load() != ref.cur.Load() || a.steer.Z != ref.steer.Z || a.shortBound(15, now) != ref.shortBound(15, now) {
					t.Fatalf("report %d: m %d, without class reports %d", i, a.cur.Load(), ref.cur.Load())
				}
			}
		})
	}
}

// Class reports through an authenticated TUN link, with and without -k: the client seals them
// ahead of the loss report and the hub reads them back; the hub's reach the client's controller,
// and a hub restart ends the old hub's.
func TestClassReportTun(t *testing.T) {
	defer func(a *tunTransport, n int) { tunAuth, *fReportClasses = a, n }(tunAuth, *fReportClasses)
	*fReportClasses = 20
	for _, withK := range []bool{false, true} {
		freshPeer(t)
		p := newTunObfsPeers(t, tunGCM)
		p.handshake(t)
		if !withK {
			p.c.ob, p.s.ob = nil, nil
		}
		tunAuth = p.c
		a := newAdapt(20, 0, 25, 0.02)
		a.setShortEps(0.02)
		a.setSteer()
		up := &tunBatchCapture{limit: 1 << 30}
		x := &rxPath{d: newDecoder(&pool{}), a: a, rw: newWriter(sock{}, nil), rb: make([]byte, reportMax), cb: make([]byte, reportCLen), ra: p.cAddr}
		x.rw.bw = &tunWireWriter{t: p.c, bw: up, ob: p.c.ob}
		send := func(b []byte, now time.Time) {
			cap := &tunBatchCapture{limit: 1}
			w := &tunWireWriter{t: p.s, bw: cap, ob: p.s.ob}
			if n, err := w.WriteBatch([]ipv4.Message{{Buffers: [][]byte{b}}}, 0); n != 1 || err != nil {
				t.Fatalf("hub send: %d, %v", n, err)
			}
			buf := make([]byte, bufSize)
			n := copy(buf, cap.packets[0])
			x.batch([]ipv4.Message{{N: n, Addr: p.sAddr}}, [][]byte{buf}, now, 0, func([]byte) {}, func(int, bool) bool { return true })
		}
		// Down: the hub's class reports.
		now := p.now
		a.countMix(fm.SentBlock{K: 10, M: 2, Max: 25}, now)
		cls := func(gen, seq, data uint32) {
			b := make([]byte, reportCLen)
			putClassReport(b, &fm.ClassReport{K: 20, Gen: gen, Seq: seq, C: [fm.NClass]uint32{data, data / 10}})
			send(b, now)
		}
		cls(1, 1, 0)
		cls(1, 2, 100)
		if s, ok := a.classes.Take(now); !ok || s.FullData != 100 || s.FullLost != 10 {
			t.Fatalf("-k %v: the client's controller got %+v, %v", withK, s, ok)
		}
		p.c.remoteInstance.Store(p.s.instance ^ 0xFF) // the hub restarts
		cls(2, 1, 500)
		cls(1, 3, 900)
		cls(2, 2, 520)
		if s, ok := a.classes.Take(now); !ok || s.FullData != 20 {
			t.Fatalf("-k %v: after a restart %+v, %v", withK, s, ok)
		}
		// Up: a data packet makes the client report.
		up.packets = nil
		send(pipeWire(1, -1)[0], now)
		x.rw.flush()
		if len(up.packets) != 2 {
			t.Fatalf("-k %v: %d packets sent, want a class report and a report", withK, len(up.packets))
		}
		for i, w := range up.packets {
			n := p.s.openWire(w, len(w), p.cAddr, now)
			if i == 0 && (!isClassReport(w, n) || readClassReport(w).K != 20 || readClassReport(w).Seq != 1) || i == 1 && !isReport(w, n) {
				t.Fatalf("-k %v: packet %d: %x", withK, i, w[:max(0, n)])
			}
		}
	}
}

// Class reports that stop take the short blocks' own correction with them within 2 s, although
// unchanged loss reports go on. A short block opened just before that still gets parity.
func TestClassesExpire(t *testing.T) {
	c := &clock{time.Unix(1e9, 0)}
	a := newAdapt(20, 0, 25, 0.02)
	a.setShortEps(0.001)
	a.setSteer()
	p := &pool{}
	e := newEncoder(20, 25, 1, p, a)
	e.now, e.minpar = c.now, 2
	var data, par int
	emit := func(b []byte) {
		if b[0] == tParity {
			par++
		} else {
			data++
		}
	}
	add := func() { e.add(p.get(), 100, emit) }
	cls := func(seq uint32) {
		b := make([]byte, reportCLen)
		putClassReport(b, &fm.ClassReport{K: 20, Gen: 1, Seq: seq})
		a.classReport(b, c.now(), nil, 0)
	}
	n := 0
	for i := 0; i < 600; i++ { // 1% loss: no parity for full blocks, some for short ones
		c.step(reportEvery)
		n += 300
		cls(uint32(i + 1))
		a.report(reportOf(n, n/100, 0), c.now())
	}
	if a.target(c.now()) != 0 || !a.shortAlone(c.now()) {
		t.Fatalf("m %d, short blocks alone %v", a.target(c.now()), a.shortAlone(c.now()))
	}
	scaled := a.short.Load().own
	for i := 0; i < 30; i++ { // idle: neither counts anything new
		c.step(reportEvery)
		cls(uint32(601 + i))
		a.report(reportOf(n, n/100, 0), c.now())
	}
	if !a.shortAlone(c.now()) || a.short.Load().own == scaled {
		t.Fatal("expired while class reports came")
	}
	last := c.now()
	for c.now().Sub(last) < reportsLost-50*time.Millisecond {
		c.step(50 * time.Millisecond)
		a.report(reportOf(n, n/100, 0), c.now())
	}
	add() // opened just before
	add()
	for i := 0; i < 5; i++ {
		c.step(50 * time.Millisecond)
		if i < 4 && c.now().Sub(last) > reportsLost && a.shortAlone(c.now()) {
			t.Fatal("still alone, before the next report")
		}
		a.report(reportOf(n, n/100, 0), c.now())
	}
	got := a.short.Load()
	a.publishShort(a.fb.Est, false, c.now())
	if got.own != 0 || got.m != a.short.Load().m {
		t.Fatal("the bound still has the class reports' correction")
	}
	p0 := par
	e.flush(emit)
	if data != 2 || par < p0+2 {
		t.Fatalf("opened before: %d data, %d parity", data, par)
	}
	p0 = par
	add() // opened after: a single packet without parity, as without class reports
	if data != 3 || par != p0 || e.n != 0 {
		t.Fatalf("opened after: %d data, %d waiting", data, e.n)
	}
	cls(700)
	cls(701)
	n += 300
	a.report(reportOf(n, n/100, 0), c.now())
	if !a.shortAlone(c.now()) {
		t.Fatal("not alone after class reports returned")
	}
}

// Between that expiry and the next loss report of any kind, short blocks already close by the
// bound without the correction: one opened with parity for full blocks, and one opened on its own.
func TestClassesExpireAtClose(t *testing.T) {
	for _, m := range []int{0, 1} {
		c := &clock{time.Unix(1e9, 0)}
		a := newAdapt(20, 0, 25, 0.02)
		a.setShortEps(0.001)
		a.setSteer()
		a.fb.Est, a.shortSteer.Z = 0.03, 1.6
		b := make([]byte, reportCLen)
		putClassReport(b, &fm.ClassReport{K: 20, Gen: 1, Seq: 1})
		a.classReport(b, c.now(), nil, 0)
		a.publishShort(a.shortSteer.Loss(a.fb.Est), true, c.now())
		a.cur.Store(int32(m))
		c.step(1950 * time.Millisecond)
		a.last.Store(c.now().UnixNano())
		a.confirmShort(c.now())
		plain, own := a.shortMin(3, 0.03), a.shortMin(3, a.shortSteer.Loss(0.03))
		if own <= plain || plain < 2 {
			t.Fatalf("bounds %d and %d: nothing to tell apart", own, plain)
		}
		p, par := &pool{}, 0
		e := newEncoder(20, 25, 1, p, a)
		e.now, e.minpar = c.now, 1
		emit := func(b []byte) {
			if b[0] == tParity {
				par++
			}
		}
		for _, late := range []time.Duration{0, 60 * time.Millisecond} {
			par = 0
			for range 3 {
				e.add(p.get(), 100, emit)
			}
			c.step(late)
			e.flush(emit)
			if want := map[bool]int{true: plain, false: own}[late > 0]; par != want {
				t.Errorf("m %d, closed %v later: %d parity, want %d", m, late, par, want)
			}
		}
	}
}
