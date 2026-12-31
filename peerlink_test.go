package main

import (
	"math/rand/v2"
	"path/filepath"
	"slices"
	"testing"
	"time"

	fm "github.com/sharneng/fecfwd/internal/fecmodel"
	tf "github.com/sharneng/fecfwd/internal/tracefmt"
	"golang.org/x/net/ipv4"
)

// What a session knows of its peer, and what the reports do while that changes (issue #93).

func wantPeer(t *testing.T, what string, d *decoder, k, max int) {
	t.Helper()
	if d.peer.k != k || d.peer.max != max || d.cls.k != k || d.rep.limit != 2*max {
		t.Fatalf("%s: k %d max %d (classes by %d, limit %d), want %d and %d", what, d.peer.k, d.peer.max, d.cls.k, d.rep.limit, k, max)
	}
}

// Only accepted reports with a rising sequence count, in UDP mode a new generation only once
// confirmed. They hold for 10 seconds, and an old one doesn't bring back what expired.
func TestPeerLink(t *testing.T) {
	d := newDecoder(&pool{})
	now := time.Now()
	rep := func(gen uint64, seq uint32, k, max int) {
		b := metaReport(1, 0, 0, 0, k, max, gen, seq)
		d.tick(now, 0)
		d.peerReport(b, len(b), now)
	}
	wait := func(dt time.Duration) { now = now.Add(dt); d.tick(now, 0) }

	wantPeer(t, "at the start", d, 0, 0)
	d.peerReport(reportOf(1, 0, 0), reportLen, now)
	wantPeer(t, "a tReport", d, 0, 0)
	rep(1, 5, 20, 25)
	wantPeer(t, "a candidate", d, 0, 0)
	rep(1, 6, 20, 25)
	wantPeer(t, "confirmed", d, 20, 25)

	wait(9 * time.Second)
	rep(1, 6, 20, 10)  // repeated
	rep(1, 4, 20, 10)  // old
	rep(1, 7, 1, 10)   // k too small
	rep(1, 7, 20, 250) // too many shards
	rep(0, 7, 20, 10)  // no generation
	rep(1, 0, 20, 10)  // no sequence
	wantPeer(t, "after reports that don't count", d, 20, 25)
	wait(time.Second)
	wantPeer(t, "10 s after the last that did", d, 20, 25)
	wait(time.Millisecond)
	wantPeer(t, "after that", d, 0, 0)

	rep(1, 6, 20, 25)
	rep(1, 3, 20, 25)
	wantPeer(t, "delayed reports after it expired", d, 0, 0)
	rep(1, 7, 20, 25)
	wantPeer(t, "a new one", d, 20, 25)
	wait(9 * time.Second)
	rep(1, 8, 20, 25)
	wait(9 * time.Second)
	wantPeer(t, "refreshed", d, 20, 25)

	// The peer restarts, with other values.
	rep(2, 1, 10, 12)
	wantPeer(t, "an unfamiliar generation", d, 0, 0)
	rep(1, 9, 20, 25)
	wantPeer(t, "the old one meanwhile", d, 0, 0)
	rep(2, 2, 10, 12)
	wantPeer(t, "confirmed", d, 10, 12)
	rep(1, 10, 20, 25)
	wantPeer(t, "delayed from before the restart", d, 10, 12)

	// Its packets show the restart too: nothing is known until its next report.
	d.restart()
	wantPeer(t, "a new sender", d, 0, 0)
	rep(2, 3, 10, 12)
	wantPeer(t, "its next report", d, 10, 12)

	// A peer that sends no parity: there is no limit to judge by, but its k is good.
	rep(2, 4, 20, 0)
	wantPeer(t, "max 0", d, 20, 0)
}

// The measurement's -peer-max 0: k is used, the limit not.
func TestPeerLinkKeepLongRuns(t *testing.T) {
	t.Cleanup(setConf(func(s *settings) { s.keepLongRuns = true }))
	d := newDecoder(&pool{})
	d.setPeer(20, 25)
	if d.peer.max != 25 || d.cls.k != 20 || d.rep.limit != 0 {
		t.Fatalf("max %d, classes by %d, limit %d", d.peer.max, d.cls.k, d.rep.limit)
	}
}

// The ignored options are still checked, and named; only an explicit -peer-max 0 does something.
func TestIgnoredOptions(t *testing.T) {
	const c = "-c -l 127.0.0.1:0 -r 127.0.0.1:9 "
	for _, x := range []struct {
		args string
		want []string
		keep bool
	}{
		{"", nil, false},
		{"-peer-max 0", nil, true},
		{"-peer-max 25", []string{"-peer-max"}, false},
		{"-report-target=false -report-classes 20 -peer-max 0", []string{"-report-classes", "-report-target"}, true},
	} {
		s, err := parseArgs(c + x.args)
		if err != nil || !slices.Equal(s.ignored, x.want) || s.keepLongRuns != x.keep {
			t.Errorf("%q: %v, ignored %v, all loss %v", x.args, err, s.ignored, s.keepLongRuns)
		}
	}
}

// Each session of a server goes by its own peer's reports.
func TestPeerLinkSessions(t *testing.T) {
	freshPeer(t)
	now := time.Now()
	a, b := &session{d: newDecoder(&pool{})}, &session{d: newDecoder(&pool{})}
	for seq := uint32(1); seq <= 2; seq++ {
		for _, x := range []struct {
			s      *session
			gen    uint64
			k, max int
		}{{a, 1, 20, 25}, {b, 2, 10, 5}} {
			r := metaReport(1, 0, 0, 0, x.k, x.max, x.gen, seq)
			x.s.takeReport(r, len(r), now, 0)
		}
	}
	wantPeer(t, "one", a.d, 20, 25)
	wantPeer(t, "the other", b.d, 10, 5)
	a.d.tick(now.Add(peerFor+1), 0)
	wantPeer(t, "one expired", a.d, 0, 0)
	wantPeer(t, "the other after it", b.d, 10, 5)
	c := a.d.counts()
	c.add(b.d.counts())
	if c.peer != (peerCount{1, 10, 5}) {
		t.Fatalf("in the stats: %+v", c.peer)
	}
}

// TUN: the transport says which instance is the peer. Reports of another one, and packets that
// fail authentication, change nothing.
func TestPeerLinkTun(t *testing.T) {
	defer func(a *tunTransport) { tunAuth = a }(tunAuth)
	freshPeer(t)
	p := newTunObfsPeers(t, tunGCM)
	p.handshake(t)
	tunAuth = p.c
	x := &rxPath{d: newDecoder(&pool{}), rw: newWriter(sock{}, nil), rb: make([]byte, reportMax), cb: make([]byte, reportCLen), ra: p.cAddr}
	x.rw.bw = discard{}
	send := func(b []byte, spoil bool) {
		cap := &tunBatchCapture{limit: 1}
		w := &tunWireWriter{t: p.s, bw: cap, ob: p.s.ob}
		if n, err := w.WriteBatch([]ipv4.Message{{Buffers: [][]byte{b}}}, 0); n != 1 || err != nil {
			t.Fatalf("send: %d, %v", n, err)
		}
		buf := make([]byte, bufSize)
		n := copy(buf, cap.packets[0])
		if spoil {
			buf[n-1] ^= 1
		}
		x.batch([]ipv4.Message{{N: n, Addr: p.sAddr}}, [][]byte{buf}, p.now, 0, func([]byte) {}, func(int, bool) bool { return true })
	}
	hub := p.s.instance
	send(metaReport(1, 0, 0, 0, 20, 25, hub, 1), true)
	wantPeer(t, "not authentic", x.d, 0, 0)
	send(metaReport(1, 0, 0, 0, 20, 25, hub+1, 1), false)
	wantPeer(t, "another instance", x.d, 0, 0)
	send(metaReport(1, 0, 0, 0, 20, 25, hub, 1), false)
	wantPeer(t, "the hub's", x.d, 20, 25)
	send(metaReport(1, 0, 0, 0, 10, 5, hub, 2), true)
	wantPeer(t, "not authentic, later", x.d, 20, 25)

	p.c.remoteInstance.Store(hub + 7) // the hub restarts
	send(metaReport(1, 0, 0, 0, 20, 25, hub, 3), false)
	wantPeer(t, "the old hub's after a restart", x.d, 0, 0)
	send(metaReport(1, 0, 0, 0, 10, 5, hub+7, 1), false)
	wantPeer(t, "the new hub's first", x.d, 10, 5)
}

// Runs by a brute-force model: the limit that was in force when the accounting reached a run's
// first shard decides whether the reports leave it out, whatever changes later. What the reports
// said at every step adds up to that, without a jump.
func TestLimitChanges(t *testing.T) {
	const k, m = 20, 10
	r := rand.New(rand.NewPCG(5, 6))
	leftOut, none, changed := 0, 0, 0
	for round := range 60 {
		s := newLossSim(t, 0)
		var rb [reportLen]byte
		var fbE, fbL int
		report := func() {
			s.d.encodeReport(rb[:])
			e, l := int(rb[1])<<8|int(rb[2]), int(rb[3])<<8|int(rb[4])
			de, dl := (e-fbE)&0xffff, (l-fbL)&0xffff
			if de > 4000 || dl > de {
				t.Fatalf("round %d: a report adds %d expected, %d lost", round, de, dl)
			}
			fbE, fbL = e, l
		}
		var lost []bool // every shard sent, in order
		limits := map[int]int{}
		left := 0
		for n := range 400 {
			if n > 0 && r.IntN(12) == 0 {
				max := []int{0, 5, 10, 25}[r.IntN(4)]
				if max == 0 {
					s.d.setPeer(0, 0)
				} else {
					s.d.setPeer(k, max)
				}
				limits[int(s.d.top-1000)-holdBlocks+1] = 2 * max // the next block to be accounted
			}
			s.block(k, m, func(i int) bool {
				if left == 0 && n >= 2 && n < 300 && r.IntN(200) == 0 {
					left = 1 + r.IntN(90)
				}
				x := left > 0
				left = max(left-1, 0)
				lost = append(lost, x)
				return x
			})
			if n%5 == 0 {
				report()
			}
		}
		var want longRuns
		total, limit, runLimit := 0, 0, 0
		// The open run: its shards in blocks partly seen, its blocks never seen, and all shards it is
		// charged. A block is as large as it showed, one never seen as the last one, and for the
		// limit as the smaller of its neighbours.
		inRun, seen, gaps, charged := false, 0, 0, 0
		lastN, size := 1, 0
		for n := -holdBlocks; n < 400-holdBlocks; n++ {
			if l, ok := limits[n]; ok {
				if limit = l; inRun && l != runLimit {
					changed++
				}
			}
			if n < 0 {
				continue
			}
			b := lost[n*(k+m) : (n+1)*(k+m)]
			show := k + m
			if !slices.Contains(b[k:], false) {
				for show = k; show > 0 && b[show-1]; show-- {
				}
			}
			if show == 0 {
				if !inRun {
					inRun, runLimit = true, limit
				}
				gaps++
				charged += lastN
				total += lastN
				continue
			}
			for i := range show {
				if b[i] {
					if !inRun {
						inRun, runLimit = true, limit
					}
					seen++
					charged++
					total++
				} else if inRun {
					switch long := seen + gaps*min(size, show); {
					case runLimit > 0 && long > runLimit:
						want.runs++
						want.shards += uint64(charged)
						leftOut++
					case long > 10:
						none++
					}
					inRun, seen, gaps, charged = false, 0, 0, 0
				}
			}
			lastN, size = show, show
		}
		l := &s.d.rep
		if l.out.runs != want.runs || l.out.shards != want.shards || l.lost != uint64(total)-want.shards || l.open {
			t.Fatalf("round %d: left out %+v, lost %d; want %+v of %d", round, l.out, l.lost, want, total)
		}
	}
	if leftOut < 100 || none < 100 || changed < 50 {
		t.Fatalf("%d runs left out, %d longer ones reported, %d limits changed in a run", leftOut, none, changed)
	}
}

// A run that is open while the values expire ends by the old limit; the ones after it are
// reported, and late packets of each take back only what a report had.
func TestLimitExpiresInRun(t *testing.T) {
	s := newLossSim(t, 0)
	d := s.d
	t0 := time.Now()
	b := metaReport(1, 0, 0, 0, 20, 10, 1, 1)
	d.peerReport(b, len(b), t0)
	b = metaReport(1, 0, 0, 0, 20, 10, 1, 2)
	d.peerReport(b, len(b), t0)
	s.blocks(3, 20, 10)
	long := s.seq
	s.block(20, 10, all)
	s.blocks(holdBlocks-1, 20, 10)
	s.seq++ // the long run's block is accounted by the next one, whose first shard doesn't show its end
	s.send(s.seq-1, 20, 10, 0)
	l := &d.rep
	if !l.held() || l.shards != 30 {
		t.Fatalf("no open run: %+v", l.out)
	}
	exp := l.expected
	d.tick(t0.Add(peerFor+time.Second), 0)
	if l.limit != 0 || !l.held() || l.expected != exp {
		t.Fatalf("expiry: limit %d, held %v, expected %d of %d", l.limit, l.held(), l.expected, exp)
	}
	s.send(long, 20, 10, 3) // late, while it is open
	for i := 1; i < 30; i++ {
		s.send(s.seq-1, 20, 10, i)
	}
	second := s.seq
	s.block(20, 10, all) // unknown now: reported
	s.settle(20, 10)
	if l.out != (longRuns{1, 30, 20}) || l.lost != 30 {
		t.Fatalf("left out %+v, lost %d late %d", l.out, l.lost, l.late)
	}
	late := l.late
	s.send(long, 20, 10, 4) // of the run left out, after the values expired
	if l.late != late {
		t.Fatal("a packet of the run left out was taken back from the reports")
	}
	s.send(second, 20, 10, 4)
	if l.late != late+1 {
		t.Fatal("a packet of the reported run wasn't")
	}
	b = metaReport(1, 0, 0, 0, 20, 10, 1, 3)
	d.peerReport(b, len(b), t0.Add(peerFor+2*time.Second))
	s.send(second, 20, 10, 5)
	if l.late != late+2 {
		t.Fatal("nor once the max was known again")
	}
	checkLossReport(t, d)
}

// The class counters go on when the same k returns. Another k starts them again: what was held for
// an open run, and late packets of blocks from before, don't get into the new ones.
func TestClassGenerations(t *testing.T) {
	s := newLossSim(t, 0)
	d := s.d
	d.setPeer(20, 10)
	s.blocks(3, 20, 10)
	bad := s.seq
	s.block(20, 10, func(i int) bool { return i < 15 })
	s.settle(20, 10)
	gen, c := d.cls.gen, d.cls.c
	if c[fm.FullLost] != 15 {
		t.Fatalf("counters %v", c)
	}
	d.setPeer(0, 0)
	s.blocks(5, 20, 10)
	if d.cls.c != c {
		t.Fatalf("counted without a k: %v", d.cls.c)
	}
	s.send(bad, 20, 10, 1)
	if c[fm.FullLost]--; d.cls.c != c {
		t.Fatalf("a late packet while unknown: %v", d.cls.c)
	}
	d.setPeer(20, 12)
	s.blocks(5, 20, 10)
	if c[fm.FullData] += 5 * 20; d.cls.c != c || d.cls.gen != gen {
		t.Fatalf("the same k again: %v, want %v", d.cls.c, c)
	}

	// An open run, then another k.
	s.blocks(holdBlocks, 20, 10)
	s.block(20, 10, all)
	s.blocks(holdBlocks-1, 20, 10)
	s.seq++
	s.send(s.seq-1, 20, 10, 0)
	if d.cls.held[fm.NClass] != 1 {
		t.Fatalf("held %v", d.cls.held)
	}
	d.setPeer(10, 10)
	s.regen = true
	if d.cls.gen == gen || d.cls.c != [fm.NClass]uint32{} || d.cls.held != (classTotals{}) || d.cls.seq != 0 {
		t.Fatalf("another k: %+v", d.cls)
	}
	s.send(bad, 20, 10, 2)
	s.settle(10, 10)
	s.settle(10, 10)
	for i, v := range d.cls.c {
		if (i == fm.FullLost || i == fm.ShortFailed || i == fm.UnkFailed) && int32(v) < 0 {
			t.Fatalf("counters %v", d.cls.c)
		}
	}
	if d.cls.c[fm.FullData] == 0 || d.cls.c[fm.FullLost] != 0 {
		t.Fatalf("counters %v", d.cls.c)
	}
}

// The receiver's trace has the limit where it changes, and at the start of each file.
func TestPeerMaxTrace(t *testing.T) {
	tr := startTracer(t, 4)
	s := tr.newStream("client", "rx", "l", "r", 0)
	d := newDecoder(&pool{})
	d.peer.tr = s
	at := func(us int64) { d.peer.trT = us }
	s.rec(&tf.Record{Kind: tf.KRxData}, 0)
	at(10)
	d.setPeer(20, 25)
	at(20)
	d.setPeer(20, 25)
	d.setPeer(10, 25) // the limit stays
	at(30)
	d.setPeer(0, 0)
	at(40)
	d.setPeer(20, 7)
	s.rec(&tf.Record{Kind: tf.KRxData}, traceRotateAt+50) // the next file
	at(traceRotateAt + 60)
	d.setPeer(0, 0)
	tr.stop()
	fs := files(t, tr.dir)
	if len(fs) != 2 {
		t.Fatalf("%d files", len(fs))
	}
	slices.Sort(fs)
	type ev struct{ at, max, n uint32 }
	want := map[int][]ev{0: {{10, 25, 1}, {30, 0, 2}, {40, 7, 3}}, 1: {{10, 0, 4}}}
	for _, p := range fs {
		f, err := tf.ReadFile(p)
		if err != nil {
			t.Fatal(err)
		}
		var got []ev
		for _, r := range f.Records {
			if r.Kind == tf.KEvent && r.Idx == tf.EvPeerMax {
				got = append(got, ev{r.Time, r.A(), r.B})
			}
		}
		start := tf.LearnedMax{}
		if f.Header.Part == 1 {
			start = tf.LearnedMax{Max: 7, Changes: 3}
		}
		if f.Header.PeerMax != 0 || f.Header.Learned == nil || *f.Header.Learned != start || !slices.Equal(got, want[f.Header.Part]) {
			t.Errorf("%s: starts with %+v, then %v, want %+v and %v", filepath.Base(p), f.Header.Learned, got, start, want[f.Header.Part])
		}
	}
}
