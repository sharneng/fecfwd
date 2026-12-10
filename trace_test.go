package main

import (
	"encoding/binary"
	"errors"
	"math/rand/v2"
	"net"
	"os"
	"path/filepath"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	tf "github.com/sharneng/fecfwd/internal/tracefmt"
	"github.com/sharneng/fecfwd/internal/tracejoin"
)

// startTracer runs a tracer writing into a temp dir; the caller stops it.
func startTracer(t *testing.T, chunks int) *tracer {
	t.Helper()
	tr := newTracer(t.TempDir(), "lab", chunks, 0)
	tr.freeSpace = func(string) (int64, error) { return 1 << 40, nil }
	go tr.run()
	return tr
}

func files(t *testing.T, dir string) []string {
	t.Helper()
	m, err := filepath.Glob(filepath.Join(dir, "*.bin"))
	if err != nil {
		t.Fatal(err)
	}
	return m
}

func globBin(t *testing.T, dir string) []string { t.Helper(); return files(t, dir) }

func records(t *testing.T, dir string, stream string) []tf.Record {
	t.Helper()
	var out []tf.Record
	for _, p := range files(t, dir) {
		f, err := tf.ReadFile(p)
		if err != nil {
			t.Fatal(err)
		}
		if f.Header.Stream == stream {
			out = append(out, f.Records...)
		}
	}
	return out
}

// inner builds a plain fecfwd packet: data (payload n bytes) or parity of a k+m block.
func inner(parity bool, seq uint32, idx, k, m byte, n int) []byte {
	b := make([]byte, hdrLen+n)
	b[0] = tData
	if parity {
		b[0] = tParity
		b[6], b[7] = k, m
	} else {
		binary.BigEndian.PutUint16(b[6:8], uint16(n))
	}
	binary.BigEndian.PutUint32(b[1:5], seq)
	b[5] = idx
	return b
}

// simulate sends blocks of k data + m parity from a client tx stream to a server rx stream,
// dropping packets for which drop returns true, and returns the IDs dropped. Packets are spaced
// 100 µs apart from µs start, and arrive 500 µs after they are sent.
func simulate(tr *tracer, tx, rx *stream, blocks, k, m int, start int64, drop func() bool) map[uint64]bool {
	dropped := map[uint64]bool{}
	seq := uint32(0xfffffff0) // wraps: sequence order is modular
	at := start
	ok := []byte{0}
	for b := 0; b < blocks; b++ {
		for i := 0; i < k+m; i++ {
			p := inner(i >= k, seq, byte(i), byte(k), byte(m), 100)
			var mt txMeta
			mt.set(p, len(p))
			tx.traceSent([]txMeta{mt}, ok, at, at+5) // one send call per packet, at its time
			if drop() {
				dropped[uint64(seq)<<8|uint64(i)] = true
			} else {
				r := rxRecord(p, len(p), len(p))
				rx.rec(&r, at+500)
			}
			at += 100
		}
		tx.rec(&tf.Record{Kind: tf.KBlockClose, Seq: seq, Idx: byte(k), H0: byte(m)}, at)
		seq++
	}
	return dropped
}

func TestTraceJoinExactLoss(t *testing.T) {
	tr := startTracer(t, 32)
	tx := tr.newStream("client", "tx", "0.0.0.0:1", "192.0.2.1:2", 0)
	rx := tr.newStream("server", "rx", "192.0.2.1:2", "198.51.100.1:3", 1)
	tx.rec(&tf.Record{Kind: tf.KEvent, Idx: tf.EvOpen}, 0)
	rx.rec(&tf.Record{Kind: tf.KEvent, Idx: tf.EvOpen}, 0)
	rng := rand.New(rand.NewPCG(1, 2))
	const blocks, k, m = 2000, 20, 4
	dropped := simulate(tr, tx, rx, blocks, k, m, 1000, func() bool { return rng.Float64() < 0.1 })
	end := int64(1000 + blocks*(k+m)*100)
	// Both ends keep recording well past the last packet (+ grace) before closing.
	rx.rec(&tf.Record{Kind: tf.KReportTx}, end+3e6)
	tx.rec(&tf.Record{Kind: tf.KReportRx}, end+3e6)
	tr.stop()

	sets, err := tracejoin.Load(files(t, tr.dir))
	if err != nil {
		t.Fatal(err)
	}
	pairs, probs, err := tracejoin.MakePairs(sets, nil)
	if err != nil || len(probs) != 0 || len(pairs) != 1 {
		t.Fatalf("pairs %d problems %+v err %v", len(pairs), probs, err)
	}
	r := tracejoin.Join(pairs[0], 2e6)
	if got := r.Count[tracejoin.Lost]; got != len(dropped) {
		t.Errorf("lost %d, injected %d", got, len(dropped))
	}
	if r.Count[tracejoin.Unknown] != 0 || r.Count[tracejoin.Delivered] != blocks*(k+m)-len(dropped) {
		t.Errorf("counts %v", r.Count)
	}
	for _, p := range r.Packets {
		if (p.Outcome == tracejoin.Lost) != dropped[uint64(p.Seq)<<8|uint64(p.Idx)] {
			t.Fatalf("packet %d/%d: %v", p.Seq, p.Idx, p.Outcome)
		}
	}
	// FEC: brute force over the injected drops.
	want := 0
	for b := 0; b < blocks; b++ {
		seq := uint32(0xfffffff0) + uint32(b)
		got, dataLost := 0, 0
		for i := 0; i < k+m; i++ {
			if !dropped[uint64(seq)<<8|uint64(i)] {
				got++
			} else if i < k {
				dataLost++
			}
		}
		if got < k {
			want += dataLost
		}
	}
	if r.DataUnrecovered != want || r.DataJudged != blocks*k {
		t.Errorf("unrecovered %d of %d, want %d of %d", r.DataUnrecovered, r.DataJudged, want, blocks*k)
	}
	// The parity-floor replay with no floor (and full blocks, which no floor changes) is the join.
	for _, n := range []int{0, 3} {
		f := tracejoin.Floor(r, tracejoin.Setting{BK: k, Max: m, N: n}, tracejoin.EitherLost)
		if f.Unrecovered != float64(r.DataUnrecovered) || f.BlocksLost != float64(r.BlocksLost) || f.Blocks != r.Blocks || f.DataJudged != r.DataJudged || f.Raised != 0 {
			t.Errorf("floor %d: %+v, join unrecovered %d blocks lost %d of %d", n, f, r.DataUnrecovered, r.BlocksLost, r.Blocks)
		}
	}
}

// A receiver that stops mid-file (killed: no close event, file cut mid-record) leaves the packets
// it could no longer have seen unknown, not lost.
func TestTraceJoinTruncatedRx(t *testing.T) {
	tr := startTracer(t, 32)
	tx := tr.newStream("client", "tx", "0.0.0.0:1", "192.0.2.1:2", 0)
	rx := tr.newStream("server", "rx", "192.0.2.1:2", "198.51.100.1:3", 1)
	rng := rand.New(rand.NewPCG(3, 4))
	const blocks, k, m = 3000, 20, 2
	simulate(tr, tx, rx, blocks, k, m, 1000, func() bool { return rng.Float64() < 0.05 })
	tx.rec(&tf.Record{Kind: tf.KReportRx}, int64(1000+blocks*(k+m)*100)+3e6)
	tr.stop()

	var rxPath string
	for _, p := range files(t, tr.dir) {
		f, _ := tf.ReadFile(p)
		if f.Header.Stream == "rx" {
			rxPath = p
		}
	}
	full, err := os.ReadFile(rxPath)
	if err != nil {
		t.Fatal(err)
	}
	cut := len(full) * 6 / 10
	cut -= cut % tf.RecordLen
	cut += 7 // mid-record
	if err := os.WriteFile(rxPath, full[:cut], 0o644); err != nil {
		t.Fatal(err)
	}
	rf, _ := tf.ReadFile(rxPath)
	if !rf.Partial {
		t.Fatal("cut file not partial")
	}
	last := rf.Header.BaseWallNS/1000 + int64(rf.Records[len(rf.Records)-1].Time)

	sets, _ := tracejoin.Load(files(t, tr.dir))
	pairs, probs, _ := tracejoin.MakePairs(sets, nil)
	if len(pairs) != 1 || len(probs) != 0 {
		t.Fatalf("pairs %d problems %+v", len(pairs), probs)
	}
	const grace = 2e6
	r := tracejoin.Join(pairs[0], grace)
	if r.Count[tracejoin.Unknown] == 0 {
		t.Fatal("no unknown packets after the receiver stopped")
	}
	for _, p := range r.Packets {
		if p.Outcome == tracejoin.Lost && p.TX+r.MinDelay+grace > last {
			t.Fatalf("packet sent %d µs before the receiver stopped called lost", last-p.TX)
		}
		if p.Outcome == tracejoin.Unknown && p.TX+r.MinDelay+grace <= last-1000 {
			t.Fatalf("packet sent well before the receiver stopped called unknown")
		}
	}
}

// writeSet writes a raw trace file (one part).
func writeSet(t *testing.T, dir string, h tf.Header, recs []tf.Record) {
	t.Helper()
	b := tf.EncodeHeader(&h)
	var r [tf.RecordLen]byte
	for i := range recs {
		recs[i].Put(r[:])
		b = append(b, r[:]...)
	}
	name := filepath.Join(dir, h.StreamID()[len(h.StreamID())-2:]+"-"+h.Start+"-"+h.Role+".bin")
	if err := os.WriteFile(name, b, 0o644); err != nil {
		t.Fatal(err)
	}
}

func TestTraceJoinPairing(t *testing.T) {
	dir := t.TempDir()
	hdr := func(role, stream, start string, seq0 uint32) (tf.Header, []tf.Record) {
		h := tf.Header{Version: tf.Version, Role: role, Leg: "lab", Dir: "up", Stream: stream, Host: role,
			PID: 1, Start: start, FEC: "20:0", BaseWallNS: 1e15}
		var recs []tf.Record
		kind := byte(tf.KTxData)
		if stream == "rx" {
			kind = tf.KRxData
		}
		for i := uint32(0); i < 1000; i++ {
			recs = append(recs, tf.Record{Kind: kind, Seq: seq0 + i, Len: 100, Time: i * 100})
		}
		return h, recs
	}
	// Two client processes whose sequence ranges overlap, one server receiving.
	h1, r1 := hdr("client", "tx", "a", 500)
	h2, r2 := hdr("client", "tx", "b", 500)
	h3, r3 := hdr("server", "rx", "c", 500)
	writeSet(t, dir, h1, r1)
	writeSet(t, dir, h2, r2)
	writeSet(t, dir, h3, r3)
	sets, err := tracejoin.Load(files(t, dir))
	if err != nil {
		t.Fatal(err)
	}
	pairs, probs, _ := tracejoin.MakePairs(sets, nil)
	if len(pairs) != 0 || len(probs) != 1 || len(probs[0].Candidates) != 2 {
		t.Fatalf("ambiguous: want one problem with 2 candidates, got pairs %d problems %+v", len(pairs), probs)
	}
	// The operator names the pair: accepted once verified.
	pairs, probs, err = tracejoin.MakePairs(sets, []string{h1.StreamID() + "=" + h3.StreamID()})
	if err != nil || len(pairs) != 1 || !pairs[0].Explicit || len(probs) != 0 {
		t.Fatalf("explicit: pairs %+v problems %+v err %v", pairs, probs, err)
	}
	// An explicit pair whose IDs don't match is rejected, not trusted.
	dir2 := t.TempDir()
	h4, r4 := hdr("client", "tx", "d", 900_000)
	writeSet(t, dir2, h4, r4)
	writeSet(t, dir2, h3, r3)
	sets, _ = tracejoin.Load(files(t, dir2))
	pairs, probs, _ = tracejoin.MakePairs(sets, []string{h4.StreamID() + "=" + h3.StreamID()})
	if len(pairs) != 0 || len(probs) != 1 {
		t.Fatalf("bad explicit pair: pairs %d problems %+v", len(pairs), probs)
	}
}

func TestTraceRotationAndClose(t *testing.T) {
	tr := startTracer(t, 8)
	s := tr.newStream("server", "tx", "l", "r", 7)
	s.rec(&tf.Record{Kind: tf.KTxData, Seq: 1}, 10)
	s.rec(&tf.Record{Kind: tf.KTxData, Seq: 2}, tf.MaxSpanUS+20) // past the hour: a new file
	s.rec(&tf.Record{Kind: tf.KTxData, Seq: 3}, tf.MaxSpanUS+30)
	tr.stop()
	fs := files(t, tr.dir)
	if len(fs) != 2 {
		t.Fatalf("%d files, want 2", len(fs))
	}
	parts := map[int]*tf.File{}
	for _, p := range fs {
		f, _ := tf.ReadFile(p)
		parts[f.Header.Part] = f
	}
	p0, p1 := parts[0], parts[1]
	if p0 == nil || p1 == nil || len(p0.Records) != 2 || p0.Records[1].Idx != tf.EvPartEnd || p1.Header.PrevRecords != 2 ||
		p1.Records[0].Seq != 2 || p1.Records[0].Time != 0 {
		t.Fatalf("parts: %+v %+v", p0, p1)
	}
	last := p1.Records[len(p1.Records)-1]
	if last.Kind != tf.KEvent || last.Idx != tf.EvClose {
		t.Fatalf("last record %+v, want close", last)
	}
	if p1.Header.BaseWallNS-p0.Header.BaseWallNS != (tf.MaxSpanUS+10)*1000 {
		t.Fatalf("bases %d %d", p0.Header.BaseWallNS, p1.Header.BaseWallNS)
	}
}

// With every buffer in flight, records are dropped and counted; a gap event with the count and
// the interval follows once a buffer is free. Nothing blocks.
func TestTraceGap(t *testing.T) {
	tr := newTracer(t.TempDir(), "lab", 4, 0)
	tr.freeSpace = func(string) (int64, error) { return 1 << 40, nil }
	s := tr.newStream("client", "rx", "l", "r", 0)
	per := traceChunk / tf.RecordLen
	done := make(chan struct{})
	go func() {
		for i := 0; i < 4*per+100; i++ { // 4 chunks fill; the writer isn't running: 100 dropped
			s.rec(&tf.Record{Kind: tf.KRxData, Seq: uint32(i)}, int64(i))
		}
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("recording blocked with no buffer free")
	}
	go tr.run()
	for deadline := time.Now().Add(5 * time.Second); len(tr.free) == 0; time.Sleep(time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatal("writer never freed a buffer")
		}
	}
	s.rec(&tf.Record{Kind: tf.KRxData, Seq: 9999}, int64(4*per+1000))
	tr.stop()
	var gap *tf.Record
	n := 0
	recs := records(t, tr.dir, "rx")
	for i := range recs {
		if recs[i].Kind == tf.KRxData {
			n++
		}
		if recs[i].Kind == tf.KEvent && recs[i].Idx == tf.EvGap {
			gap = &recs[i]
		}
	}
	if gap == nil || gap.A() != 100 || gap.Time != uint32(4*per+1000) {
		t.Fatalf("gap %+v", gap)
	}
	// The file's base is the first record (time 0): the hole runs from the first drop to the
	// record that found a buffer again.
	if from, to, _ := gap.Hole(); from != int64(4*per) || to != int64(4*per+1000) {
		t.Fatalf("gap hole %d..%d", from, to)
	}
	if n != 4*per+1 {
		t.Fatalf("%d records kept, want %d", n, 4*per+1)
	}
}

func TestTraceSuspendResume(t *testing.T) {
	tr := startTracer(t, 8)
	s := tr.newStream("client", "tx", "l", "r", 0)
	s.rec(&tf.Record{Kind: tf.KTxData, Seq: 1}, 100)
	tr.suspended.Store(tf.SuspendLowSpace)
	for i := 0; i < 10; i++ {
		s.rec(&tf.Record{Kind: tf.KTxData, Seq: 2}, int64(200+i))
	}
	tr.suspended.Store(0)
	s.rec(&tf.Record{Kind: tf.KTxData, Seq: 3}, 5000)
	tr.stop()
	recs := records(t, tr.dir, "tx")
	var kinds []string
	for _, r := range recs {
		k := tf.KindName(r.Kind)
		if r.Kind == tf.KEvent {
			k = tf.EventName(r.Idx)
		}
		kinds = append(kinds, k)
	}
	want := []string{"tx-data", "suspend", "resume", "tx-data", "close"}
	if len(kinds) != len(want) {
		t.Fatalf("records %v, want %v", kinds, want)
	}
	for i := range want {
		if kinds[i] != want[i] {
			t.Fatalf("records %v, want %v", kinds, want)
		}
	}
	sus, res := recs[1], recs[2] // times are µs after the file base (the first record, at 100)
	from, to, _ := res.Hole()
	if sus.A() != tf.SuspendLowSpace || sus.Time != 100 || res.A() != 10 || res.Time != 4900 || from != 100 || to != 4900 {
		t.Fatalf("suspend %+v resume %+v hole %d..%d", sus, res, from, to)
	}
	if c := recs[4]; c.A() != 10 {
		t.Fatalf("close says %d dropped, want 10", c.A())
	}
}

func TestTraceFreeSpaceFloor(t *testing.T) {
	tr := newTracer(t.TempDir(), "lab", 8, 1<<30)
	tr.freeSpace = func(string) (int64, error) { return 1 << 20, nil }
	go tr.run()
	s := tr.newStream("client", "tx", "l", "r", 0)
	s.rec(&tf.Record{Kind: tf.KTxData}, 1)
	s.mu.Lock()
	s.submit(false)
	s.mu.Unlock()
	for deadline := time.Now().Add(5 * time.Second); tr.suspended.Load() != tf.SuspendLowSpace; time.Sleep(time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatal("not suspended below the free-space floor")
		}
	}
	tr.stop()
}

func TestTraceErrClass(t *testing.T) {
	for _, c := range []struct {
		err  error
		want byte
	}{
		{&net.OpError{Op: "write", Err: os.NewSyscallError("sendmmsg", syscall.ECONNREFUSED)}, tf.ErrConnRefused},
		{syscall.ENETUNREACH, tf.ErrUnreachable},
		{syscall.EHOSTUNREACH, tf.ErrUnreachable},
		{syscall.ENOBUFS, tf.ErrNoBufs},
		{syscall.EPERM, tf.ErrPerm},
		{errors.New("other"), tf.ErrOther},
	} {
		if g := errClass(c.err); g != c.want {
			t.Errorf("%v: class %d, want %d", c.err, g, c.want)
		}
	}
}

// Send failures are recorded per packet, not as line loss.
func TestTraceSendFailed(t *testing.T) {
	tr := startTracer(t, 8)
	tx := tr.newStream("client", "tx", "l", "r", 0)
	var metas []txMeta
	for i := 0; i < 3; i++ {
		p := inner(false, 5, byte(i), 0, 0, 10)
		var m txMeta
		m.set(p, len(p))
		metas = append(metas, m)
	}
	tx.traceSent(metas, []byte{0, tf.ErrUnreachable, 0}, 20, 30)
	tr.stop()
	recs := records(t, tr.dir, "tx")
	if len(recs) != 5 || recs[1].Outcome != tf.OutFailed || recs[1].Code != tf.ErrUnreachable ||
		recs[0].Outcome != tf.OutSent || recs[3].Kind != tf.KBatch || recs[3].A() != 3 || recs[3].Idx != 1 || recs[3].B != 10 {
		t.Fatalf("records %+v", recs)
	}
}

// RX records carry what's needed to replay the decoder's validation: the inner length, the
// header bytes, and the decoder's verdict.
func TestTraceRxValidation(t *testing.T) {
	d := newDecoder(&pool{})
	out := func([]byte) {}
	feed := func(b []byte) tf.Record {
		r := rxRecord(b, len(b), len(b)+3)
		bad, dups, stale := d.bad, d.dups, d.stale
		d.packet(b, len(b), out)
		r.Code = rxCode(bad, dups, stale, d)
		return r
	}
	ok := inner(false, 1, 0, 0, 0, 50)
	if r := feed(ok); r.Code != tf.RxOK || r.Kind != tf.KRxData || r.Len != uint16(hdrLen+50) || r.H0 != 0 || r.H1 != 50 {
		t.Fatalf("ok: %+v", r)
	}
	if r := feed(inner(false, 1, 0, 0, 0, 50)); r.Code != tf.RxDup {
		t.Fatalf("dup: %+v", r)
	}
	badLen := inner(false, 1, 1, 0, 0, 50)
	binary.BigEndian.PutUint16(badLen[6:8], 49) // length field disagrees with the datagram
	if r := feed(badLen); r.Code != tf.RxBad || r.Len != uint16(hdrLen+50) || r.H1 != 49 {
		t.Fatalf("bad length: %+v", r)
	}
	par := inner(true, 1, 21, 20, 2, 52)
	feed(par)
	odd := inner(true, 1, 20, 20, 2, 40) // parity of the same block, a different size
	if r := feed(odd); r.Code != tf.RxBad || r.Kind != tf.KRxParity || r.Len != uint16(hdrLen+40) {
		t.Fatalf("inconsistent parity: %+v", r)
	}
	if r := rxRecord(nil, -1, 2058); r.Kind != tf.KRxOther || r.Len != 2058 {
		t.Fatalf("unwrap failed: %+v", r)
	}
}

// Per-packet cost of tracing a sent packet (queue meta + record after the send call).
func BenchmarkTraceTx(b *testing.B) {
	tr := newTracer(b.TempDir(), "bench", 32, 0)
	tr.freeSpace = func(string) (int64, error) { return 1 << 40, nil }
	go tr.run()
	tx := tr.newStream("client", "tx", "l", "r", 0)
	p := inner(false, 1, 0, 0, 0, 1300)
	metas := make([]txMeta, 64)
	failed := make([]byte, 64)
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i += 64 {
		for j := range metas {
			metas[j].set(p, len(p)+10)
		}
		now := tr.now()
		tx.traceSent(metas, failed, now, now)
	}
	b.StopTimer()
	tr.stop()
}

// waitIdle hands every partly filled chunk to the writer and waits until it has written them all.
func waitIdle(t *testing.T, tr *tracer) {
	t.Helper()
	tr.flushAll()
	for deadline := time.Now().Add(5 * time.Second); len(tr.free) < cap(tr.free); time.Sleep(time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatal("writer never caught up")
		}
	}
}

func rxCoverage(t *testing.T, dir string) []tracejoin.Interval {
	t.Helper()
	sets, err := tracejoin.Load(files(t, dir))
	if err != nil {
		t.Fatal(err)
	}
	for _, s := range sets {
		if s.Kind() == "rx" {
			return s.Coverage()
		}
	}
	t.Fatal("no rx set")
	return nil
}

func covered(iv []tracejoin.Interval, at int64) bool {
	for _, x := range iv {
		if x.From <= at && at < x.To {
			return true
		}
	}
	return false
}

// A chunk the writer fails (here mid-write, leaving a torn file) must show up as a hole, not as
// packets that never arrived: packet 1 is written, packet 2's chunk fails, the disk recovers
// before packet 3. The join then calls 2 unknown, 1 and 3 delivered.
func TestTraceWriteFailure(t *testing.T) {
	tr := startTracer(t, 8)
	tx := tr.newStream("client", "tx", "l", "r", 0)
	rx := tr.newStream("server", "rx", "r", "c", 1)
	var fail atomic.Bool
	tr.failWrite = func(h *tf.Header) (int, error) {
		if h.Stream == "rx" && fail.Load() {
			return 7, syscall.EIO // a torn record
		}
		return 0, nil
	}
	send := func(seq uint32, at int64) {
		p := inner(false, seq, 0, 0, 0, 100)
		var m txMeta
		m.set(p, len(p))
		tx.traceSent([]txMeta{m}, []byte{0}, at, at)
		r := rxRecord(p, len(p), len(p))
		rx.rec(&r, at+500)
	}
	send(1, 1e6)
	waitIdle(t, tr)
	fail.Store(true)
	send(2, 2e6)
	waitIdle(t, tr)
	fail.Store(false)
	send(3, 3e6)
	waitIdle(t, tr)
	tx.rec(&tf.Record{Kind: tf.KReportRx}, 10e6)
	rx.rec(&tf.Record{Kind: tf.KReportTx}, 10e6)
	tr.stop()

	base := tr.t0.UnixMicro()
	cov := rxCoverage(t, tr.dir)
	if covered(cov, base+2e6+500) || !covered(cov, base+3e6+500) {
		t.Fatalf("coverage %v (base %d)", cov, base)
	}
	var ends int
	for _, r := range records(t, tr.dir, "rx") {
		if r.Kind == tf.KEvent && r.Idx == tf.EvPartEnd {
			ends++
		}
	}
	if ends != 0 {
		t.Fatalf("the abandoned file has a part-end event")
	}
	sets, _ := tracejoin.Load(files(t, tr.dir))
	pairs, probs, _ := tracejoin.MakePairs(sets, nil)
	if len(pairs) != 1 || len(probs) != 0 {
		t.Fatalf("pairs %d problems %+v", len(pairs), probs)
	}
	r := tracejoin.Join(pairs[0], 0.5e6)
	got := map[uint32]tracejoin.Outcome{}
	for _, p := range r.Packets {
		got[p.Seq] = p.Outcome
	}
	if got[1] != tracejoin.Delivered || got[2] != tracejoin.Unknown || got[3] != tracejoin.Delivered {
		t.Fatalf("outcomes %v", got)
	}
}

// A stall that starts before the hourly rotation and ends after it keeps both endpoints: the end
// of the old file is not counted as recorded, and the new file is from where recording resumed.
func TestTraceGapAcrossRotation(t *testing.T) {
	tr := newTracer(t.TempDir(), "lab", 4, 0)
	tr.freeSpace = func(string) (int64, error) { return 1 << 40, nil }
	s := tr.newStream("server", "rx", "l", "r", 1)
	s.rec(&tf.Record{Kind: tf.KRxData, Seq: 1}, 0)
	s.mu.Lock()
	s.submit(false) // to the (not yet running) writer
	s.mu.Unlock()
	var held []*chunk
	for len(tr.free) > 0 {
		held = append(held, <-tr.free) // the writer is stalled: no buffer free
	}
	const hour = tf.MaxSpanUS
	s.rec(&tf.Record{Kind: tf.KRxData, Seq: 2}, hour-100) // dropped: the gap starts
	s.rec(&tf.Record{Kind: tf.KRxData, Seq: 3}, hour+100) // a new file, still dropped
	for _, c := range held {
		tr.free <- c
	}
	s.rec(&tf.Record{Kind: tf.KRxData, Seq: 4}, hour+200) // recorded, after the gap event
	s.rec(&tf.Record{Kind: tf.KRxData, Seq: 5}, hour+300)
	go tr.run()
	tr.stop()
	base := tr.t0.UnixMicro()
	cov := rxCoverage(t, tr.dir)
	for _, c := range []struct {
		at   int64
		want bool
	}{{hour - 200, true}, {hour - 101, true}, {hour - 50, false}, {hour + 150, false}, {hour + 250, true}} {
		if covered(cov, base+c.at) != c.want {
			t.Errorf("µs %d: covered %v, want %v (coverage %v, base %d)", c.at, !c.want, c.want, cov, base)
		}
	}
}

// FEC is judged only on blocks whose every packet has a TX record: k=2, m=1, data 0's TX record
// lost in a gap, data 1 delivered, the parity lost. Data 0's fate is unknowable, so the block is
// not judged (it was: one block, one data packet, nothing unrecovered). A block with no
// block-close (its size unknown) isn't judged either, nor is one with m records short.
func TestTraceJoinIncompleteBlock(t *testing.T) {
	dir := t.TempDir()
	h := func(role, stream string) tf.Header {
		return tf.Header{Version: tf.Version, Role: role, Leg: "lab", Dir: "up", Stream: stream, Host: role,
			PID: 1, Start: "s", FEC: "2:1", BaseWallNS: 1e15}
	}
	gap := tf.HoleRecord(tf.EvGap, 1, 900, 1100, 1100)
	gap.Time = 1100
	tx := []tf.Record{
		{Kind: tf.KEvent, Idx: tf.EvOpen, Time: 0},
		// block 10: data 0 in the gap
		gap,
		{Kind: tf.KTxData, Seq: 10, Idx: 1, Len: 100, Time: 1200},
		{Kind: tf.KBlockClose, Seq: 10, Idx: 2, H0: 1, Time: 1200},
		{Kind: tf.KTxParity, Seq: 10, Idx: 2, Len: 100, Time: 1300},
		// block 11: complete, data 0 lost, rebuilt from parity
		{Kind: tf.KTxData, Seq: 11, Idx: 0, Len: 100, Time: 2000},
		{Kind: tf.KTxData, Seq: 11, Idx: 1, Len: 100, Time: 2100},
		{Kind: tf.KBlockClose, Seq: 11, Idx: 2, H0: 1, Time: 2100},
		{Kind: tf.KTxParity, Seq: 11, Idx: 2, Len: 100, Time: 2200},
		// block 12: no block-close
		{Kind: tf.KTxData, Seq: 12, Idx: 0, Len: 100, Time: 3000},
		{Kind: tf.KTxData, Seq: 12, Idx: 1, Len: 100, Time: 3100},
		// block 13: complete, two lost: data 1 unrecovered
		{Kind: tf.KTxData, Seq: 13, Idx: 0, Len: 100, Time: 4000},
		{Kind: tf.KTxData, Seq: 13, Idx: 1, Len: 100, Time: 4100},
		{Kind: tf.KBlockClose, Seq: 13, Idx: 2, H0: 1, Time: 4100},
		{Kind: tf.KTxParity, Seq: 13, Idx: 2, Len: 100, Time: 4200},
		{Kind: tf.KReportRx, Time: 5_000_000},
	}
	rx := []tf.Record{
		{Kind: tf.KRxData, Seq: 10, Idx: 1, Len: 100, Time: 1250},
		{Kind: tf.KRxData, Seq: 11, Idx: 1, Len: 100, Time: 2150},
		{Kind: tf.KRxParity, Seq: 11, Idx: 2, Len: 100, Time: 2250},
		{Kind: tf.KRxData, Seq: 12, Idx: 0, Len: 100, Time: 3050},
		{Kind: tf.KRxData, Seq: 12, Idx: 1, Len: 100, Time: 3150},
		{Kind: tf.KRxData, Seq: 13, Idx: 0, Len: 100, Time: 4050},
		{Kind: tf.KReportTx, Time: 5_000_000},
	}
	writeSet(t, dir, h("client", "tx"), tx)
	writeSet(t, dir, h("server", "rx"), rx)
	sets, err := tracejoin.Load(files(t, dir))
	if err != nil {
		t.Fatal(err)
	}
	pairs, probs, _ := tracejoin.MakePairs(sets, nil)
	if len(pairs) != 1 || len(probs) != 0 {
		t.Fatalf("pairs %d problems %+v", len(pairs), probs)
	}
	r := tracejoin.Join(pairs[0], 1000)
	if r.Blocks != 2 || r.DataJudged != 4 || r.BlocksLost != 1 || r.DataUnrecovered != 1 {
		t.Fatalf("blocks %d judged data %d, lost blocks %d unrecovered %d; want 2, 4, 1, 1",
			r.Blocks, r.DataJudged, r.BlocksLost, r.DataUnrecovered)
	}
	for _, p := range r.Packets {
		want := p.Seq == 11 || p.Seq == 13
		if !p.Parity && p.Judged != want {
			t.Errorf("block %d data %d: judged %v", p.Seq, p.Idx, p.Judged)
		}
	}
}

// Review of #15: a failure found only after the stream has moved on, even after it has closed.
// Packet 1 is written in part A; packets 2 and 3 are queued in separate chunks of A; 2's chunk
// fails after 7 bytes; packet 4 goes into part B and the stream closes; only then is 3's chunk
// (abandoned with A) taken from the queue, and B written. Nothing about 3 reaches the disk, yet 3
// must come out unknown: A, lacking a part-end event, proves recording only to packet 1.
func TestTraceQueuedFailureAtClose(t *testing.T) {
	tr := newTracer(t.TempDir(), "lab", 16, 0)
	tr.freeSpace = func(string) (int64, error) { return 1 << 40, nil }
	var fail atomic.Bool
	tr.failWrite = func(h *tf.Header) (int, error) {
		if h.Stream == "rx" && fail.Load() {
			return 7, syscall.EIO
		}
		return 0, nil
	}
	files := map[*stream]*openFile{}
	writeOne := func() { tr.writeChunk(files, <-tr.work) } // the test is the writer
	tx := tr.newStream("client", "tx", "l", "r", 0)
	rx := tr.newStream("server", "rx", "r", "c", 1)
	recv := func(seq uint32, at int64) {
		p := inner(false, seq, 0, 0, 0, 100)
		var m txMeta
		m.set(p, len(p))
		tx.traceSent([]txMeta{m}, []byte{0}, at-500, at-500)
		r := rxRecord(p, len(p), len(p))
		rx.rec(&r, at)
		rx.mu.Lock()
		rx.submit(false) // a chunk per packet
		rx.mu.Unlock()
	}
	recv(1, 1e6)
	writeOne() // A: packet 1
	recv(2, 2e6)
	recv(3, 3e6)
	fail.Store(true)
	writeOne() // A: packet 2, torn
	fail.Store(false)
	recv(4, 4e6) // B
	rx.rec(&tf.Record{Kind: tf.KReportTx}, 10e6)
	rx.close()
	tx.rec(&tf.Record{Kind: tf.KReportRx}, 10e6)
	tx.close()
	for len(tr.work) > 0 {
		writeOne() // A: packet 3 (abandoned), then B, then tx
	}
	if rx.seg.hdr.Part != 1 {
		t.Fatalf("rx ended in part %d, want 1", rx.seg.hdr.Part)
	}
	base := tr.t0.UnixMicro()
	cov := rxCoverage(t, tr.dir)
	for _, at := range []int64{2e6, 3e6} {
		if covered(cov, base+at) {
			t.Fatalf("µs %d covered: %v (base %d)", at, cov, base)
		}
	}
	sets, _ := tracejoin.Load(globBin(t, tr.dir))
	pairs, probs, _ := tracejoin.MakePairs(sets, nil)
	if len(pairs) != 1 || len(probs) != 0 {
		t.Fatalf("pairs %d problems %+v", len(pairs), probs)
	}
	r := tracejoin.Join(pairs[0], 0.5e6)
	got := map[uint32]tracejoin.Outcome{}
	for _, p := range r.Packets {
		got[p.Seq] = p.Outcome
	}
	want := map[uint32]tracejoin.Outcome{1: tracejoin.Delivered, 2: tracejoin.Unknown, 3: tracejoin.Unknown, 4: tracejoin.Delivered}
	for k, v := range want {
		if got[k] != v {
			t.Fatalf("outcomes %v, want %v", got, want)
		}
	}
}

// A quiet stream's file is still ended near the hour by the writer's ticker, with a part-end event.
func TestTraceRotateIdle(t *testing.T) {
	tr := newTracer(t.TempDir(), "lab", 8, 0)
	s := tr.newStream("server", "rx", "l", "r", 1)
	s.rec(&tf.Record{Kind: tf.KRxData, Seq: 1}, tr.now()-traceRotateAt-1) // a file almost an hour old
	tr.rotateIdle()
	if s.seg.hdr.Part != 1 || len(tr.work) != 1 {
		t.Fatalf("part %d, %d chunks queued", s.seg.hdr.Part, len(tr.work))
	}
	c := <-tr.work
	r := tf.Get(c.buf[c.n-tf.RecordLen : c.n])
	if !c.final || r.Kind != tf.KEvent || r.Idx != tf.EvPartEnd {
		t.Fatalf("last record %+v, final %v", r, c.final)
	}
}

// A part's successor vouches for it by record count (PrevRecords), so a truncated copy of the
// part gets no coverage past its last record, whether cut mid-record or at a record boundary.
// Raw files: part 0 holds 3 RX records and lost its part-end event, part 1 says 3.
func TestTraceJoinTruncatedPrevPart(t *testing.T) {
	const base = int64(1_700_000_000_000_000) // µs
	h := tf.Header{Version: tf.Version, Role: "server", Leg: "lab", Dir: "up", Stream: "rx", PID: 1,
		Start: "2026-12-10T00:00:00Z", Session: 1, BaseWallNS: base * 1000}
	enc := func(h tf.Header, recs []tf.Record) []byte {
		b := tf.EncodeHeader(&h)
		var r [tf.RecordLen]byte
		for i := range recs {
			recs[i].Put(r[:])
			b = append(b, r[:]...)
		}
		return b
	}
	p0 := enc(h, []tf.Record{{Kind: tf.KRxData, Seq: 1, Time: 10}, {Kind: tf.KRxData, Seq: 2, Time: 1000},
		{Kind: tf.KRxData, Seq: 3, Time: 2000}})
	h1 := h
	h1.Part, h1.BaseWallNS, h1.PrevRecords = 1, (base+3000)*1000, 3
	p1 := enc(h1, []tf.Record{{Kind: tf.KRxData, Seq: 4, Time: 100}, {Kind: tf.KEvent, Idx: tf.EvClose, Time: 200}})
	hdr := len(p0) - 3*tf.RecordLen
	for _, c := range []struct {
		name string
		cut  int // bytes of part 0 kept
		want []bool
	}{
		{"intact", len(p0), []bool{true, true, true, true, true}},
		{"aligned", hdr + tf.RecordLen, []bool{true, false, false, false, true}},
		{"mid-record", hdr + tf.RecordLen + 7, []bool{true, false, false, false, true}},
		{"aligned-2", hdr + 2*tf.RecordLen, []bool{true, true, false, false, true}},
	} {
		dir := t.TempDir()
		if err := os.WriteFile(filepath.Join(dir, "p0.bin"), p0[:c.cut], 0o644); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, "p1.bin"), p1, 0o644); err != nil {
			t.Fatal(err)
		}
		cov := rxCoverage(t, dir)
		for i, at := range []int64{5, 500, 1500, 2500, 3150} {
			if covered(cov, base+at) != c.want[i] {
				t.Errorf("%s: µs %d covered %v, want %v (coverage %v)", c.name, at, !c.want[i], c.want[i], cov)
			}
		}
	}
}

func BenchmarkTraceRx(b *testing.B) {
	tr := newTracer(b.TempDir(), "bench", 32, 0)
	tr.freeSpace = func(string) (int64, error) { return 1 << 40, nil }
	go tr.run()
	rx := tr.newStream("server", "rx", "l", "r", 0)
	p := inner(false, 1, 0, 0, 0, 1300)
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		r := rxRecord(p, len(p), len(p))
		rx.rec(&r, int64(i))
	}
	b.StopTimer()
	tr.stop()
}

func BenchmarkTraceClock(b *testing.B) {
	tr := newTracer(b.TempDir(), "bench", 32, 0)
	var s int64
	for i := 0; i < b.N; i++ {
		s += tr.now()
	}
	_ = s
}
