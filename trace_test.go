package main

import (
	"encoding/binary"
	"errors"
	"math/rand/v2"
	"net"
	"os"
	"path/filepath"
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
	metas := make([]txMeta, 0, k+m)
	for b := 0; b < blocks; b++ {
		metas = metas[:0]
		for i := 0; i < k+m; i++ {
			p := inner(i >= k, seq, byte(i), byte(k), byte(m), 100)
			var mt txMeta
			mt.set(p, len(p), at)
			metas = append(metas, mt)
			if drop() {
				dropped[uint64(seq)<<8|uint64(i)] = true
			} else {
				r := rxRecord(p, len(p), len(p))
				rx.rec(&r, at+500)
			}
			at += 100
		}
		tx.rec(&tf.Record{Kind: tf.KBlockClose, Seq: seq, Idx: byte(k), H0: byte(m)}, at)
		tx.traceSent(metas, make([]byte, len(metas)), at, at+5)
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
	if p0 == nil || p1 == nil || len(p0.Records) != 1 || p1.Records[0].Seq != 2 || p1.Records[0].Time != 0 {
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
	if gap == nil || gap.A() != 100 || gap.Time != uint32(4*per) || gap.B != 1000-100+100 {
		t.Fatalf("gap %+v", gap)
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
	if sus.A() != tf.SuspendLowSpace || sus.Time != 100 || res.A() != 10 || res.Time != 100 || res.B != 4800 {
		t.Fatalf("suspend %+v resume %+v", sus, res)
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
		m.set(p, len(p), int64(10+i))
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
			metas[j].set(p, len(p)+10, tr.now())
		}
		tx.traceSent(metas, failed, tr.now(), tr.now())
	}
	b.StopTimer()
	tr.stop()
}
