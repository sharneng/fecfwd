package tracejoin

// FuzzTraceFile (issue #68, part 2): trace files come from hosts and copies the analysis can't
// vouch for. See the main package's fuzz_test.go for how inputs are read.

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"math"
	"os"
	"path/filepath"
	"testing"

	tf "github.com/sharneng/fecfwd/internal/tracefmt"
)

type fuzzIn struct {
	b []byte
	i int
}

func (r *fuzzIn) more() bool { return r.i < len(r.b) }

func (r *fuzzIn) byte() byte {
	if r.i >= len(r.b) {
		return 0
	}
	r.i++
	return r.b[r.i-1]
}

func (r *fuzzIn) u16() uint16 { return uint16(r.byte())<<8 | uint16(r.byte()) }
func (r *fuzzIn) u32() uint32 { return uint32(r.u16())<<16 | uint32(r.u16()) }
func (r *fuzzIn) u64() uint64 { return uint64(r.u32())<<32 | uint64(r.u32()) }

func (r *fuzzIn) bytes(n int) []byte {
	b := make([]byte, n)
	for i := range b {
		b[i] = r.byte()
	}
	return b
}

// fuzzKinds are the record kinds a record's kind byte picks from (high bit clear).
var fuzzKinds = []byte{tf.KTxData, tf.KTxParity, tf.KBlockClose, tf.KRxData, tf.KRxParity,
	tf.KRxOther, tf.KEvent, tf.KBatch, tf.KReportRx, tf.KReportTx, tf.KAdapt, tf.KEnq}

var fuzzFEC = []string{"20:10", "20:0:20", "20:0", "1:1", "4:2:8", "255:255", "0:0", "x", ""}

const fuzzBase = int64(1_797_920_087_398_070_000) // a real trace's base (ns)

// fuzzTraceFile writes one trace file from the input: a header built from fuzzed fields (or,
// with the mode's high bit, raw header bytes), then records built from fuzzed fields, then
// maybe a partial record.
func fuzzTraceFile(r *fuzzIn) []byte {
	mode := r.byte()
	var out []byte
	if mode&0x80 != 0 {
		n := int(r.byte())
		raw := r.bytes(n)
		hl := uint32(n)
		if mode&0x40 != 0 {
			hl = r.u32() % (1<<20 + 2) // the length may disagree with the bytes, or be over the limit
		}
		out = append([]byte(tf.Magic), 0, 0, 0, 0)
		binary.LittleEndian.PutUint32(out[8:], hl)
		out = append(out, raw...)
	} else {
		h := tf.Header{Version: tf.Version, Leg: "f", Host: "h", Start: "s", Target: "0.1"}
		h.Stream, h.Role = "tx", "server"
		if mode&1 != 0 {
			h.Stream, h.Role = "rx", "client"
		}
		h.Dir = "down"
		if mode&2 != 0 {
			h.Dir = "up"
		}
		h.Obfs = mode&4 != 0
		if mode&8 != 0 {
			h.FixedWireOverhead = tf.TunWireOverhead
		}
		h.PID = int(mode>>4) & 3 // files of one PID and stream are parts of one set
		h.Part = int(r.byte()) % 4
		h.PrevRecords = uint64(r.u16())
		h.FEC = fuzzFEC[int(r.byte())%len(fuzzFEC)]
		if b := r.byte(); b&0x80 != 0 {
			h.BaseWallNS = int64(r.u64()) // anywhere in int64
		} else {
			h.BaseWallNS = fuzzBase + int64(int32(r.u32()))*1000*int64(b&0x7f)
		}
		out = tf.EncodeHeader(&h)
	}
	n := int(r.u16()) % 600
	var rb [tf.RecordLen]byte
	for i := 0; i < n && r.more(); i++ {
		k := r.byte()
		var rec tf.Record
		rec.Kind = k
		if k&0x80 == 0 {
			rec.Kind = fuzzKinds[int(k)%len(fuzzKinds)]
		}
		if k&0x40 != 0 {
			rec.Seq = r.u32()
		} else {
			rec.Seq = uint32(r.byte())
		}
		rec.Idx, rec.H0, rec.H1 = r.byte(), r.byte(), r.byte()
		x := r.bytes(4)
		rec.Put(rb[:]) // kind-dependent fields from x, below
		copy(rb[8:12], x)
		if k&0x20 != 0 {
			binary.LittleEndian.PutUint32(rb[12:16], r.u32())
		} else {
			binary.LittleEndian.PutUint32(rb[12:16], uint32(i)*100+uint32(r.byte())*50) // in order, mostly
		}
		out = append(out, rb[:]...)
	}
	return append(out, r.bytes(int(r.byte())%tf.RecordLen)...)
}

// FuzzTraceFile writes up to four trace files from the input, loads them as fectrace does, and
// runs the parsing, pairing, join, windowing and binning steps on them. It checks that:
//   - a file is refused with an error or read whole; one read passes Header.Validate, and its TX
//     packet records' wire lengths are within the UDP maximum;
//   - the join accounts for every TX packet once; windows hold every packet and come in order;
//     a loss rate is a probability over no more packets than were judged;
//   - a dense array is planned within MaxBinBytes or refused; what is planned is what is made.
//
// Nothing here may panic, loop for long, or allocate beyond what the inputs justify.
func FuzzTraceFile(f *testing.F) {
	// A tx/rx pair: one block of two data packets and one parity, the parity lost.
	pkt := func(kind byte, seq, idx, t byte) []byte {
		// kind (index in fuzzKinds), seq, idx, H0, H1, x (len 100, sent, no error), time step
		return []byte{kind, seq, idx, 0, 0, 100, 0, 0, 0, t}
	}
	closeRec := func(seq, k, m byte) []byte { return []byte{2, seq, k, m, 0, 0, 0, 0, 0, 0} }
	file := func(mode byte, recs ...[]byte) []byte {
		hdr := []byte{mode, 0, 0, 0, 0, 0, 0, 1, 0, 0, byte(len(recs) >> 8), byte(len(recs))}
		return append(append(hdr, bytes.Join(recs, nil)...), 0)
	}
	tx := file(0, pkt(0, 7, 0, 0), pkt(0, 7, 1, 0), pkt(1, 7, 2, 0), closeRec(7, 2, 1), pkt(6, 0, tf.EvClose, 200))
	rx := file(1, pkt(3, 7, 0, 10), pkt(3, 7, 1, 10), pkt(6, 0, tf.EvClose, 200))
	f.Add(append([]byte{1}, append(tx, rx...)...))
	// Two parts of the tx stream, the second vouching for the first.
	tx2 := file(0, pkt(0, 8, 0, 0), pkt(1, 8, 1, 0), closeRec(8, 1, 1), pkt(6, 0, tf.EvClose, 100))
	tx2[1], tx2[2], tx2[3] = 1, 0, 5
	f.Add(append([]byte{2}, bytes.Join([][]byte{tx, rx, tx2}, nil)...))
	// Second parts 75 hours on: 1 µs windows over its blocks are past MaxBinBytes.
	tx3 := bytes.Clone(tx2)
	tx3[5], tx3[6], tx3[7], tx3[8], tx3[9] = 0x7f, 0x7f, 0xff, 0xff, 0xff
	rx3 := file(1, pkt(3, 8, 0, 10), pkt(3, 8, 1, 10), pkt(6, 0, tf.EvClose, 100))
	rx3[1], rx3[2], rx3[3] = 1, 0, 3
	copy(rx3[5:10], tx3[5:10])
	f.Add(append([]byte{3}, append(bytes.Join([][]byte{tx, rx, tx3, rx3}, nil), 0, 0, 0)...))
	// Bases at the ends of int64.
	far := file(0, pkt(0, 7, 0, 0), pkt(1, 7, 1, 0))
	far[6] = 0x80
	far = append(far[:7], append([]byte{0x7f, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x00}, far[11:]...)...) // a u64 for the u32
	f.Add(append([]byte{1}, append(far, rx...)...))
	// A TX packet longer than any UDP payload: the file is refused.
	f.Add(append([]byte{0}, file(0, []byte{0, 7, 0, 0, 0, 0xff, 0xff, 0, 0, 0})...))
	// Raw headers: not JSON, over the length limit, a length past the end.
	f.Add([]byte{0, 0x80, 4, '{', '}', 'x', 'y'})
	f.Add([]byte{0, 0xc0, 0, 0, 0x10, 0, 1})
	f.Add([]byte{0, 0xc0, 2, '{', '}', 0, 0, 0, 9})
	f.Add([]byte{0, 0x80, 2, '{', '}'})

	dir := f.TempDir()
	f.Fuzz(func(t *testing.T, data []byte) {
		r := &fuzzIn{b: data}
		nf := 1 + int(r.byte())%4
		paths := make([]string, nf)
		for i := range paths {
			paths[i] = filepath.Join(dir, fmt.Sprintf("t%d.bin", i))
			if err := os.WriteFile(paths[i], fuzzTraceFile(r), 0o600); err != nil {
				t.Fatal(err)
			}
		}
		sets, err := Load(paths)
		if err != nil {
			return
		}
		var txs, rxs []*Set
		for _, s := range sets {
			fuzzCheckSet(t, s)
			switch s.Kind() {
			case "tx":
				txs = append(txs, s)
			case "rx":
				rxs = append(rxs, s)
			}
		}
		pairs, _, err := MakePairs(sets, nil)
		if err != nil {
			t.Fatalf("MakePairs without -pair: %v", err)
		}
		if len(txs) > 0 && len(rxs) > 0 {
			pairs = append(pairs, Pair{TX: txs[0], RX: rxs[0]}) // as -pair would, whatever the coverage
		}
		grace := int64(r.u16()) * 100
		win := []int64{1, 1000, binUS, 1e6, 60e6, int64(r.u32()) + 1}[int(r.byte())%6]
		for _, p := range pairs {
			fuzzCheckResult(t, Join(p, grace), win)
		}
	})
}

func fuzzCheckSet(t *testing.T, s *Set) {
	for _, f := range s.Parts {
		if err := f.Header.Validate(); err != nil {
			t.Fatalf("%s read, header invalid: %v", f.Path, err)
		}
		for i := range f.Records {
			rec := &f.Records[i]
			if (rec.Kind == tf.KTxData || rec.Kind == tf.KTxParity) && f.Header.WireLen(rec) > tf.MaxUDPPayload {
				t.Fatalf("%s record %d read with wire length %d", f.Path, i, f.Header.WireLen(rec))
			}
		}
	}
	for _, iv := range s.Coverage() {
		if iv.To < iv.From {
			t.Fatalf("coverage interval %+v", iv)
		}
	}
}

func fuzzCheckResult(t *testing.T, res *Result, win int64) {
	sum := func(c [5]int) (n int) {
		for _, x := range c {
			n += x
		}
		return n
	}
	if sum(res.Count) != len(res.Packets) || sum(res.Data) > len(res.Packets) {
		t.Fatalf("join: counts %v (data %v) over %d packets", res.Count, res.Data, len(res.Packets))
	}
	if u := res.LossRate(); math.IsNaN(u) || u < 0 || u > 1 {
		t.Fatalf("loss rate %v", u)
	}
	if u := res.Unrecovered(); math.IsNaN(u) || u < 0 || u > 1 {
		t.Fatalf("unrecovered %v (%d of %d)", u, res.DataUnrecovered, res.DataJudged)
	}

	if ws, err := res.Windows(win); err == nil {
		n := 0
		for i, w := range ws {
			n += sum(w.Count)
			if i > 0 && w.From <= ws[i-1].From {
				t.Fatalf("%d µs windows out of order: %d then %d", win, ws[i-1].From, w.From)
			}
		}
		if n != len(res.Packets) {
			t.Fatalf("%d µs windows hold %d of %d packets", win, n, len(res.Packets))
		}
	}

	judged := res.Count[Delivered] + res.Count[Late] + res.Count[Lost]
	if bins, err := LossBins(res); err == nil && len(res.Packets) > 0 {
		lo, hi := res.Packets[0].TX, res.Packets[0].TX
		for i := range res.Packets {
			lo, hi = min(lo, res.Packets[i].TX), max(hi, res.Packets[i].TX)
		}
		for _, iv := range [][2]int64{{math.MinInt64, math.MaxInt64}, {lo, hi}, {hi, lo}, {lo, lo + win}} {
			p, n := bins.Loss(iv[0], iv[1])
			if math.IsNaN(p) || p < 0 || p > 1 || n < 0 || n > judged {
				t.Fatalf("loss over [%d, %d): %v of %d packets, %d judged", iv[0], iv[1], p, n, judged)
			}
		}
		var d DenseBudget
		if from, n, err := d.Bins(lo, hi, 2); err == nil {
			if d.used > MaxBinBytes || uint64(n)*8*3 > MaxBinBytes {
				t.Fatalf("wire bins: %d planned, %d bytes used", n, d.used)
			}
			if n <= 1<<16 {
				if w := WireBins(res, from, n); len(w) != n {
					t.Fatalf("wire bins: %d made, %d planned", len(w), n)
				}
			}
		}
	}

	bs, _ := Blocks(res)
	var d DenseBudget
	if err := d.Windows(bs, win, 2); err == nil && len(bs) > 0 {
		if d.used > MaxBinBytes {
			t.Fatalf("%d µs windows: %d bytes planned", win, d.used)
		}
		lo, hi := closes(bs)
		if _, n, err := Span(lo, hi, win); err != nil {
			t.Fatalf("windows planned, span refused: %v", err)
		} else if n <= 1<<16 {
			fail := make([]float64, len(bs))
			w, err := AlignedUnrec(bs, fail, win)
			if err != nil || uint64(len(w)) != n {
				t.Fatalf("%d µs windows: %d made, %d planned (%v)", win, len(w), n, err)
			}
			if s := WindowStats(w); s.Max < 0 {
				t.Fatalf("window stats %+v", s)
			}
		}
	}
}
