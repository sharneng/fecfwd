package tracefmt

import (
	"bytes"
	"io"
	"os"
	"path/filepath"
	"testing"
)

func TestRecordRoundTrip(t *testing.T) {
	recs := []Record{
		{Kind: KTxData, Seq: 0xdeadbeef, Idx: 19, H0: 0x05, H1: 0x14, Len: 1310, Pad: 15, Outcome: OutFailed, Code: ErrNoBufs, Time: 3599_999_999},
		{Kind: KTxParity, Seq: 1, Idx: 25, H0: 20, H1: 6, Len: 1310, Time: 7},
		{Kind: KRxData, Seq: 2, Idx: 3, H0: 1, H1: 2, Len: 9, Pad: 4, Code: RxDup, Time: 8},
		{Kind: KRxOther, Len: 2058, Code: RxUnwrapFailed, Time: 9},
		{Kind: KBatch, Seq: 64, Idx: 2, B: 1234, Time: 10},
		{Kind: KBlockClose, Seq: 77, Idx: 20, H0: 0, Time: 11},
		{Kind: KAdapt, H0: 10, H1: 7, Time: 12},
		{Kind: KEvent, Idx: EvGap, Seq: 1000, B: 250_000, Time: 13},
	}
	var b [RecordLen]byte
	for _, r := range recs {
		r.Put(b[:])
		if g := Get(b[:]); g != r {
			t.Errorf("round trip: put %+v got %+v", r, g)
		}
	}
	rep := []byte{0xA7, 1, 2, 3, 4, 5, 6}
	r := PutReport(KReportTx, rep, 99)
	if r.Kind != KReportTx || r.Time != 99 || r.Report() != [6]byte{1, 2, 3, 4, 5, 6} {
		t.Errorf("report record: %+v %v", r, r.Report())
	}
}

func TestFileRoundTrip(t *testing.T) {
	h := Header{Version: Version, Role: "client", Leg: "x", Dir: "up", Stream: "tx", PID: 1, BaseWallNS: 1e18, Part: 2}
	var buf bytes.Buffer
	buf.Write(EncodeHeader(&h))
	var b [RecordLen]byte
	for i := 0; i < 3; i++ {
		(&Record{Kind: KTxData, Seq: uint32(i), Time: uint32(i)}).Put(b[:])
		buf.Write(b[:])
	}
	buf.Write(b[:5]) // a torn last record (crash)
	p := filepath.Join(t.TempDir(), "f.bin")
	if err := os.WriteFile(p, buf.Bytes(), 0o644); err != nil {
		t.Fatal(err)
	}
	f, err := ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	if f.Header != h || len(f.Records) != 3 || !f.Partial || f.Records[2].Seq != 2 {
		t.Fatalf("got header %+v, %d records, partial %v", f.Header, len(f.Records), f.Partial)
	}
	if _, err := NewReader(bytes.NewReader([]byte("not a trace at all"))); err != ErrNotTrace {
		t.Fatalf("want ErrNotTrace, got %v", err)
	}
	rd, _ := NewReader(bytes.NewReader(EncodeHeader(&h)))
	if _, err := rd.Next(); err != io.EOF {
		t.Fatalf("empty file: want EOF, got %v", err)
	}
}

func TestClassRecords(t *testing.T) {
	c := [8]uint32{1, 2, 3, 4, 5, 6, 1 << 31, 1<<32 - 1}
	mix := [4]uint16{65535, 300, 7, 0x8001}
	rs := PutClasses(KClassRx, 200, 9, 10, c, mix)
	var cr ClassReader
	add := func(i int) bool {
		var b [RecordLen]byte
		rs[i].Put(b[:])
		r := Get(b[:])
		return cr.Add(&r)
	}
	for _, order := range [][]int{{2, 3, 4}, {0, 1, 3, 4}, {0, 1, 2, 0}} { // records missing
		for _, i := range order {
			if add(i) {
				t.Fatalf("%v: complete", order)
			}
		}
	}
	for i := range rs {
		if done := add(i); done != (i == ClassParts-1) {
			t.Fatalf("record %d: complete %v", i, done)
		}
	}
	if cr.C != c || cr.Mix != mix || cr.K != 200 || cr.Gen != 9 || cr.Seq != 10 {
		t.Fatalf("read back %+v", cr)
	}
}
