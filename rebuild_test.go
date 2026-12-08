package main

import (
	"encoding/binary"
	"testing"
)

// shardsFor builds the k data shards (2-byte length + payload, zero-padded to size) and their
// m parity shards; a payload of nil is a shard whose length field claims fakeLen instead.
func shardsFor(k, m, size int, payloads [][]byte, fakeLen int) [][]byte {
	sh := make([][]byte, k+m)
	for i := range sh {
		sh[i] = make([]byte, size)
	}
	for i, p := range payloads {
		if p == nil {
			binary.BigEndian.PutUint16(sh[i], uint16(fakeLen))
			continue
		}
		binary.BigEndian.PutUint16(sh[i], uint16(len(p)))
		copy(sh[i][2:], p)
	}
	if err := make(codecs).get(k, m).Encode(sh); err != nil {
		panic(err)
	}
	return sh
}

func dataOf(seq uint32, idx int, p []byte) []byte {
	b := pkt(tData, seq, idx, len(p), len(p))
	copy(b[hdrLen:], p)
	return b
}

func parityOf(seq uint32, idx, k, m int, shard []byte) []byte {
	b := pkt(tParity, seq, idx, k<<8|m, len(shard))
	copy(b[hdrLen:], shard)
	return b
}

type sink struct{ got map[string]int }

func (s *sink) out(b []byte) { s.got[string(b)]++ }

func newSink() *sink { return &sink{got: map[string]int{}} }

func send(d *decoder, s *sink, b []byte) {
	buf := d.p.get()
	copy(buf, b)
	if !d.packet(buf, len(b), s.out) {
		d.p.put(buf)
	}
	d.p.release()
}

// Issue #5: a parity packet with a 1-byte shard is rejected, and later data still arrives.
func TestShortParityDoesNotBlockData(t *testing.T) {
	d, s := newDecoder(&pool{}), newSink()
	send(d, s, dataOf(100, 0, []byte("first")))
	send(d, s, pkt(tParity, 100, 2, 2<<8|1, 1))
	send(d, s, dataOf(100, 1, []byte("second")))
	if s.got["first"] != 1 || s.got["second"] != 1 || d.bad != 1 {
		t.Fatalf("delivered %v, bad %d", s.got, d.bad)
	}
}

// Parity that passes the checks but is shorter than a data shard already held: the repair fails,
// the block isn't done, and the missing data is still delivered when it arrives.
func TestInconsistentParityDoesNotBlockData(t *testing.T) {
	d, s := newDecoder(&pool{}), newSink()
	send(d, s, dataOf(100, 0, []byte("a longer first payload")))
	send(d, s, parityOf(100, 2, 2, 1, make([]byte, 5)))
	b := &d.ring[100%ringSize]
	if b.done || !b.evicted || d.bad != 1 || d.rebuilt != 0 {
		t.Fatalf("after failed repair: done %v evicted %v bad %d rebuilt %d", b.done, b.evicted, d.bad, d.rebuilt)
	}
	send(d, s, dataOf(100, 1, []byte("second")))
	send(d, s, parityOf(100, 2, 2, 1, make([]byte, 5))) // a resend: nothing to rebuild with
	if s.got["a longer first payload"] != 1 || s.got["second"] != 1 || len(s.got) != 2 {
		t.Fatalf("delivered %v", s.got)
	}
	if d.held() != 0 {
		t.Fatalf("decoder holds %d buffers after a failed repair", d.held())
	}
}

// A repair that rebuilds some shards but not others (a length field out of range): what was
// rebuilt is delivered once, what wasn't is delivered when it arrives, and the loss accounting
// counts only the data never delivered as unrecovered, and its late arrival as late data.
func TestPartialRebuild(t *testing.T) {
	const k, m, size = 3, 2, 12
	pays := [][]byte{[]byte("zero"), []byte("one"), nil} // index 2 rebuilds with a bad length
	sh := shardsFor(k, m, size, pays, 0xFFFF)

	d, s := newDecoder(&pool{}), newSink()
	send(d, s, dataOf(100, 0, pays[0]))
	send(d, s, parityOf(100, 3, k, m, sh[3]))
	send(d, s, parityOf(100, 4, k, m, sh[4]))
	b := &d.ring[100%ringSize]
	if s.got["one"] != 1 || d.rebuilt != 1 || d.bad != 1 || b.done {
		t.Fatalf("partial repair: delivered %v rebuilt %d bad %d done %v", s.got, d.rebuilt, d.bad, b.done)
	}
	send(d, s, dataOf(100, 1, []byte("one"))) // already rebuilt: not delivered twice
	if s.got["one"] != 1 {
		t.Fatalf("rebuilt data delivered again: %v", s.got)
	}

	// Account block 100 with index 2 still missing: one data packet unrecovered.
	send(d, s, dataOf(100+holdBlocks, 0, []byte("x")))
	if d.unrecovered != 1 || d.lost != 1 {
		t.Fatalf("accounting: unrecovered %d lost %d, want 1 and 1", d.unrecovered, d.lost)
	}
	send(d, s, dataOf(100, 2, []byte("two"))) // late, but still delivered
	if s.got["two"] != 1 || d.late != 1 || d.lateData != 1 {
		t.Fatalf("late data: delivered %v late %d lateData %d", s.got, d.late, d.lateData)
	}
}

// Parity whose size differs from the block's earlier parity is rejected before it is used.
func TestParitySizeMismatchRejected(t *testing.T) {
	const k, m = 3, 2
	sh := shardsFor(k, m, 10, [][]byte{[]byte("a"), []byte("b"), []byte("c")}, 0)
	d, s := newDecoder(&pool{}), newSink()
	send(d, s, parityOf(100, 3, k, m, sh[3]))
	rejectOnly(t, d, "parity size differs", parityOf(100, 4, k, m, make([]byte, 11)))
	send(d, s, dataOf(100, 0, []byte("a")))
	send(d, s, parityOf(100, 4, k, m, sh[4])) // the genuine one: block 100 is rebuilt
	if s.got["b"] != 1 || s.got["c"] != 1 || d.rebuilt != 2 {
		t.Fatalf("delivered %v rebuilt %d", s.got, d.rebuilt)
	}
}
