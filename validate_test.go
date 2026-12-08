package main

import (
	"encoding/binary"
	"reflect"
	"testing"
)

// pkt builds a wire packet: header fields, then payload bytes of length plen. For data, l
// is the length written in the header (normally plen); for parity, l packs k<<8 | m.
func pkt(typ byte, seq uint32, idx int, l, plen int) []byte {
	b := make([]byte, bufSize)
	b[0] = typ
	binary.BigEndian.PutUint32(b[1:5], seq)
	b[5] = byte(idx)
	binary.BigEndian.PutUint16(b[6:8], uint16(l))
	return b[:hdrLen+plen]
}

func data(seq uint32, idx, plen int) []byte { return pkt(tData, seq, idx, plen, plen) }
func parity(seq uint32, idx, k, m, size int) []byte {
	return pkt(tParity, seq, idx, k<<8|m, size)
}

func feed(t *testing.T, d *decoder, b []byte) {
	t.Helper()
	buf := d.p.get()
	copy(buf, b)
	d.packet(buf, len(b), func([]byte) {})
}

// rejectOnly sends b and fails unless the decoder rejected it and changed nothing but bad.
func rejectOnly(t *testing.T, d *decoder, name string, b []byte) {
	t.Helper()
	want := *d // the ring is an array: copied by value
	want.bad++
	buf := make([]byte, bufSize)
	copy(buf, b)
	if d.packet(buf, len(b), func([]byte) { t.Fatalf("%s: delivered", name) }) {
		t.Fatalf("%s: kept", name)
	}
	if !reflect.DeepEqual(want, *d) {
		t.Fatalf("%s: rejected packet changed decoder state beyond bad (top %d -> %d, late %d -> %d, expected %d -> %d)",
			name, want.top, d.top, want.late, d.late, want.expected, d.expected)
	}
}

// Issue #4, case 1: an unknown type far ahead must not move top (a "restart").
func TestRejectedUnknownTypeKeepsTop(t *testing.T) {
	d := newDecoder(&pool{})
	feed(t, d, data(100, 0, 50))
	rejectOnly(t, d, "type 0 at 10100", pkt(0, 10100, 0, 0, 0))
	if d.top != 100 || d.bad != 1 {
		t.Fatalf("top %d bad %d", d.top, d.bad)
	}
}

// Issue #4, case 2: an invalid packet for an accounted block must not count as late, which
// would wrap the reported net loss.
func TestRejectedPacketNotLate(t *testing.T) {
	d := newDecoder(&pool{})
	feed(t, d, data(100, 0, 50))
	feed(t, d, data(100, 2, 50))
	feed(t, d, data(100+holdBlocks, 0, 50)) // accounts block 100: index 1 lost
	if d.lost != 1 {
		t.Fatalf("setup: lost %d, want 1", d.lost)
	}
	for i := 0; i < 3; i++ {
		rejectOnly(t, d, "length 100 claimed, 0 sent", pkt(tData, 100, 1, 100, 0))
	}
	if d.late != 0 || d.bad != 3 {
		t.Fatalf("late %d bad %d", d.late, d.bad)
	}
}

// Every kind of invalid packet, at the current block, one with known k and m, an accounted
// one, far ahead and stale: rejected with only bad changed.
func TestRejectedPacketsChangeOnlyBad(t *testing.T) {
	d := newDecoder(&pool{})
	const k, m = 4, 2
	feed(t, d, data(1, 0, 50))
	feed(t, d, data(100, 0, 50))
	feed(t, d, parity(100, k, k, m, 52)) // block 100: k and m known, still open
	feed(t, d, data(100+holdBlocks+1, 0, 50))
	top := d.top
	for _, seq := range []uint32{top, 100, 101, top + 1, top + 10000, top - ringSize/2 - 5, top + ringSize/2} {
		cases := []struct {
			name string
			b    []byte
		}{
			{"short", data(seq, 0, 0)[:hdrLen-1]},
			{"too long", data(seq, 0, maxPayload+3)},
			{"unknown type", pkt(0x55, seq, 0, 10, 10)},
			{"report type", pkt(tReport, seq, 0, 10, 10)},
			{"data length mismatch", pkt(tData, seq, 1, 100, 10)},
			{"data length over limit", pkt(tData, seq, 1, maxPayload+1, maxPayload+1)},
			{"data index 255", data(seq, 255, 10)},
			{"parity k 0", parity(seq, 1, 0, 2, 12)},
			{"parity m 0", parity(seq, 4, 4, 0, 12)},
			{"parity k+m > 255", parity(seq, 200, 200, 56, 12)},
			{"parity index < k", parity(seq, 3, 4, 2, 12)},
			{"parity index >= k+m", parity(seq, 6, 4, 2, 12)},
		}
		if seq == 100 {
			cases = append(cases,
				struct {
					name string
					b    []byte
				}{"data index >= block k", data(seq, k, 10)},
				struct {
					name string
					b    []byte
				}{"parity k differs from block", parity(seq, 5, 5, m, 12)},
				struct {
					name string
					b    []byte
				}{"parity m differs from block", parity(seq, 5, k, m+1, 12)},
			)
		}
		for _, c := range cases {
			rejectOnly(t, d, c.name, c.b)
		}
	}
}
