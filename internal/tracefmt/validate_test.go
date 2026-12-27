package tracefmt

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

func writeTrace(t *testing.T, h Header, recs ...Record) string {
	t.Helper()
	var buf bytes.Buffer
	buf.Write(EncodeHeader(&h))
	var b [RecordLen]byte
	for _, r := range recs {
		r.Put(b[:])
		buf.Write(b[:])
	}
	p := filepath.Join(t.TempDir(), "f.bin")
	if err := os.WriteFile(p, buf.Bytes(), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

// Legacy UDP and authenticated TUN headers give the wire lengths fecfwd sends.
func TestWireLenSupportedHeaders(t *testing.T) {
	r := Record{Kind: KTxData, Len: 1310, Pad: 7}
	for _, c := range []struct {
		ovh  int
		obfs bool
		want int
	}{{0, false, 1310}, {0, true, 1310 + 2 + 7 + 1}, {TunWireOverhead, false, 1350}, {TunWireOverhead, true, 1350 + 2 + 7 + 1}} {
		h := Header{Version: Version, Dir: "up", Stream: "tx", FixedWireOverhead: c.ovh, Obfs: c.obfs}
		f, err := ReadFile(writeTrace(t, h, r))
		if err != nil {
			t.Fatalf("overhead %d obfs %v: %v", c.ovh, c.obfs, err)
		}
		if got := f.Header.WireLen(&f.Records[0]); got != c.want {
			t.Errorf("overhead %d obfs %v: wire %d, want %d", c.ovh, c.obfs, got, c.want)
		}
	}
}

// Overhead, stream and direction values fecfwd never writes are refused with the field named.
func TestHeaderValidation(t *testing.T) {
	ok := Header{Version: Version, Dir: "down", Stream: "rx"}
	for _, c := range []struct {
		mod  func(*Header)
		want string
	}{
		{func(h *Header) { h.FixedWireOverhead = -1 }, "fixed_wire_overhead -1"},
		{func(h *Header) { h.PeerMax = -1 }, "peer_max -1"},
		{func(h *Header) { h.PeerMax = 255 }, "peer_max 255"},
		{func(h *Header) { h.FixedWireOverhead = TunWireOverhead + 1 }, "fixed_wire_overhead 41"},
		{func(h *Header) { h.Dir = "=cmd|' /C calc'!A0" }, "direction"},
		{func(h *Header) { h.Dir = "up,down" }, "direction"},
		{func(h *Header) { h.Dir = "" }, "direction"},
		{func(h *Header) { h.Stream = "both" }, "stream"},
	} {
		h := ok
		c.mod(&h)
		_, err := ReadFile(writeTrace(t, h))
		if err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%+v: %v, want an error naming %q", h, err, c.want)
		}
	}
	if _, err := ReadFile(writeTrace(t, ok)); err != nil {
		t.Fatal(err)
	}
}

// writeRawOverhead writes a header-only trace whose JSON carries fixed_wire_overhead as the
// literal number v, so values outside int's range on any target reach the decoder unchanged.
func writeRawOverhead(t *testing.T, h Header, v string) string {
	t.Helper()
	h.FixedWireOverhead = 0 // omitted by omitempty: the spliced key is the only one
	j, err := json.Marshal(&h)
	if err != nil {
		t.Fatal(err)
	}
	j = append([]byte(`{"fixed_wire_overhead":`+v+`,`), j[1:]...)
	b := append([]byte(Magic), binary.LittleEndian.AppendUint32(nil, uint32(len(j)))...)
	p := filepath.Join(t.TempDir(), "f.bin")
	if err := os.WriteFile(p, append(b, j...), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

// Oversized and non-integer overheads in the header JSON are refused on 32- and 64-bit
// targets alike: decoding rejects what int cannot hold, Validate the rest, both naming the field.
func TestHeaderOverheadJSON(t *testing.T) {
	ok := Header{Version: Version, Dir: "down", Stream: "rx"}
	for _, v := range []string{
		"2147483648",           // > MaxInt32
		"-2147483649",          // < MinInt32
		"1099511627776",        // 1 << 40
		"-4611686018427387904", // -1 << 62
		"9223372036854775808",  // > MaxInt64
		"-9223372036854775809", // < MinInt64
		"1e30",
		"40.5",
	} {
		_, err := ReadFile(writeRawOverhead(t, ok, v))
		if err == nil || !strings.Contains(err.Error(), "fixed_wire_overhead") {
			t.Errorf("overhead %s: %v, want an error naming fixed_wire_overhead", v, err)
		}
	}
	// The splice itself is sound: valid values still decode.
	for _, v := range []string{"0", "40"} {
		f, err := ReadFile(writeRawOverhead(t, ok, v))
		if err != nil {
			t.Fatalf("overhead %s: %v", v, err)
		}
		if got := strconv.Itoa(f.Header.FixedWireOverhead); got != v {
			t.Errorf("overhead %s decoded as %s", v, got)
		}
	}
}

// A TX record whose wire length would pass the UDP maximum is refused: wire sizes and pacing
// charges computed from records stay within packet bounds (and Join's uint16 wire field).
func TestRecordWireBound(t *testing.T) {
	h := Header{Version: Version, Dir: "up", Stream: "tx", FixedWireOverhead: TunWireOverhead, Obfs: true}
	max := MaxUDPPayload - TunWireOverhead - 2 - 15 - 1
	if _, err := ReadFile(writeTrace(t, h, Record{Kind: KTxParity, Len: uint16(max), Pad: 15})); err != nil {
		t.Fatalf("largest valid record: %v", err)
	}
	for _, r := range []Record{
		{Kind: KTxData, Len: uint16(max + 1), Pad: 15},
		{Kind: KTxData, Len: 65535},
	} {
		if _, err := ReadFile(writeTrace(t, h, Record{Kind: KTxData, Len: 100}, r)); err == nil || !strings.Contains(err.Error(), "record 1") {
			t.Errorf("%+v: %v, want record 1 refused", r, err)
		}
	}
	// RX records may carry a wire length in Len (unwrap failures, oversize): not checked.
	rx := Header{Version: Version, Dir: "up", Stream: "rx"}
	if _, err := ReadFile(writeTrace(t, rx, Record{Kind: KRxOther, Len: 65535, Code: RxOversize})); err != nil {
		t.Fatal(err)
	}
}
