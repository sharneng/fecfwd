package main

import (
	"encoding/binary"
	"syscall"
	"testing"
	"time"

	"golang.org/x/net/ipv4"

	tf "github.com/sharneng/fecfwd/internal/tracefmt"
	"github.com/sharneng/fecfwd/internal/tracejoin"
)

// The parity floor (issue #16): the table of expected outputs, bk = 20, N = 2, mmax = 20.
func TestParityFloorTable(t *testing.T) {
	ks := []int{1, 2, 4, 10, 19, 20}
	want := map[int][]int{
		0:  {0, 0, 0, 0, 0, 0},
		1:  {2, 2, 2, 2, 2, 1},
		5:  {2, 2, 2, 3, 5, 5},
		20: {2, 2, 4, 10, 19, 20},
	}
	for tg, row := range want {
		for i, k := range ks {
			if got := parityCount(tg, k, 20, 2, 20); got != row[i] {
				t.Errorf("t %d k %d: m %d, want %d", tg, k, got, row[i])
			}
		}
	}
	// N = 0 is today's proportional rule; the floor is capped by mmax; full blocks never change.
	for tg := 0; tg <= 20; tg++ {
		for k := 1; k <= 20; k++ {
			prop := (tg*k + 19) / 20
			if got := parityCount(tg, k, 20, 0, 20); got != prop {
				t.Fatalf("N 0, t %d k %d: m %d, want %d", tg, k, got, prop)
			}
			if got := parityCount(tg, k, 20, 3, 2); tg > 0 && k < 20 && got != max(prop, 2) {
				t.Fatalf("N 3 mmax 2, t %d k %d: m %d, want %d", tg, k, got, max(prop, 2))
			}
			if got := parityCount(tg, 20, 20, 3, 20); got != tg {
				t.Fatalf("full block, t %d: m %d", tg, got)
			}
		}
	}
}

// A singleton block closed by the timeout gets the floor's parity, and survives losing its data.
func TestParityFloorEncoder(t *testing.T) {
	for _, tc := range []struct {
		name         string
		m, minpar    int
		wantParities int
	}{
		{"fixed 20:1, floor 0", 1, 0, 1},
		{"fixed 20:1, floor 2: capped by max", 1, 2, 1},
		{"fixed 20:10, floor 2", 10, 2, 2},
		{"fixed 20:10, floor 3", 10, 3, 3},
		{"fixed 20:0, floor 2: no parity", 0, 2, 0},
	} {
		p := &pool{}
		e := newEncoder(20, tc.m, 7, p, nil)
		e.minpar = tc.minpar
		var out [][]byte
		emit := func(b []byte) { out = append(out, append([]byte(nil), b...)) }
		buf := p.get()
		copy(buf[hdrLen:], "hello")
		e.add(buf, 5, emit)
		e.flush(emit)
		if got := len(out) - 1; got != tc.wantParities {
			t.Fatalf("%s: %d parity packets, want %d", tc.name, got, tc.wantParities)
		}
		if tc.wantParities == 0 {
			continue
		}
		// Lose the data packet and all parity but the last: the block is still rebuilt.
		d := newDecoder(&pool{})
		var got []string
		last := out[len(out)-1]
		b := d.p.get()
		copy(b, last)
		d.packet(b, len(last), func(x []byte) { got = append(got, string(x)) })
		if len(got) != 1 || got[0] != "hello" {
			t.Fatalf("%s: rebuilt %q", tc.name, got)
		}
	}
}

// fakeSend plays back scripted sendmmsg results and records what each call was given.
type fakeSend struct {
	res   []sendRes
	calls [][]byte // first byte of the first message of each call
	sent  []byte   // first byte of every message that counts as sent
}

type sendRes struct {
	n   int
	err error
}

func (f *fakeSend) WriteBatch(ms []ipv4.Message, _ int) (int, error) {
	f.calls = append(f.calls, ms[0].Buffers[0][:1])
	r := sendRes{len(ms), nil}
	if len(f.res) > 0 {
		r, f.res = f.res[0], f.res[1:]
	}
	if r.n < 0 {
		r.n = len(ms) // all of what's left
	}
	for i := 0; i < r.n; i++ {
		f.sent = append(f.sent, ms[i].Buffers[0][0])
	}
	return r.n, r.err
}

type sendCounts struct {
	errs                     [16]uint64
	partial, abandoned, errq uint64
}

func readSendCounts() sendCounts {
	var c sendCounts
	for i := range ctr.sendErrs {
		c.errs[i] = ctr.sendErrs[i].Load()
	}
	c.partial, c.abandoned, c.errq = ctr.partial.Load(), ctr.abandoned.Load(), ctr.errq.Load()
	return c
}

func (c sendCounts) sub(o sendCounts) sendCounts {
	for i := range c.errs {
		c.errs[i] -= o.errs[i]
	}
	c.partial -= o.partial
	c.abandoned -= o.abandoned
	c.errq -= o.errq
	return c
}

// The send-failure counters (issue #16): errors returned by a call are counted by class,
// partial batches without one, and abandoned packets separately.
func TestWriterSendAccounting(t *testing.T) {
	enobufs := &syscallErr{syscall.ENOBUFS}
	refused := &syscallErr{syscall.ECONNREFUSED}
	type want struct {
		sent             string // first bytes of the messages sent, in order
		errClass         byte   // class of the one send error expected (0: none)
		partial, abandon uint64
		failed           string // trace outcome per message: . sent, x failed
	}
	for _, tc := range []struct {
		name string
		errq bool // the socket has IP_RECVERR
		res  []sendRes
		want want
	}{
		{"first message fails", false, []sendRes{{-1, enobufs}}, want{"bcde", tf.ErrNoBufs, 0, 1, "x...."}},
		{"partial batch, retry succeeds", false, []sendRes{{2, nil}}, want{"abcde", 0, 1, 0, "....."}},
		{"partial batch, retry fails", false, []sendRes{{2, nil}, {-1, enobufs}}, want{"abde", tf.ErrNoBufs, 1, 1, "..x.."}},
		{"ENOBUFS mid-stream is a dropped packet, not fatal", false, []sendRes{{3, nil}, {-1, enobufs}}, want{"abce", tf.ErrNoBufs, 1, 1, "...x."}},
		{"ECONNREFUSED, no IP_RECVERR: dropped", false, []sendRes{{-1, refused}}, want{"bcde", tf.ErrConnRefused, 0, 1, "x...."}},
		{"ECONNREFUSED with IP_RECVERR: an earlier ICMP, sent again", true, []sendRes{{-1, refused}}, want{"abcde", tf.ErrConnRefused, 0, 0, "....."}},
		{"ECONNREFUSED with IP_RECVERR twice: dropped", true, []sendRes{{-1, refused}, {-1, refused}}, want{"bcde", tf.ErrConnRefused, 0, 1, "x...."}},
	} {
		f := &fakeSend{}
		for _, r := range tc.res {
			n := r.n
			if r.err != nil {
				n = 0
			}
			f.res = append(f.res, sendRes{n, r.err})
		}
		w := newWriter(sock{errq: tc.errq}, nil)
		w.bw, w.mmsg = f, true
		w.failed = make([]byte, len(w.msgs)) // what the trace marks send-failed (tracing itself off)
		for _, c := range "abcde" {
			w.add([]byte{byte(c)}, nil)
		}
		before := readSendCounts()
		w.flush()
		d := readSendCounts().sub(before)
		if string(f.sent) != tc.want.sent {
			t.Errorf("%s: sent %q, want %q", tc.name, f.sent, tc.want.sent)
		}
		var we [16]uint64
		if tc.want.errClass != 0 {
			we[tc.want.errClass] = 1
			if tc.errq && tc.want.abandon == 1 {
				we[tc.want.errClass] = 2 // the first error, and the retry's own
			}
		}
		if d.errs != we || d.partial != tc.want.partial || d.abandoned != tc.want.abandon {
			t.Errorf("%s: send-errors %v partial %d abandoned %d, want %v %d %d", tc.name, d.errs, d.partial, d.abandoned, we, tc.want.partial, tc.want.abandon)
		}
		marks := ""
		for _, c := range w.failed[:5] {
			if c != 0 {
				marks += "x"
			} else {
				marks += "."
			}
		}
		if marks != tc.want.failed {
			t.Errorf("%s: trace marks %q, want %q", tc.name, marks, tc.want.failed)
		}
		if w.n != 0 {
			t.Errorf("%s: %d left queued", tc.name, w.n)
		}
	}
}

// A partial batch is never charged to a class, even when the retry's error is one: the
// retry's error is the retry's.
func TestPartialBatchNoClass(t *testing.T) {
	f := &fakeSend{res: []sendRes{{1, nil}, {0, &syscallErr{syscall.EPERM}}}}
	w := newWriter(sock{}, nil)
	w.bw, w.mmsg = f, true
	for _, c := range "abc" {
		w.add([]byte{byte(c)}, nil)
	}
	before := readSendCounts()
	w.flush()
	d := readSendCounts().sub(before)
	var we [16]uint64
	we[tf.ErrPerm] = 1
	if d.partial != 1 || d.errs != we || d.abandoned != 1 || string(f.sent) != "ac" {
		t.Fatalf("partial %d errs %v abandoned %d sent %q", d.partial, d.errs, d.abandoned, f.sent)
	}
}

// Off Linux, WriteBatch sends one message per call: a short count there is not a partial batch.
func TestNoPartialWithoutSendmmsg(t *testing.T) {
	f := &fakeSend{res: []sendRes{{1, nil}, {1, nil}, {1, nil}}}
	w := newWriter(sock{}, nil)
	w.bw, w.mmsg = f, false
	for _, c := range "abc" {
		w.add([]byte{byte(c)}, nil)
	}
	before := readSendCounts()
	w.flush()
	if d := readSendCounts().sub(before); d.partial != 0 || string(f.sent) != "abc" {
		t.Fatalf("partial %d sent %q", d.partial, f.sent)
	}
}

func TestParseRate(t *testing.T) {
	for in, want := range map[string]float64{"500M": 500e6, "1.5G": 1.5e9, "800k": 800e3, "800K": 800e3, "1000000": 1e6} {
		if got, err := parseRate(in); err != nil || got != want {
			t.Errorf("%s: %v %v", in, got, err)
		}
	}
	for _, in := range []string{"", "M", "-1M", "0", "fast", "1T", "NaN", "NaNM", "Inf", "1e308G"} {
		if _, err := parseRate(in); err == nil {
			t.Errorf("%q accepted", in)
		}
	}
}

// syscallErr wraps an errno the way x/net does (a *net.OpError would too): errors.As finds it.
type syscallErr struct{ errno syscall.Errno }

func (e *syscallErr) Error() string { return "write: " + e.errno.Error() }
func (e *syscallErr) Unwrap() error { return e.errno }

// fectrace floor -min against the real encoder (review of #19): 20 back-to-back data packets
// sent at target 0 are 20 blocks of one; replayed with a minimum target of 2 they must cost
// what the encoder sends for the same packets at a constant target of 2: one block of 20.
func TestFloorMinMatchesEncoder(t *testing.T) {
	now := time.Unix(1e9, 0)
	run := func(target, minpar int) [][]byte {
		a := newAdapt(20, 0, 20, 0.001)
		a.last.Store(now.UnixNano()) // a report just arrived: target() is cur
		a.cur.Store(int32(target))
		p := &pool{}
		e := newEncoder(20, 20, 7, p, a)
		e.now = func() time.Time { return now }
		e.minpar = minpar
		var out [][]byte
		emit := func(b []byte) { out = append(out, append([]byte(nil), b...)) }
		for i := 0; i < 20; i++ {
			buf := p.get()
			e.add(buf, 100+i, emit) // sizes differ: parity is the largest shard
		}
		e.flush(emit)
		return out
	}
	recorded := run(0, 0)
	var ps []tracejoin.Packet
	for i, b := range recorded {
		if b[0] == tParity {
			t.Fatalf("target 0 sent parity")
		}
		ps = append(ps, tracejoin.Packet{Seq: binary.BigEndian.Uint32(b[1:5]), Idx: b[5], Len: uint16(len(b)), TX: int64(i), Judged: true})
	}
	if len(ps) != 20 || ps[0].Seq == ps[1].Seq {
		t.Fatalf("target 0: %d packets, not one block each", len(ps))
	}
	for _, n := range []int{0, 2} {
		var want int64
		parity := 0
		for _, b := range run(2, n) {
			if b[0] == tParity {
				want += int64(len(b))
				parity++
			}
		}
		f := tracejoin.Floor(&tracejoin.Result{Packets: ps}, tracejoin.Setting{BK: 20, Max: 20, Min: 2, N: n}, tracejoin.BothLost)
		if f.Blocks != 1 || f.AddedBytes != want || parity != 2 {
			t.Errorf("N %d: replay %d block(s), %d parity bytes; encoder %d parity packets, %d bytes", n, f.Blocks, f.AddedBytes, parity, want)
		}
	}
}
