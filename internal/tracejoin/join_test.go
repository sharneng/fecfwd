package tracejoin

import (
	"testing"

	tf "github.com/sharneng/fecfwd/internal/tracefmt"
)

// tpkt is one packet the sender sent: block seq, index, parity, and how it arrived. lag > 0 makes it
// arrive right after the packet sent lag blocks later; code is its raw RX validation code.
type tpkt struct {
	seq    uint32
	idx    byte
	parity bool
	lost   bool
	lag    uint32
	code   byte
}

type tblock struct {
	seq  uint32
	k, m int
}

// joinOf builds a TX and an RX set from blocks sent in order, 100 µs apart per packet, each
// arriving 1 ms after it was sent unless lost or held back, and joins them.
func joinOf(t *testing.T, blocks []tblock, mod map[[2]uint32]tpkt) *Result {
	t.Helper()
	const base = int64(1_700_000_000_000_000_000)
	var txr, rxr []tf.Record
	type arr struct {
		r     tf.Record
		after uint32 // arrive after this block's packets (lag), or 0: in order
		lag   bool
	}
	var held []arr
	now := uint32(0)
	flush := func(seq uint32) {
		rest := held[:0]
		for _, h := range held {
			if seq >= h.after {
				h.r.Time = now + 1000
				rxr = append(rxr, h.r)
			} else {
				rest = append(rest, h)
			}
		}
		held = rest
	}
	for _, b := range blocks {
		for i := 0; i < b.k+b.m; i++ {
			p := tpkt{seq: b.seq, idx: byte(i), parity: i >= b.k}
			if x, ok := mod[[2]uint32{b.seq, uint32(i)}]; ok {
				p.lost, p.lag, p.code = x.lost, x.lag, x.code
			}
			kind, rk := byte(tf.KTxData), byte(tf.KRxData)
			if p.parity {
				kind, rk = tf.KTxParity, tf.KRxParity
			}
			txr = append(txr, tf.Record{Kind: kind, Seq: p.seq, Idx: p.idx, Len: 100, Time: now})
			r := tf.Record{Kind: rk, Seq: p.seq, Idx: p.idx, Len: 100, Code: p.code, Time: now + 1000}
			switch {
			case p.lost:
			case p.lag > 0:
				held = append(held, arr{r: r, after: p.seq + p.lag})
			default:
				rxr = append(rxr, r)
			}
			now += 100
		}
		txr = append(txr, tf.Record{Kind: tf.KBlockClose, Seq: b.seq, Idx: byte(b.k), H0: byte(b.m), Time: now})
		flush(b.seq)
	}
	if len(held) > 0 {
		t.Fatalf("%d packets held past the last block", len(held))
	}
	end := tf.Record{Kind: tf.KEvent, Idx: tf.EvClose, Time: now + 1_000_000}
	txr, rxr = append(txr, end), append(rxr, end)
	h := tf.Header{Leg: "t", Dir: "down", FEC: "20:0:20", BaseWallNS: base}
	th, rh := h, h
	th.Role, th.Stream, rh.Role, rh.Stream = "server", "tx", "client", "rx"
	tx := &Set{ID: "tx", Header: th, Parts: []*tf.File{{Header: th, Records: txr}}}
	rx := &Set{ID: "rx", Header: rh, Parts: []*tf.File{{Header: rh, Records: rxr}}}
	return Join(Pair{TX: tx, RX: rx}, 1000)
}

// singles is n blocks of one data packet and no parity, from seq.
func singles(from uint32, n int) []tblock {
	var b []tblock
	for i := 0; i < n; i++ {
		b = append(b, tblock{seq: from + uint32(i), k: 1})
	}
	return b
}

func pkt(r *Result, seq uint32, idx byte) *Packet {
	for i := range r.Packets {
		if r.Packets[i].Seq == seq && r.Packets[i].Idx == idx {
			return &r.Packets[i]
		}
	}
	return nil
}

// consistent checks that per-packet flags, windows, block totals and the floor's N=0 replay agree.
func consistent(t *testing.T, r *Result) {
	t.Helper()
	flags := 0
	for i := range r.Packets {
		if r.Packets[i].Unrecovered {
			flags++
		}
	}
	win := 0
	for _, w := range mustWindows(t, r, 1_000_000) {
		win += w.DataUnrecov
	}
	f := Floor(r, Setting{BK: 20, Max: 20}, BothLost)
	if flags != r.DataUnrecovered || win != r.DataUnrecovered || f.Unrecovered != float64(r.DataUnrecovered) || f.BlocksLost != float64(r.BlocksLost) {
		t.Errorf("unrecovered: flags %d, windows %d, floor %v (blocks %v), join %d (blocks %d)",
			flags, win, f.Unrecovered, f.BlocksLost, r.DataUnrecovered, r.BlocksLost)
	}
}

// A late data packet the decoder accepted was forwarded: it is late, but not unrecovered (#25).
func TestJoinLateDataDelivered(t *testing.T) {
	for _, c := range []struct {
		lag     uint32
		code    byte
		outcome Outcome
		unrec   int
	}{
		{63, tf.RxOK, Delivered, 0},
		{64, tf.RxOK, Late, 0},
		{100, tf.RxOK, Late, 0},
		{2047, tf.RxOK, Late, 0},
		{2048, tf.RxStale, Late, 1}, // the decoder dropped it
	} {
		r := joinOf(t, singles(1, 2200), map[[2]uint32]tpkt{{10, 0}: {lag: c.lag, code: c.code}})
		p := pkt(r, 10, 0)
		if p.Outcome != c.outcome || r.DataUnrecovered != c.unrec || p.Unrecovered != (c.unrec > 0) {
			t.Errorf("lag %d: %v, unrecovered %d (flag %v), want %v, %d", c.lag, p.Outcome, r.DataUnrecovered, p.Unrecovered, c.outcome, c.unrec)
		}
		wantLate := 0
		if c.outcome == Late && c.code == tf.RxOK {
			wantLate = 1
		}
		if r.LateData != wantLate || r.LossRate() != 0 {
			t.Errorf("lag %d: late data forwarded %d, line loss %v", c.lag, r.LateData, r.LossRate())
		}
		consistent(t, r)
	}
}

// A 20:2 block loses one data packet and both parity, and another data packet arrives 100 blocks
// late: only the lost one is unrecovered, and the late one doesn't repair it.
func TestJoinLateDataDoesNotRepair(t *testing.T) {
	blocks := append([]tblock{{seq: 1, k: 20, m: 2}}, singles(2, 200)...)
	r := joinOf(t, blocks, map[[2]uint32]tpkt{
		{1, 3}: {lag: 100}, {1, 4}: {lost: true}, {1, 20}: {lost: true}, {1, 21}: {lost: true},
	})
	late, lost := pkt(r, 1, 3), pkt(r, 1, 4)
	if late.Outcome != Late || late.Unrecovered || lost.Outcome != Lost || !lost.Unrecovered {
		t.Errorf("late %v (unrecovered %v), lost %v (unrecovered %v)", late.Outcome, late.Unrecovered, lost.Outcome, lost.Unrecovered)
	}
	if r.DataUnrecovered != 1 || r.BlocksLost != 1 {
		t.Errorf("unrecovered %d in %d blocks, want 1 in 1", r.DataUnrecovered, r.BlocksLost)
	}
	consistent(t, r)

	// One parity in time: 19 of 22 in time, the late packet not counting, so still lost.
	r = joinOf(t, blocks, map[[2]uint32]tpkt{{1, 3}: {lag: 100}, {1, 4}: {lost: true}, {1, 21}: {lost: true}})
	if r.DataUnrecovered != 1 {
		t.Errorf("one parity in time: unrecovered %d, want 1", r.DataUnrecovered)
	}
	consistent(t, r)

	// Both parity in time: 20 of 22 in time, repaired.
	r = joinOf(t, blocks, map[[2]uint32]tpkt{{1, 3}: {lag: 100}, {1, 4}: {lost: true}})
	if r.DataUnrecovered != 0 {
		t.Errorf("both parity in time: unrecovered %d", r.DataUnrecovered)
	}
	consistent(t, r)
}

// A sender restart far behind the receiver's newest block: the decoder follows it, so the new
// session's packets are in time, not late.
func TestJoinRestartBehind(t *testing.T) {
	for _, next := range []uint32{100, 10_049 + 1<<31} {
		blocks := append(singles(10_000, 50), singles(next, 200)...)
		r := joinOf(t, blocks, nil)
		if r.Count[Late] != 0 || r.Count[Delivered] != 250 {
			t.Errorf("after restart to %d: delivered %d, late %d", next, r.Count[Delivered], r.Count[Late])
		}
		consistent(t, r)
	}
}

// The only recorded receipt of a data packet is a duplicate (the original fell outside the RX
// trace), arriving after the repair deadline. Its data was already delivered, so it isn't
// unrecovered, counts once, and doesn't rebuild the truly missing data packet beside it.
func TestJoinDuplicateOnlyLateData(t *testing.T) {
	blocks := append([]tblock{{seq: 1, k: 20, m: 2}}, singles(2, 200)...)
	r := joinOf(t, blocks, map[[2]uint32]tpkt{
		{1, 3}: {lag: 100, code: tf.RxDup}, {1, 4}: {lost: true}, {1, 20}: {lost: true}, {1, 21}: {lost: true},
	})
	dup, lost := pkt(r, 1, 3), pkt(r, 1, 4)
	if dup.Outcome != Late || dup.Unrecovered || !lost.Unrecovered {
		t.Errorf("duplicate %v (unrecovered %v), missing peer unrecovered %v", dup.Outcome, dup.Unrecovered, lost.Unrecovered)
	}
	if r.DataUnrecovered != 1 || r.BlocksLost != 1 || r.LateData != 1 || r.Dups != 0 {
		t.Errorf("unrecovered %d in %d blocks, late data %d, dups %d; want 1, 1, 1, 0", r.DataUnrecovered, r.BlocksLost, r.LateData, r.Dups)
	}
	consistent(t, r)
}

// Late parity can't supply the kth timely shard: two data lost, one parity in time, the other
// late, so 19 of 22 arrived in time and both data packets stay unrecovered.
func TestJoinLateParityDoesNotRepair(t *testing.T) {
	blocks := append([]tblock{{seq: 1, k: 20, m: 2}}, singles(2, 200)...)
	r := joinOf(t, blocks, map[[2]uint32]tpkt{{1, 4}: {lost: true}, {1, 5}: {lost: true}, {1, 21}: {lag: 100}})
	if p := pkt(r, 1, 21); p.Outcome != Late {
		t.Errorf("late parity: %v", p.Outcome)
	}
	if r.DataUnrecovered != 2 || r.LateData != 0 {
		t.Errorf("unrecovered %d, late data %d; want 2, 0", r.DataUnrecovered, r.LateData)
	}
	consistent(t, r)
}
