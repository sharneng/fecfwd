package main

// -report-classes (issue #82): with each loss report the receiver also sends what it accounted in
// full blocks and in short ones, so that a peer with -steer can hold full blocks to -target and
// short blocks to -shorteps, each by its own result.
//
// tReportC, 42 bytes, integers big endian:
//
//	[0]      tReportC
//	[1]      k: the peer's data packets per full block, as -report-classes gives it
//	[2:6]    generation: random, per decoder; the counters start at 0 with it
//	[6:10]   sequence of class reports in this generation, from 1
//	[10:42]  eight counters, cumulative, mod 2^32: internal/fecmodel/classes.go
//
// It is a packet of its own, sent just before the tReport (or tReportT) it goes with, which stays
// as it was. So a peer that doesn't know it still gets its reports: it drops this one as bad.

import (
	"encoding/binary"
	"flag"
	"fmt"
	"math/rand/v2"
	"sync/atomic"
	"time"

	fm "github.com/sharneng/fecfwd/internal/fecmodel"
	tf "github.com/sharneng/fecfwd/internal/tracefmt"
)

var fReportClasses = flag.Int("report-classes", 0, "with each loss report, also send the loss in full and in short blocks, for a peer with -steer and -shorteps: the peer's data packets per full block, its -f k (0: off)")

const (
	tReportC   = 0xA9
	reportCLen = 10 + 4*fm.NClass
)

func isClassReport(b []byte, n int) bool { return n == reportCLen && b[0] == tReportC }

// Classes of an accounted block (block.class).
const (
	clsNone = iota // not counted: -report-classes off
	clsFull
	clsShort
	clsUnk
)

// classCount counts the accounted blocks by class. k 0: off.
type classCount struct {
	k        int
	gen, seq uint32
	c        [fm.NClass]uint32
	n        classTotals // the same, for the stats line
	held     classTotals // of the blocks in an open loss run, with -peer-max (longrun.go); in no report yet
}

// classTotals is the eight counters, and the blocks that -peer-max left out of them.
type classTotals [fm.NClass + 1]uint64

func newClassCount(k int) classCount { return classCount{k: k, gen: rand.Uint32()} }

func (c *classCount) count(i, n int, hold bool) {
	if hold {
		c.held[i] += uint64(int64(n))
		return
	}
	c.c[i] += uint32(n)
	c.n[i] += uint64(int64(n))
}

// account counts b, just accounted with k data packets, unrec of them lost. A block is full if it
// had k packets, or its last one arrived; without any parity a smaller one can't be told from a
// full one that lost its end, nor from a packet sent without parity. With -peer-max, hold says that
// b is in the open loss run, and cut that a run left out took part of it: then it doesn't count.
func (c *classCount) account(b *block, k, unrec int, hold, cut bool) {
	b.class = clsNone
	if c.k == 0 {
		return
	}
	if cut {
		c.n[fm.NClass]++
		return
	}
	if hold {
		c.held[fm.NClass]++
	}
	fail := min(unrec, 1)
	b.left = unrec
	switch {
	case b.k == c.k || b.k == 0 && b.has(c.k-1) && k == c.k:
		b.class = clsFull
		c.count(fm.FullData, k, hold)
		c.count(fm.FullLost, unrec, hold)
	case b.k > 0 && b.k < c.k:
		b.class = clsShort
		c.count(fm.ShortBlocks, 1, hold)
		c.count(fm.ShortFailed, fail, hold)
	default:
		b.class = clsUnk
		c.count(fm.UnkBlocks, 1, hold)
		c.count(fm.UnkFailed, fail, hold)
		c.count(fm.UnkData, k, hold)
		c.count(fm.UnkLost, unrec, hold)
	}
}

// late takes back one data packet of b that was charged as lost and arrived after all. The block
// keeps its class; it no longer counts as failed once all it was charged arrived. hold and cut are
// as in account, as of now.
func (c *classCount) late(b *block, hold, cut bool) {
	if b.class == clsNone || b.left == 0 || cut {
		return
	}
	b.left--
	switch b.class {
	case clsFull:
		c.count(fm.FullLost, -1, hold)
	case clsShort:
		if b.left == 0 {
			c.count(fm.ShortFailed, -1, hold)
		}
	case clsUnk:
		c.count(fm.UnkLost, -1, hold)
		if b.left == 0 {
			c.count(fm.UnkFailed, -1, hold)
		}
	}
}

// settle takes what became of the loss run whose blocks are held.
func (c *classCount) settle(e runEnd) {
	if e == runOpen || c.held[fm.NClass] == 0 {
		return
	}
	if e == runLeftOut {
		c.n[fm.NClass] += c.held[fm.NClass]
	} else {
		for i := range c.c {
			c.count(i, int(c.held[i]), false)
		}
	}
	c.held = classTotals{}
}

func (c *classCount) totals() classTotals { return c.n }

func (t *classTotals) add(o classTotals) {
	for i := range t {
		t[i] += o[i]
	}
}

func (t classTotals) String() string {
	if *fReportClasses == 0 {
		return ""
	}
	s := fmt.Sprintf(" | full-blocks data %d unrec %d short-blocks n %d failed %d unknown-blocks n %d failed %d data %d unrec %d",
		t[fm.FullData], t[fm.FullLost], t[fm.ShortBlocks], t[fm.ShortFailed], t[fm.UnkBlocks], t[fm.UnkFailed], t[fm.UnkData], t[fm.UnkLost])
	if *fPeerMax > 0 {
		s += fmt.Sprintf(" left-out-blocks n %d", t[fm.NClass])
	}
	return s
}

// buildClasses writes the decoder's next class report into b, records it in rx's trace, and returns its length.
func (d *decoder) buildClasses(b []byte, rx *stream, at int64) int {
	c := &d.cls
	c.seq++
	r := fm.ClassReport{K: c.k, Gen: c.gen, Seq: c.seq, C: c.c}
	putClassReport(b, &r)
	rx.traceClasses(tf.KClassTx, &r, fm.Mix{}, at)
	return reportCLen
}

func putClassReport(b []byte, r *fm.ClassReport) {
	b[0], b[1] = tReportC, byte(r.K)
	binary.BigEndian.PutUint32(b[2:6], r.Gen)
	binary.BigEndian.PutUint32(b[6:10], r.Seq)
	for i, v := range r.C {
		binary.BigEndian.PutUint32(b[10+4*i:], v)
	}
}

func readClassReport(b []byte) (r fm.ClassReport) {
	r.K, r.Gen, r.Seq = int(b[1]), binary.BigEndian.Uint32(b[2:6]), binary.BigEndian.Uint32(b[6:10])
	for i := range r.C {
		r.C[i] = binary.BigEndian.Uint32(b[10+4*i:])
	}
	return
}

// classReport takes a class report from the peer. The next loss report acts on it. Decode
// goroutine only.
func (a *adapt) classReport(b []byte, now time.Time, tx *stream, at int64) {
	if a == nil {
		return
	}
	r, x := readClassReport(b), a.sentMix()
	tx.traceClasses(tf.KClassRx, &r, x, at)
	a.classes.Report(r, a.k, x, now)
}

// steerZ is the latest corrections of any sender, for the stats line: thousandths of a parity
// packet (full blocks) and of ShortSteer.Z.
var steerZ struct{ full, short atomic.Int64 }

// countMix adds a closed block to what was sent lately. Encode goroutine only.
func (a *adapt) countMix(b fm.SentBlock, now time.Time) {
	if a.steer == nil || a.eps == 0 {
		return
	}
	if x, ok := a.mixCount.Add(b, now); ok {
		a.mix.Store(uint64(x.Full)<<48 | uint64(x.Short)<<32 | uint64(x.NoPar)<<16 | uint64(x.Up)<<8 | uint64(x.Down))
	}
}

func (a *adapt) sentMix() fm.Mix {
	v := a.mix.Load()
	return fm.Mix{Full: uint16(v >> 48), Short: uint16(v >> 32), NoPar: uint16(v >> 16), Up: uint8(v >> 8), Down: uint8(v)}
}
