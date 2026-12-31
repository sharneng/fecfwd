package main

import (
	"fmt"
	"strings"
	"sync"
	"testing"
)

func rxLimits(d *decoder) (evict, skip uint64) { c := d.counts(); return c.rxEvict, c.rxSkip }

// A block that cannot keep a packet under the per-decoder limit is counted once; blocks within
// the limit, and later packets of a counted block, add nothing.
func TestRxLimitedPerDecoder(t *testing.T) {
	d, s := newDecoder(&pool{}), newSink()
	d.bufferLimit = 3
	send(d, s, dataOf(100, 0, []byte("a")))
	send(d, s, dataOf(100, 1, []byte("b")))
	send(d, s, dataOf(101, 0, []byte("c")))
	if e, k := rxLimits(d); e != 0 || k != 0 {
		t.Fatalf("within the limit: evict %d skip %d", e, k)
	}
	send(d, s, dataOf(101, 1, []byte("d"))) // no room: 101 is evicted
	send(d, s, dataOf(101, 2, []byte("e")))
	send(d, s, dataOf(101, 3, []byte("f")))
	if e, k := rxLimits(d); e != 1 || k != 0 || !d.ring[101].evicted {
		t.Fatalf("one evicted block: evict %d skip %d", e, k)
	}
	send(d, s, dataOf(102, 0, []byte("g"))) // kept: evicting 101 gave its buffer back
	if e, _ := rxLimits(d); e != 1 {
		t.Fatalf("block within the limit counted: evict %d", e)
	}
	send(d, s, dataOf(102, 1, []byte("h"))) // 100 and 102 hold the limit
	if e, _ := rxLimits(d); e != 2 {
		t.Fatalf("second evicted block: evict %d", e)
	}
	for _, p := range []string{"a", "b", "c", "d", "e", "f", "g", "h"} {
		if s.got[p] != 1 {
			t.Fatalf("data %q delivered %d times", p, s.got[p])
		}
	}
}

// The skip branch: the missing shards do not fit. The block is counted once and still delivers
// the data it receives, before and after.
func TestRxLimitedSkip(t *testing.T) {
	d, s := newDecoder(&pool{}), newSink()
	d.bufferLimit = 2
	payloads := [][]byte{[]byte("first"), []byte("second")}
	sh := shardsFor(2, 1, 8, payloads, 0)
	send(d, s, dataOf(100, 0, payloads[0]))
	send(d, s, parityOf(100, 2, 2, 1, sh[2]))
	if e, k := rxLimits(d); e != 0 || k != 1 || d.rebuilt != 0 {
		t.Fatalf("skipped repair: evict %d skip %d rebuilt %d", e, k, d.rebuilt)
	}
	send(d, s, dataOf(100, 1, payloads[1]))
	if e, k := rxLimits(d); e != 0 || k != 1 {
		t.Fatalf("later data of a skipped block counted: evict %d skip %d", e, k)
	}
	if s.got["first"] != 1 || s.got["second"] != 1 {
		t.Fatalf("delivered %v", s.got)
	}
}

// Two sessions share the server's limit: the one that hits it counts, the other doesn't, and the
// server's total sums both.
func TestRxLimitedSharedServer(t *testing.T) {
	p := &pool{receive: &receiveBudget{limit: 4}}
	a, b := newDecoder(p), newDecoder(p)
	s := newSink()
	for i := 0; i < 3; i++ {
		send(a, s, dataOf(1, i, []byte("a")))
	}
	payloads := [][]byte{[]byte("first"), []byte("second")}
	sh := shardsFor(2, 1, 8, payloads, 0)
	send(b, s, dataOf(1, 0, payloads[0]))
	send(b, s, parityOf(1, 2, 2, 1, sh[2])) // the shared limit is full: evict
	send(b, s, dataOf(1, 1, payloads[1]))   // delivered, not counted again
	send(b, s, dataOf(2, 0, []byte("x")))   // kept: b's block 1 gave its buffer back
	send(b, s, dataOf(2, 1, []byte("y")))   // no room: evict
	if e, k := rxLimits(a); e != 0 || k != 0 {
		t.Fatalf("session within the limit counted: evict %d skip %d", e, k)
	}
	if e, k := rxLimits(b); e != 2 || k != 0 || s.got["second"] != 1 {
		t.Fatalf("limited session: evict %d skip %d", e, k)
	}
	a.discard() // the shared limit has room again: b's repair is skipped only for its own limit
	b.bufferLimit = 1
	send(b, s, dataOf(3, 0, payloads[0]))
	send(b, s, parityOf(3, 2, 2, 1, sh[2])) // b's own limit: evict
	if e, k := rxLimits(b); e != 3 || k != 0 {
		t.Fatalf("own limit: evict %d skip %d", e, k)
	}
	b.bufferLimit = 2
	send(b, s, dataOf(4, 0, payloads[0]))
	send(b, s, parityOf(4, 2, 2, 1, sh[2])) // kept, but no room to rebuild: skip
	var total dcount
	total.add(a.counts())
	total.add(b.counts())
	if total.rxLimited() != 4 || total.rxEvict != 3 || total.rxSkip != 1 {
		t.Fatalf("server total %+v", total)
	}
}

// A restart releases buffers without counting them, and the counter doesn't move for a new
// stream within the limit, across the sequence wrap.
func TestRxLimitedRestartAndWrap(t *testing.T) {
	d, s := newDecoder(&pool{}), newSink()
	d.bufferLimit = 2
	send(d, s, dataOf(100, 0, []byte("a")))
	send(d, s, dataOf(100, 1, []byte("b")))
	send(d, s, dataOf(101, 0, []byte("c"))) // evicted
	before := d.counts()
	d.restart()
	d.p.release()
	d.bufferLimit = 3 // room for a repair
	if d.counts() != before || before.rxEvict != 1 {
		t.Fatalf("restart changed the counters: %+v, before %+v", d.counts(), before)
	}
	payloads := [][]byte{[]byte("first"), []byte("second")}
	sh := shardsFor(2, 1, 8, payloads, 0)
	seq := ^uint32(0)
	send(d, s, parityOf(seq, 2, 2, 1, sh[2]))
	send(d, s, dataOf(seq, 0, payloads[0])) // repaired across the wrap, within the limit
	send(d, s, dataOf(0, 0, []byte("next")))
	if d.counts().rxLimited() != before.rxLimited() || d.rebuilt != 1 || s.got["second"] != 1 {
		t.Fatalf("after restart: rx-limited %d (was %d), rebuilt %d", d.counts().rxLimited(), before.rxLimited(), d.rebuilt)
	}
}

// The stats line shows the total and both causes.
func TestRxLimitedStatsLine(t *testing.T) {
	line := decLine(dcount{codecLimited: 4, rxEvict: 2, rxSkip: 1})
	if !strings.Contains(line, " codec-limited 4 rx-limited 3 (evict 2 skip 1)") {
		t.Fatalf("stats line %q", line)
	}
	if line := decLine(dcount{}); !strings.Contains(line, " rx-limited 0 (evict 0 skip 0)") {
		t.Fatalf("stats line %q", line)
	}
}

// With pipeline rx the decoder the stats line reads counts its limit in the same way.
func TestRxLimitedPipeline(t *testing.T) {
	for _, stages := range []int{2, 3} {
		t.Run(fmt.Sprintf("stages%d", stages), func(t *testing.T) {
			g := newPipeRig(t, stages, false)
			p := g.p
			p.x.d.bufferLimit = 1
			var wire [][]byte
			for seq := uint32(1); seq <= 20; seq++ {
				// Two data shards, parity unknown yet: the block wants to keep both.
				wire = append(wire, dataOf(seq, 0, []byte(fmt.Sprintf("a%02d", seq))), dataOf(seq, 1, []byte(fmt.Sprintf("b%02d", seq))))
			}
			p.start()
			var once sync.Once
			stop := func() { once.Do(func() { g.ledger(t, p.close(g.src)) }) }
			t.Cleanup(stop)
			g.send(t, wire)
			var c dcount
			waitFor(t, "rx-limited counted", func() bool {
				p.x.mu.Lock()
				defer p.x.mu.Unlock()
				c = p.x.d.counts()
				return c.rxLimited() > 0
			})
			if !strings.Contains(decLine(c), fmt.Sprintf(" rx-limited %d (evict %d skip 0)", c.rxEvict, c.rxEvict)) {
				t.Fatalf("stats line %q", decLine(c))
			}
			stop()
		})
	}
}
