package main

import "testing"

func TestDecoderRestartReleasesState(t *testing.T) {
	d, s := newDecoder(&pool{}), newSink()
	send(d, s, dataOf(100, 0, []byte("first")))
	send(d, s, dataOf(101, 0, []byte("second")))
	before := d.counts()
	d.restart()
	if d.started || d.bufferCount != 0 || d.held() != 0 {
		t.Fatalf("restart retained decoder state: started=%v, buffers=%d", d.started, d.bufferCount)
	}
	if d.counts() != before || len(d.p.pending) != 2 {
		t.Fatalf("restart changed counters or failed to retire both buffers")
	}
	d.p.release()
	send(d, s, dataOf(100, 0, []byte("new stream")))
	if s.got["new stream"] != 1 || d.dups != before.dups {
		t.Fatal("restart preserved duplicate state")
	}
}

func TestDecoderReceiveBudget(t *testing.T) {
	d, s := newDecoder(&pool{}), newSink()
	d.bufferLimit = 3 // exercise pressure with a few ordinary packets
	check := func() {
		t.Helper()
		if d.bufferCount != d.held() || d.bufferCount > d.bufferLimit {
			t.Fatalf("buffer accounting: counted %d held %d limit %d", d.bufferCount, d.held(), d.bufferLimit)
		}
	}
	for i, payload := range []string{"a", "b", "c", "d"} {
		send(d, s, dataOf(100+uint32(i/2), i%2, []byte(payload)))
		check()
	}
	send(d, s, dataOf(101, 2, []byte("late")))
	check()
	if s.got["d"] != 1 || s.got["late"] != 1 || !d.ring[101%ringSize].evicted {
		t.Fatal("budget pressure lost original data or retained the evicted block")
	}
	d.restart()
	check()
}

func TestDecoderRepairWithinBudgetAtWrap(t *testing.T) {
	d, s := newDecoder(&pool{}), newSink()
	// Deliver parity and one original shard across the normal sequence wrap.
	payloads := [][]byte{[]byte("first"), []byte("second")}
	sh := shardsFor(2, 1, 8, payloads, 0)
	seq := ^uint32(0)
	send(d, s, parityOf(seq, 2, 2, 1, sh[2]))
	send(d, s, dataOf(0, 0, []byte("next")))
	send(d, s, dataOf(seq, 0, payloads[0]))
	if s.got["first"] != 1 || s.got["second"] != 1 || s.got["next"] != 1 || d.rebuilt != 1 || d.bufferCount != 1 {
		t.Fatalf("wrap repair: delivered=%v rebuilt=%d held=%d", s.got, d.rebuilt, d.bufferCount)
	}
	for _, b := range d.sh {
		if b != nil {
			t.Fatal("repair scratch retained a buffer")
		}
	}
}

func TestDecoderRepairBudgetPressure(t *testing.T) {
	d, s := newDecoder(&pool{}), newSink()
	d.bufferLimit = 2
	payloads := [][]byte{[]byte("first"), []byte("second")}
	sh := shardsFor(2, 1, 8, payloads, 0)
	send(d, s, dataOf(100, 0, payloads[0]))
	send(d, s, parityOf(100, 2, 2, 1, sh[2]))
	if d.bufferCount != 0 || d.held() != 0 || d.rebuilt != 0 || !d.ring[100].evicted {
		t.Fatal("repair allocated beyond its budget or retained the evicted block")
	}
	send(d, s, dataOf(100, 1, payloads[1]))
	if s.got["first"] != 1 || s.got["second"] != 1 {
		t.Fatalf("received data after budget pressure: %v", s.got)
	}
}

func TestReceivePoolCacheLimit(t *testing.T) {
	p := &pool{}
	newDecoder(p)
	p.maxFree = 2
	for i := 0; i < 5; i++ {
		p.put(p.get())
	}
	p.release()
	if len(p.free) != 2 || len(p.pending) != 0 {
		t.Fatalf("free=%d pending=%d", len(p.free), len(p.pending))
	}
	p.get()
	if p.free[:cap(p.free)][1] != nil {
		t.Fatal("unused free slice slot retained a buffer")
	}

	sp := &spool{maxFree: 2}
	bs := make([][]byte, 5)
	for i := range bs {
		bs[i] = sp.take(nil, 1)[0]
	}
	sp.give(bs)
	if made, free := sp.counts(); made != 5 || free != 2 || sp.discarded != 3 {
		t.Fatalf("shared pool: made=%d free=%d discarded=%d", made, free, sp.discarded)
	}
}
