package main

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"math/rand"
	"net"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
	"unsafe"

	"golang.org/x/net/ipv4"
)

// pipeWire builds the wire packets of nb 20:10 blocks of numbered payloads, in send order,
// with losses: every 7th block loses 5 data packets (rebuilt), block lateBlock loses 15 of its
// 30 (beyond repair) and two of its lost data packets arrive late, after it has been evicted,
// so the decoder sends them from a received buffer it doesn't keep (the late-data case).
func pipeWire(nb, lateBlock int) [][]byte {
	e := newEncoder(20, 10, 1000, &pool{}, nil)
	var blocks [][][]byte
	var cur [][]byte
	emit := func(b []byte) { cur = append(cur, bytes.Clone(b)) }
	n := 0
	for range nb {
		cur = nil
		for range 20 {
			buf := make([]byte, bufSize)
			l := 40 + n%1200
			binary.BigEndian.PutUint32(buf[hdrLen+2:], uint32(n))
			for j := 4; j < l; j++ {
				buf[hdrLen+2+j] = byte(n + j)
			}
			e.add(buf, l+2, emit)
			n++
		}
		blocks = append(blocks, cur)
	}
	var wire, late [][]byte
	for bi, b := range blocks {
		for i, p := range b {
			switch {
			case bi == lateBlock && i < 15:
				if i == 3 || i == 9 {
					late = append(late, p)
				}
			case bi%7 == 3 && i%4 == 1 && i < 20:
			default:
				wire = append(wire, p)
			}
		}
		if bi == lateBlock+holdBlocks+2 {
			wire = append(wire, late...)
		}
	}
	return wire
}

// inlineOut is what the decoder sends for wire, one packet at a time (no pipeline rx).
func inlineOut(t *testing.T, wire [][]byte, from *net.UDPAddr) [][]byte {
	x := &rxPath{d: newDecoder(&pool{}), rw: newWriter(sock{}, nil), rb: make([]byte, reportMax), ra: from, server: unmapped(from)}
	x.rw.bw = discard{}
	var got [][]byte
	out := func(b []byte) { got = append(got, bytes.Clone(b)) }
	for _, p := range wire {
		buf := make([]byte, bufSize)
		copy(buf, p)
		msgs := []ipv4.Message{{N: len(p), Addr: from}}
		x.batch(msgs, [][]byte{buf}, time.Now(), 0, out, func(int, bool) bool { return true })
		x.rw.n = 0
	}
	return got
}

type discard struct{}

func (discard) WriteBatch(ms []ipv4.Message, _ int) (int, error) { return len(ms), nil }

// recorder is the pipeline writer's batchWriter: it copies what it sends, at the send call,
// so a buffer reused too early shows as wrong bytes. gate, if set, holds every call.
type recorder struct {
	mu   sync.Mutex
	got  [][]byte
	to   []net.Addr
	gate chan struct{}
	stop chan struct{}
	slow time.Duration // each call takes this long: the stages run ahead and reuse buffers
}

func (r *recorder) WriteBatch(ms []ipv4.Message, _ int) (int, error) {
	if r.gate != nil {
		select {
		case <-r.gate:
		case <-r.stop:
			return 0, net.ErrClosed
		}
	}
	if r.slow > 0 {
		time.Sleep(r.slow)
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	for _, m := range ms {
		r.got = append(r.got, bytes.Clone(m.Buffers[0]))
		r.to = append(r.to, m.Addr)
	}
	return len(ms), nil
}

func (r *recorder) count() int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return len(r.got)
}

type pipeRig struct {
	p    *rxPipe
	src  *net.UDPConn
	tx   *net.UDPConn
	rec  *recorder
	peer atomic.Pointer[net.UDPAddr]
}

func newPipeRig(t *testing.T, stages int, gated bool) *pipeRig {
	src, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	tx, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	from := tx.LocalAddr().(*net.UDPAddr)
	rs := newSock(src)
	sp := &spool{}
	x := &rxPath{d: newDecoder(&pool{src: sp}), rw: newWriter(rs, nil), rb: make([]byte, reportMax), ra: from, server: unmapped(from)}
	g := &pipeRig{src: src, tx: tx, rec: &recorder{}}
	if gated {
		g.rec.gate = make(chan struct{})
	}
	w := newWriter(sock{}, nil)
	w.bw = g.rec
	g.peer.Store(&net.UDPAddr{IP: net.IPv4(127, 0, 0, 2), Port: 1})
	g.p = newRxPipe(stages, rs, w, x, sp, g.peer.Load)
	g.rec.stop = g.p.stop
	t.Cleanup(func() { tx.Close() })
	return g
}

func (g *pipeRig) send(t *testing.T, wire [][]byte) {
	to := g.src.LocalAddr()
	for i, p := range wire {
		if _, err := g.tx.WriteTo(p, to); err != nil {
			t.Fatal(err)
		}
		if i%50 == 49 {
			time.Sleep(200 * time.Microsecond) // let batches vary in size
		}
	}
}

// ledger checks that reclaim returned every buffer the pipeline made, each once.
func (g *pipeRig) ledger(t *testing.T, bufs [][]byte) {
	t.Helper()
	seen := map[*byte]bool{}
	for _, b := range bufs {
		k := unsafe.SliceData(b)
		if seen[k] {
			t.Fatalf("buffer %p reclaimed twice", k)
		}
		seen[k] = true
	}
	if made, _ := g.p.sp.counts(); len(seen) != made-g.p.sp.discarded {
		t.Fatalf("reclaimed %d buffers, %d made, %d discarded", len(seen), made, g.p.sp.discarded)
	}
}

func waitFor(t *testing.T, what string, f func() bool) {
	t.Helper()
	for end := time.Now().Add(5 * time.Second); !f(); {
		if time.Now().After(end) {
			t.Fatalf("timed out waiting for %s", what)
		}
		time.Sleep(time.Millisecond)
	}
}

// The pipeline sends exactly what the inline loop sends, in order, with the right bytes:
// rebuilt packets and late data included, with the writer free or held until all is read.
func TestPipeMatchesInline(t *testing.T) {
	for _, stages := range []int{2, 3} {
		for _, mode := range []string{"free", "gated", "slow"} {
			gated := mode == "gated"
			t.Run(fmt.Sprintf("stages%d/%s", stages, mode), func(t *testing.T) {
				g := newPipeRig(t, stages, gated)
				if mode == "slow" {
					g.rec.slow = time.Millisecond
				}
				wire := pipeWire(100, 10)
				want := inlineOut(t, wire, g.tx.LocalAddr().(*net.UDPAddr))
				g.p.start()
				g.send(t, wire)
				if gated {
					time.Sleep(20 * time.Millisecond) // the writer is held: the stages back up
					close(g.rec.gate)
				}
				waitFor(t, "all packets", func() bool { return g.rec.count() >= len(want) })
				time.Sleep(10 * time.Millisecond)
				g.ledger(t, g.p.close(g.src))
				if len(g.rec.got) != len(want) {
					t.Fatalf("sent %d packets, want %d", len(g.rec.got), len(want))
				}
				for i := range want {
					if !bytes.Equal(g.rec.got[i], want[i]) {
						t.Fatalf("packet %d differs (seq %d)", i, binary.BigEndian.Uint32(want[i][2:]))
					}
				}
				if d := g.p.x.d; d.rebuilt == 0 || d.lateData == 0 {
					t.Fatalf("rebuilt %d late data %d: the input should exercise both", d.rebuilt, d.lateData)
				}
			})
		}
	}
}

// Each batch's packets go to the endpoint sampled when it was read: once the new one is seen,
// the old one never is again.
func TestPipePeerSnapshot(t *testing.T) {
	g := newPipeRig(t, 3, false)
	wire := pipeWire(40, 5)
	g.p.start()
	g.send(t, wire[:len(wire)/2])
	time.Sleep(20 * time.Millisecond)
	newPeer := &net.UDPAddr{IP: net.IPv4(127, 0, 0, 3), Port: 2}
	g.peer.Store(newPeer)
	g.send(t, wire[len(wire)/2:])
	want := len(inlineOut(t, wire, g.tx.LocalAddr().(*net.UDPAddr)))
	waitFor(t, "all packets", func() bool { return g.rec.count() >= want })
	g.ledger(t, g.p.close(g.src))
	switched := false
	for i, a := range g.rec.to {
		if a.(*net.UDPAddr) == newPeer {
			switched = true
		} else if switched {
			t.Fatalf("packet %d went to the old endpoint after the new one", i)
		}
	}
	if !switched {
		t.Fatal("never switched")
	}
}

// Stopping at any point, the writer held or not, reclaims every buffer exactly once.
func TestPipeStopReclaims(t *testing.T) {
	wire := pipeWire(80, 4)
	rng := rand.New(rand.NewSource(1))
	for i := range 40 {
		stages, gated := 2+i%2, i%4 >= 2
		g := newPipeRig(t, stages, gated)
		g.p.start()
		done := make(chan struct{})
		go func() {
			defer close(done)
			for _, p := range wire {
				if _, err := g.tx.WriteTo(p, g.src.LocalAddr()); err != nil {
					return
				}
			}
		}()
		time.Sleep(time.Duration(rng.Intn(3000)) * time.Microsecond)
		g.ledger(t, g.p.close(g.src))
		<-done
	}
}

// A slow writer must apply retirement-budget backpressure before the message queue fills.
// Use a small budget so normal traffic exercises the ownership limit without large allocations.
func TestPipeRetirementBudget(t *testing.T) {
	for _, stages := range []int{2, 3} {
		for _, resume := range []bool{true, false} {
			t.Run(fmt.Sprintf("stages%d/resume=%v", stages, resume), func(t *testing.T) {
				g := newPipeRig(t, stages, true)
				p := g.p
				p.retireLimit = 8
				p.x.d.bufferLimit = 4
				p.sp.maxFree = 16
				if err := g.src.SetReadBuffer(2 << 20); err != nil {
					t.Fatal(err)
				}
				var wire [][]byte
				for seq := uint32(1); seq <= 40; seq++ {
					payloads := [][]byte{[]byte(fmt.Sprintf("a%02d", seq)), []byte(fmt.Sprintf("b%02d", seq))}
					shards := shardsFor(2, 1, 8, payloads, 0)
					// Each short block has an ordinary recoverable loss. This completes
					// repairs even on platforms that receive one datagram per call.
					wire = append(wire, dataOf(seq, 0, payloads[0]), parityOf(seq, 2, 2, 1, shards[2]))
				}
				want := inlineOut(t, wire, g.tx.LocalAddr().(*net.UDPAddr))
				p.start()
				var once sync.Once
				stop := func() { once.Do(func() { g.ledger(t, p.close(g.src)) }) }
				t.Cleanup(stop)
				g.send(t, wire)
				waitFor(t, "retirement budget reached", func() bool { return p.retired.Load() >= p.retireLimit })

				// Count all live packet buffers, including reader slots, caches, repair,
				// and the writer's inaccessible retirement lists. A single packet can
				// transfer the open-block budget and need extra repair space.
				slots := batch
				if stages == 3 {
					slots *= pipeSlots
				}
				bound := slots + 2*spoolChunk + p.sp.maxFree + 2*p.x.d.bufferLimit + int(p.retireLimit)
				for end := time.Now().Add(25 * time.Millisecond); time.Now().Before(end); {
					p.sp.mu.Lock()
					live := p.sp.made - p.sp.discarded
					p.sp.mu.Unlock()
					if live > bound {
						t.Fatalf("retained %d bytes, bound %d", live*bufSize, bound*bufSize)
					}
					if p.retired.Load() > p.retireLimit+int64(2*p.x.d.bufferLimit) || len(p.freeMsg) == 0 {
						t.Fatal("retirement backlog exceeded the budget or filled the message queue")
					}
					time.Sleep(time.Millisecond)
				}
				waitFor(t, "stats lock available during backpressure", func() bool {
					if !p.x.mu.TryLock() {
						return false
					}
					defer p.x.mu.Unlock()
					return p.x.d.bufferCount <= p.x.d.bufferLimit
				})
				if g.rec.count() != 0 {
					t.Fatal("a gated writer unexpectedly finished a send")
				}
				if resume {
					close(g.rec.gate)
					waitFor(t, "all packets", func() bool { return g.rec.count() >= len(want) })
					waitFor(t, "retirements drained", func() bool { return p.retired.Load() == 0 })
				}
				stop()
				if resume {
					if len(g.rec.got) != len(want) {
						t.Fatalf("sent %d packets, want %d", len(g.rec.got), len(want))
					}
					for i, got := range g.rec.got {
						if !bytes.Equal(got, want[i]) {
							t.Fatalf("packet %d corrupted or out of order", i)
						}
					}
				}
			})
		}
	}
}

// A message holds at most `batch` packets: a batch that completes many blocks publishes
// several, with the writer held.
func TestPipeExpandedBatch(t *testing.T) {
	g := newPipeRig(t, 3, true)
	// Ten blocks whose parity comes last: the parity rebuilds 5 packets per block, and with
	// the data, one read batch can release more packets than fit in a message.
	wire := pipeWire(10, -100)
	g.p.start()
	g.send(t, wire)
	waitFor(t, "messages queued", func() bool { return len(g.p.fullMsg) > 0 })
	close(g.rec.gate)
	want := len(inlineOut(t, wire, g.tx.LocalAddr().(*net.UDPAddr)))
	waitFor(t, "all packets", func() bool { return g.rec.count() >= want })
	g.ledger(t, g.p.close(g.src))
}

// Ezra's review of #47: 64 real input datagrams emit 65 outputs, because the final parity repairs two data
// shards. An earlier late-data output retires its input before the stop boundary;
// stop then comes while the decoder publishes mid-batch, and reclaim must still find that buffer.
func TestPipeStopMidBatchKeepsRetirements(t *testing.T) {
	g := newPipeRig(t, 3, false)
	p := g.p
	p.cur = <-p.freeMsg
	for len(p.freeMsg) > 0 {
		p.fullMsg <- <-p.freeMsg
	} // all other message slots are held by the blocked writer/queue
	s := <-p.freeSlot
	p.slot = s
	s.n = batch
	s.to = g.peer.Load()
	s.now = time.Now()
	d := p.x.d
	d.started = true
	d.top = 100
	d.ring[1] = block{seq: 1, used: true, evicted: true}
	e := newEncoder(3, 2, 100, &pool{}, nil)
	var wire [][]byte
	for range 3 {
		b := make([]byte, bufSize)
		e.add(b, 4, func(x []byte) { wire = append(wire, bytes.Clone(x)) })
	}
	if len(wire) != 5 {
		t.Fatalf("got %d shards", len(wire))
	}
	for _, i := range []int{0, 3} {
		b := d.p.get()
		copy(b, wire[i])
		if !d.packet(b, len(wire[i]), func([]byte) {}) {
			t.Fatal("seed not kept")
		}
	}
	from := g.tx.LocalAddr().(*net.UDPAddr)
	for i := range batch {
		b := p.rp.get()
		s.bufs[i] = b
		s.msgs[i].Addr = from
		if i == batch-1 {
			copy(b, wire[4])
			s.msgs[i].N = len(wire[4])
			continue
		}
		seq := uint32(100 + i)
		if i == 0 {
			seq = 1
		}
		s.msgs[i].N = hdrLen + 4
		b[0] = tData
		binary.BigEndian.PutUint32(b[1:5], seq)
		b[5] = 0
		binary.BigEndian.PutUint16(b[6:8], 4)
	}
	close(p.stop)
	if p.decode(s) {
		t.Fatal("expected stopped publication")
	}
	g.ledger(t, p.reclaim())
}

func TestHistBuckets(t *testing.T) {
	for v := int64(0); v < 1<<20; v += 1 + v/7 {
		i := histBucket(v)
		if lo := histLow(i); lo > v || (i+1 < 256 && histLow(i+1) <= v) {
			t.Fatalf("%d in bucket %d [%d, %d)", v, i, lo, histLow(i+1))
		}
	}
	var h hist
	for v := int64(1); v <= 1000; v++ {
		h.add(v * 1000)
	}
	p50, p99, mx, n := h.take()
	if n != 1000 || mx != 1e6 || p50 < 440e3 || p50 > 500e3 || p99 < 860e3 || p99 > 990e3 {
		t.Fatalf("p50 %d p99 %d max %d n %d", p50, p99, mx, n)
	}
}

// With -debug pipe-prof, every sent packet gets a read->settle latency, and the stats line reports
// stages, handoffs, high-water marks and latency.
func TestPipeProf(t *testing.T) {
	old := pm
	pm = &pipeMetrics{}
	t.Cleanup(func() { pm = old })
	g := newPipeRig(t, 3, false)
	g.rec.slow = 200 * time.Microsecond
	wire := pipeWire(100, 10)
	want := len(inlineOut(t, wire, g.tx.LocalAddr().(*net.UDPAddr)))
	g.p.start()
	profLine() // start the interval
	g.send(t, wire)
	waitFor(t, "all packets", func() bool { return g.rec.count() >= want })
	line := profLine()
	g.ledger(t, g.p.close(g.src))
	for _, f := range []string{" rd cpu ", " dec cpu ", " wr cpu ", "| handoff batch avg ", "| hw batches-queued ", fmt.Sprintf("| read-settle p50 ")} {
		if !strings.Contains(line, f) {
			t.Fatalf("no %q in %q", f, line)
		}
	}
	if !strings.Contains(line, fmt.Sprintf(" n %d", want)) {
		t.Fatalf("latency count isn't %d packets: %q", want, line)
	}
	if pm.qbytes.cur.Load() != 0 || pm.retired.cur.Load() != 0 {
		t.Fatalf("bytes %d retired %d left after the drain", pm.qbytes.cur.Load(), pm.retired.cur.Load())
	}
}

// A queue that stays full across stats lines reads full in each (Ezra's #47 re-review), and
// handoff ages are never negative.
func TestPipeProfFullQueue(t *testing.T) {
	old := pm
	pm = &pipeMetrics{}
	t.Cleanup(func() { pm = old })
	g := newPipeRig(t, 3, true)
	g.p.start()
	var once sync.Once
	stop := func() [][]byte {
		var b [][]byte
		once.Do(func() { b = g.p.close(g.src) })
		return b
	}
	t.Cleanup(func() { stop() }) // before pm is restored
	g.send(t, pipeWire(100, 10))
	// the writer holds its flush at the gate; the decoder runs out of free messages
	waitFor(t, "the decoder to block", func() bool { return len(g.p.freeMsg) == 0 && len(g.p.fullMsg) > 0 })
	n := len(g.p.fullMsg)
	for i := range 2 {
		line := profLine()
		if !strings.Contains(line, fmt.Sprintf("msgs-queued %d ", n)) {
			t.Fatalf("line %d, want msgs-queued %d: %q", i, n, line)
		}
	}
	close(g.rec.gate)
	time.Sleep(20 * time.Millisecond)
	if strings.Contains(profLine(), "avg -") {
		t.Fatal("negative handoff age")
	}
	g.ledger(t, stop())
}

// A wait that spans a stats line is cut at the line: no phase shows more than the interval.
func TestProfPhaseCutAtLine(t *testing.T) {
	old := pm
	pm = &pipeMetrics{}
	t.Cleanup(func() { pm = old })
	s := &stageProf{name: "x"}
	profMu.Lock()
	saved, savedLast := profStages, profLast
	profStages, profLast = []*stageProf{s}, time.Now()
	profEpoch.Store(monoAt(profLast))
	profMu.Unlock()
	t.Cleanup(func() { profMu.Lock(); profStages, profLast = saved, savedLast; profMu.Unlock() })
	start := s.mark() - int64(5*time.Second) // a wait that began long before
	time.Sleep(10 * time.Millisecond)
	s.add(phIn, start)
	if v := s.ph[phIn].Load(); v > int64(time.Second) {
		t.Fatalf("charged %v of a 10ms interval", time.Duration(v))
	}
}
