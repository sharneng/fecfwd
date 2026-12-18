package main

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"math/rand"
	"net"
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

// inlineOut is what the decoder sends for wire, one packet at a time (no -pipeline).
func inlineOut(t *testing.T, wire [][]byte, from *net.UDPAddr) [][]byte {
	x := &rxPath{d: newDecoder(&pool{}), rw: newWriter(sock{}, nil), rb: make([]byte, reportLen), ra: from, server: unmapped(from)}
	x.rw.bw = discard{}
	var got [][]byte
	out := func(b []byte) { got = append(got, bytes.Clone(b)) }
	for _, p := range wire {
		buf := make([]byte, bufSize)
		copy(buf, p)
		msgs := []ipv4.Message{{N: len(p), Addr: from}}
		x.batch(msgs, [][]byte{buf}, time.Now(), 0, out, func(int, bool) {})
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
	x := &rxPath{d: newDecoder(&pool{src: sp}), rw: newWriter(rs, nil), rb: make([]byte, reportLen), ra: from, server: unmapped(from)}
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
	if made, _ := g.p.sp.counts(); len(seen) != made {
		t.Fatalf("reclaimed %d buffers, %d made", len(seen), made)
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
