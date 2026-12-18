package main

// -pipeline-tx (issue #46, phase 2): the encode direction (WireGuard -> wire), client and
// server, split into goroutines.
//
//	-pipeline-tx 2: reader+encoder | writer
//	-pipeline-tx 3: reader | encoder | writer
//
// The encoder runs today's loop code (encPath): blocks, parity, -pace. Its sender's writer
// doesn't send: its send call hands the packets, in order, to the writing stage (handoff), which
// wraps them (-k) and sends them with sendmmsg, so the wrap and the send calls move off the
// encoder's core. Pacer waits, -status and -pace-obs counts are the encoder's, to the handoff.
//
// Buffers. A packet handed off points into a buffer the encoder's pool owns (a data buffer kept
// for its block, or a parity buffer). The pool runs in retire mode: a buffer it releases (the
// block closed and every packet pointing at it handed off: release, or releaseTo with -pace)
// is retired, not reused. After each send the encoder puts its retirements in the message
// being filled, after the packets that may point at them, and publishes it; the writer gives
// them to the shared pool once it has sent the message. Reader and encoder refill from there.
// A received buffer the encoder didn't keep (oversize, empty, no peer) stays in its slot.
//
// End: when the source socket closes (a reaped session), the reader closes the full-slot
// channel; the encoder sends nothing more, publishes what it holds and closes the full-message
// channel; the writer sends what is queued and returns. Buffers are left to the collector.
//
// Not with -trace (its stream would be written from two stages); -pace-obs is the encoder's.

import (
	"errors"
	"fmt"
	"log"
	"net"
	"sync"
	"time"

	"golang.org/x/net/ipv4"
)

var txPipeMode int // 0/1: off; 2 or 3: stages (from -pipeline-tx)

var txWriteHook func() // tests: runs before each of the writing stage's flushes

func parsePipelineTx() error {
	switch *fPipelineTx {
	case "off", "1", "":
		txPipeMode = 1
	case "2":
		txPipeMode = 2
	case "3":
		txPipeMode = 3
	default:
		return fmt.Errorf("-pipeline-tx %q: want off, 2 or 3", *fPipelineTx)
	}
	if txPipeMode > 1 && *fTrace != "" {
		return errors.New("-pipeline-tx: not with -trace")
	}
	return nil
}

type txSlot struct {
	msgs []ipv4.Message
	bufs [][]byte
	n    int
}

type txMsg struct {
	b      [][]byte
	to     []net.Addr
	retire [][]byte
}

type txPipe struct {
	src sock
	w   *writer // the wire writer (the writing stage's)
	p   *pool   // the encoder's
	sp  *spool
	rp  pool // the reader's (-pipeline-tx 3)

	freeSlot, fullSlot chan *txSlot
	freeMsg, fullMsg   chan *txMsg
	cur                *txMsg
	wg                 sync.WaitGroup
}

func newTxPipe(src sock, w *writer, p *pool) *txPipe {
	sp := &spool{}
	p.src, p.retire = sp, true
	t := &txPipe{src: src, w: w, p: p, sp: sp, rp: pool{src: sp},
		freeMsg: make(chan *txMsg, pipeMsgs), fullMsg: make(chan *txMsg, pipeMsgs)}
	for range pipeMsgs {
		t.freeMsg <- &txMsg{b: make([][]byte, 0, batch), to: make([]net.Addr, 0, batch)}
	}
	t.cur = <-t.freeMsg
	return t
}

// capture is the encoder's writer: what it "sends" goes to the writing stage.
func (t *txPipe) capture() *writer {
	w := &writer{s: t.src, bw: t, mmsg: true, msgs: make([]ipv4.Message, 4*batch), handoff: true}
	for i := range w.msgs {
		w.msgs[i].Buffers = make([][]byte, 1)
	}
	return w
}

// WriteBatch is the capture writer's send call: queue every message, in order.
func (t *txPipe) WriteBatch(ms []ipv4.Message, _ int) (int, error) {
	for i := range ms {
		if len(t.cur.b) == cap(t.cur.b) {
			t.publish()
		}
		t.cur.b = append(t.cur.b, ms[i].Buffers[0])
		t.cur.to = append(t.cur.to, ms[i].Addr)
		ms[i].Buffers[0], ms[i].Addr = nil, nil
	}
	return len(ms), nil
}

// publish sends the message being filled to the writer and takes a free one.
func (t *txPipe) publish() {
	t.fullMsg <- t.cur // room for every message: never blocks
	t.cur = <-t.freeMsg
}

// after runs after each send of the encoder: its retirements go after what it handed off.
func (t *txPipe) after() {
	m := t.cur
	m.retire = append(m.retire, t.p.ret...)
	clear(t.p.ret)
	t.p.ret = t.p.ret[:0]
	if len(m.b) > 0 || len(m.retire) > 0 {
		t.publish()
	}
}

// run runs the stages until the source socket closes.
func (t *txPipe) run(x *encPath) {
	t.wg.Add(1)
	go t.writeLoop()
	if txPipeMode == 3 {
		t.freeSlot, t.fullSlot = make(chan *txSlot, pipeSlots), make(chan *txSlot, pipeSlots)
		for range pipeSlots {
			s := &txSlot{msgs: make([]ipv4.Message, batch), bufs: make([][]byte, batch)}
			for i := range s.msgs {
				s.msgs[i].Buffers = make([][]byte, 1)
			}
			t.freeSlot <- s
		}
		go t.readLoop()
		t.encodeLoop(x)
	} else {
		x.inline(t.src, newReader(t.src, hdrLen), t.p, t.after)
	}
	t.after()
	close(t.fullMsg)
	t.wg.Wait()
}

func (t *txPipe) readLoop() {
	defer close(t.fullSlot)
	for s := range t.freeSlot {
		for {
			for i := range s.msgs {
				if s.bufs[i] == nil {
					s.bufs[i] = t.rp.get()
				}
				s.msgs[i].Buffers[0] = s.bufs[i][hdrLen:]
			}
			n, err := t.src.pc.ReadBatch(s.msgs, 0)
			if err == nil {
				s.n = n
				break
			}
			if errors.Is(err, net.ErrClosed) {
				return // session reaped
			}
			if t.src.readErr(err) {
				continue
			}
			log.Printf("read: %v", err)
			time.Sleep(10 * time.Millisecond)
		}
		t.fullSlot <- s // room for every slot: never blocks
	}
}

// encodeLoop is -pipeline-tx 3's encoder: batches from the reader, or the deadline.
func (t *txPipe) encodeLoop(x *encPath) {
	tm := time.NewTimer(time.Hour)
	tm.Stop()
	for {
		var tc <-chan time.Time
		if dl := x.deadline(); !dl.IsZero() {
			tm.Reset(time.Until(dl))
			tc = tm.C
		}
		select {
		case s, ok := <-t.fullSlot:
			tm.Stop()
			if !ok {
				x.snd.publish() // counts what was pushed; sends nothing
				return
			}
			x.batch(s.msgs, s.bufs, s.n, func(i int) { s.bufs[i] = nil })
			t.freeSlot <- s
		case <-tc:
			x.idle()
		}
		t.after()
	}
}

func (t *txPipe) writeLoop() {
	defer t.wg.Done()
	ms := make([]*txMsg, 0, pipeMsgs)
	for {
		m, ok := <-t.fullMsg
		if !ok {
			return
		}
		ms = append(ms, m)
	more:
		for len(ms) < pipeGather {
			select {
			case m, ok := <-t.fullMsg:
				if !ok {
					break more
				}
				ms = append(ms, m)
			default:
				break more
			}
		}
		for _, m := range ms {
			for j, b := range m.b {
				t.w.add(b, m.to[j])
			}
		}
		if txWriteHook != nil {
			txWriteHook()
		}
		t.w.flush()
		for _, m := range ms {
			t.sp.give(m.retire)
			clear(m.b)
			clear(m.to)
			clear(m.retire)
			m.b, m.to, m.retire = m.b[:0], m.to[:0], m.retire[:0]
			t.freeMsg <- m
		}
		ms = ms[:0]
	}
}
