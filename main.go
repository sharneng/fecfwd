// fecfwd: a lean forward-error-correction forwarder for UDP tunnels such as WireGuard.
//
// Client (-c): local WireGuard sends to -l; packets go FEC-encoded to the server at -r,
// and the server's packets come back decoded to whoever last sent to -l.
// Server (-s): clients reach it at -l; each client gets its own local socket towards
// -r (WireGuard), so WireGuard sees one endpoint per client.
//
// -f k:m sets the FEC this end adds to what it sends: m parity packets per k data
// packets. Each end chooses its own, e.g. 20:10 towards the lossy side, 20:1 back.
// -f k:min:max adapts m to the loss the other end reports (adapt.go).
//
// Per direction it is one goroutine, with batched socket I/O (recvmmsg/sendmmsg on
// Linux) and SIMD Reed-Solomon (github.com/klauspost/reedsolomon).
package main

import (
	"errors"
	"flag"
	"fmt"
	"log"
	"math"
	"math/rand/v2"
	"net"
	"net/netip"
	"os"
	"os/signal"
	"runtime"
	"runtime/metrics"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"golang.org/x/net/ipv4"

	fm "github.com/sharneng/fecfwd/internal/fecmodel"
	"github.com/sharneng/fecfwd/internal/pace"
	tf "github.com/sharneng/fecfwd/internal/tracefmt"
)

const (
	batch               = 64
	defaultSessionRate  = 4 // new-session allocation attempts per second
	defaultSessionBurst = 32
)

var (
	fClient           = flag.Bool("c", false, "client mode: -l is where local WireGuard sends, -r is the server")
	fServer           = flag.Bool("s", false, "server mode: -l is the public FEC port, -r is local WireGuard")
	fListen           = flag.String("l", "", "listen address, host:port")
	fRemote           = flag.String("r", "", "remote address, host:port")
	fLocalPeer        = flag.String("local-peer", "", "UDP client: authorized local sender and return destination, IPv4 host:port (empty: learn from valid local datagrams)")
	fFEC              = flag.String("f", "20:10", "FEC for what this end sends: k:m (m=0: none), or k:min:max to adapt m to the measured loss")
	fTarget           = flag.Float64("target", 100*defaultTarget, "with -f k:min:max: aim for at most this % of data lost after repair")
	fTimeout          = flag.Duration("timeout", 4*time.Millisecond, "close a partly filled block after this long")
	fStats            = flag.Duration("stats", 0, "log counters at this interval (0: never)")
	fDrop             = flag.Float64("drop", 0, "TEST ONLY: drop this share of received FEC packets")
	fRcvBuf           = flag.Int("rcvbuf", 4<<20, "socket receive buffer, bytes")
	fKey              = flag.String("k", "", "obfuscation key; both ends must match (empty: plain wire format; with -tun, \"-\" derives it from the preshared key)")
	fKeyFile          = flag.String("kfile", "", "read the obfuscation key from this file (keeps it out of ps)")
	fMaxSessions      = flag.Int("max-sessions", 32, "UDP server: maximum concurrent sessions, including those closing")
	fMaxSessionsPerIP = flag.Int("max-sessions-per-ip", 8, "UDP server: maximum concurrent sessions per source IPv4 address")
	fSessionRate      = flag.Int("session-rate", defaultSessionRate, "UDP server: new-session allocation attempts per second")
	fSessionBurst     = flag.Int("session-burst", defaultSessionBurst, "UDP server: burst capacity for new-session allocation attempts")
	fServerRXBytes    = flag.Int("server-rx-bytes", 32<<20, "UDP server: total open-block packet buffer budget, bytes")
	fMaxPkt           = flag.Int("maxpkt", defaultMaxPayload, "largest UDP payload forwarded, bytes; larger ones are dropped (both ends: the same)")
	fSteer            = flag.Bool("steer", false, "with -f k:min:max: steer the parity until the data lost after repair averages -target, instead of keeping it at most that")
	fShortEps         = flag.Float64("shorteps", 0, "with -f k:min:max: give a short block at least the parity for at most this % of such blocks to fail at the measured loss, capped by max (0: off)")
	fMinPar           = flag.Int("minpar", -1, "parity floor for a short block that gets parity: at least this many parity packets, capped by max (-1: 2 with -f k:min:max, else 0)")
)

var ob *obfs // nil: no obfuscation

var startDebug func() // set by pprof.go in builds with -tags pprof

type counters struct {
	in, out, enc, flushed, reports, oversize atomic.Uint64
	localSrcRejected                         atomic.Uint64 // local UDP datagrams refused by the client source policy
	sessionLimited                           atomic.Uint64 // valid frames from new peers denied by session ceilings
	sessionRateLimited                       atomic.Uint64 // valid new-session attempts denied by the allocation rate budget
	// Send failures, all sockets (issue #16). sendErrs: errors a send call returned, by trace
	// errno class. partial: sendmmsg calls that sent a prefix and returned the short count; Linux
	// discards their cause, so they have no class. abandoned: packets given up on. errq: messages
	// drained from wire sockets' error queues (ICMP errors, with IP_RECVERR).
	sendErrs                 [16]atomic.Uint64
	partial, abandoned, errq atomic.Uint64
}

var ctr counters

// ------------------------------------------------------------ batched socket I/O

type sock struct {
	c    *net.UDPConn
	pc   *ipv4.PacketConn
	errq bool // IP_RECVERR is on (wire sockets on Linux): see setRecvErr
	tun  *tunDevice
	wire bool
}

func newSock(c *net.UDPConn) sock {
	c.SetReadBuffer(*fRcvBuf)
	c.SetWriteBuffer(*fRcvBuf)
	return sock{c: c, pc: ipv4.NewPacketConn(c)}
}

// newWireSock is newSock for the socket that carries FEC packets: it reports qdisc drops as
// ENOBUFS (IP_RECVERR).
func newWireSock(c *net.UDPConn) sock {
	s := newSock(c)
	s.errq = setRecvErr(c)
	s.wire = true
	return s
}

func (s sock) readBatch(msgs []ipv4.Message) (int, error) {
	if s.tun != nil {
		return s.tun.readBatch(msgs)
	}
	return s.pc.ReadBatch(msgs, 0)
}

func (s sock) setReadDeadline(t time.Time) error {
	if s.tun != nil {
		return s.tun.SetReadDeadline(t)
	}
	return s.c.SetReadDeadline(t)
}

// drain empties the socket's error queue (with IP_RECVERR it holds ICMP errors, charged to the
// receive buffer until read).
func (s sock) drain() {
	if s.errq {
		ctr.errq.Add(uint64(drainErrQueue(s.c)))
	}
}

// readErr handles a read error: true if it was a socket error that the error queue explains
// (with IP_RECVERR an ICMP error is also reported by the next call), so read again at once.
func (s sock) readErr(err error) bool {
	var en syscall.Errno
	if !s.errq || !errors.As(err, &en) {
		return false
	}
	switch en {
	case syscall.ECONNREFUSED, syscall.EHOSTUNREACH, syscall.ENETUNREACH, syscall.EHOSTDOWN,
		syscall.ENETDOWN, syscall.EMSGSIZE, syscall.EPROTO, syscall.ETIMEDOUT, syscall.EACCES, syscall.EPERM:
		s.drain()
		return true
	}
	return false
}

type reader struct {
	s    sock
	off  int
	msgs []ipv4.Message
	bufs [][]byte
}

func newReader(s sock, off int) *reader {
	r := &reader{s: s, off: off, msgs: make([]ipv4.Message, batch), bufs: make([][]byte, batch)}
	for i := range r.msgs {
		r.msgs[i].Buffers = make([][]byte, 1)
	}
	return r
}

func (r *reader) read(p *pool) (int, error) {
	for i := range r.msgs {
		if r.bufs[i] == nil {
			r.bufs[i] = p.get()
		}
		r.msgs[i].Buffers[0] = r.bufs[i][r.off:]
	}
	return r.s.readBatch(r.msgs)
}

// take marks message i's buffer as kept by the caller.
func (r *reader) take(i int) {
	r.bufs[i], r.msgs[i].Buffers[0] = nil, nil
}

// batchWriter sends a batch: on Linux sendmmsg, elsewhere one message per call.
type batchWriter interface {
	WriteBatch(ms []ipv4.Message, flags int) (int, error)
}

type writer struct {
	s       sock
	bw      batchWriter // s.pc (tests replace it)
	mmsg    bool        // bw sends whole batches: a short count without error is a partial batch
	msgs    []ipv4.Message
	n       int
	ob      *obfs   // set on the wire side: packets are copied in wire form into obuf
	run     *padRun // with ob and -wire-gso: padding per run of equal-size packets (nil: per packet)
	authOvh int
	obuf    [][]byte
	// -trace, on the wire writer of an encode loop: per queued packet, its record until sent
	tr     *stream
	meta   []txMeta
	failed []byte
	// -pace: per queued message, when it entered the pacer's queue (ns, clock). Each message's
	// wait is told to waited, measured to the start of the send call that settles it (sent or
	// given up), so write time and stalls before the call count.
	enq    []int64
	clock  func() int64
	waited func(ns int64)
	// -status: called before the send calls of every flush, implicit ones (add with a full
	// buffer) included, so the sender's counts are published before a send can block.
	beforeFlush func()
	// -pace-obs: told when a flush with packets begins and ends, and of each send call: its
	// start and return (clock), the packets it settled and how (tf.Settle* | errno class << 4).
	flushing func(begin bool)
	called   func(start, end int64, n int, flags byte)
	// -pipeline-tx: the encoding stage's writer, whose "send" hands packets to the writing stage;
	// that stage's writer counts them out
	handoff bool        // -pipeline-tx: hands packets to the writing stage; no ctr.out
	wraps   bool        // handoff: the writing stage wraps (-k): charge the obfs overhead
	halt    func() bool // -pipeline-tx's wire writer: true once reaped; no new send call starts
	// TUN mode: the TUN writer (bw, unless a test replaced it) and, with -k, each queued
	// packet's padding, which tw applies after sealing (issue #52)
	tw   *tunWireWriter
	pads []int8
}

// obfuscates reports whether what this writer sends gets -k's wrapping, here or later.
func (w *writer) obfuscates() bool { return w.ob != nil || w.wraps || w.pads != nil }

// addAt is add for a message queued since at (ns, w.clock).
func (w *writer) addAt(b []byte, to net.Addr, at int64) {
	w.add(b, to)
	w.enq[w.n-1] = at
}

// settle tells waited the wait of messages [i, j), settled by a call that started at t.
func (w *writer) settle(i, j int, t int64) {
	if w.enq == nil {
		return
	}
	for ; i < j; i++ {
		w.waited(t - w.enq[i])
	}
}

// call tells called of one send call (see writer.called).
func (w *writer) call(start, end int64, n int, flags byte) {
	if w.called != nil {
		w.called(start, end, n, flags)
	}
}

// trace makes the writer record what it sends into tx (nil: off).
func (w *writer) trace(tx *stream) {
	if tx == nil {
		return
	}
	w.tr, w.meta, w.failed = tx, make([]txMeta, len(w.msgs)), make([]byte, len(w.msgs))
}

func newWriter(s sock, o *obfs) *writer {
	w := &writer{s: s, bw: s.pc, mmsg: runtime.GOOS == "linux", msgs: make([]ipv4.Message, 4*batch), ob: o}
	if s.tun != nil {
		w.bw, w.mmsg = s.tun, false
	}
	if s.wire && tunAuth != nil {
		// -k in TUN mode (issue #52) is applied outermost, after sealing, by the TUN writer at
		// the send call. This writer only chooses each packet's padding (pads).
		w.authOvh = tunOverhead
		w.tw = &tunWireWriter{t: tunAuth, bw: w.bw, ob: o}
		w.bw = w.tw
		if o != nil {
			w.pads = make([]int8, len(w.msgs))
		}
		w.ob, o = nil, nil
	}
	for i := range w.msgs {
		w.msgs[i].Buffers = make([][]byte, 1)
	}
	if o != nil {
		w.obuf = make([][]byte, len(w.msgs))
		for i := range w.obuf {
			w.obuf[i] = make([]byte, bufSize+obfsOvh+1)
		}
	}
	return w
}

func (w *writer) add(b []byte, to net.Addr) {
	if w.n == len(w.msgs) {
		w.flush()
	}
	m := &w.msgs[w.n]
	inner := b
	pad := 0
	if w.ob != nil || w.pads != nil {
		p := -1
		if w.run != nil && !gctr.off.Load() { // a refused group turned -wire-gso off: per packet
			p = w.run.pad(len(b), to)
		}
		if w.ob != nil {
			b = w.ob.wrapPad(w.obuf[w.n], b, p)
			pad = len(b) - len(inner) - obfsPre - 1
		} else { // TUN: the TUN writer wraps at the send call, with this padding
			if p < 0 {
				p = drawPad()
			}
			w.pads[w.n], pad = int8(p), p
		}
	}
	if w.tr != nil {
		w.meta[w.n].set(inner, pad)
	}
	m.Buffers[0], m.Addr = b, to
	w.n++
}

// unwire turns a received wire packet into the plain inner packet; -1: not ours, or too long.
func unwire(buf []byte, n int) int {
	if ob == nil {
		if n > maxInner && !isReport(buf, n) {
			ctr.oversize.Add(1)
			return -1
		}
		return n
	}
	if n > maxRecv+obfsOvh {
		ctr.oversize.Add(1)
		return -1
	}
	n = ob.unwrap(buf, n)
	if n > maxInner && !isReport(buf, n) { // data and parity keep their limit
		ctr.oversize.Add(1)
		return -1
	}
	return n
}

func (w *writer) flush() {
	if w.beforeFlush != nil {
		w.beforeFlush()
	}
	var start int64
	if w.tr != nil {
		if w.n == 0 {
			return
		}
		start = trc.now()
	}
	if w.failed != nil {
		clear(w.failed[:w.n])
	}
	if w.flushing != nil && w.n > 0 {
		w.flushing(true)
	}
	retried := -1 // the message already sent again after a socket error
	for off := 0; off < w.n; {
		if w.halt != nil && w.halt() {
			break // -pipeline-tx: the session was reaped; the rest is dropped (a call under way finished)
		}
		var t, end int64
		if w.enq != nil {
			t = w.clock()
		}
		if w.pads != nil {
			w.tw.pads = w.pads[off:w.n]
		}
		k, err := w.bw.WriteBatch(w.msgs[off:w.n], 0)
		if w.called != nil {
			end = w.clock()
		}
		k = max(k, 0)
		w.settle(off, min(off+k, w.n), t)
		if err == nil && k > 0 {
			var fl byte
			if k < w.n-off && w.mmsg {
				fl = tf.SettlePartial
				// sendmmsg failed after a prefix and discarded the error: no class. Send the rest.
				// The error may have been a pending ICMP error, now consumed: its message is still
				// on the error queue, and no later error will say so. Drain it here.
				ctr.partial.Add(1)
				w.s.drain()
			}
			w.call(t, end, k, fl)
			off += k
			continue
		}
		// An error returned by the call, for the message at off (Linux: nothing was sent).
		var c byte = tf.ErrOther
		if err != nil {
			c = errClass(err)
		}
		fl := tf.SettleError | c<<4
		off += k
		if off >= w.n {
			w.call(t, end, k, fl)
			break
		}
		ctr.sendErrs[c].Add(1)
		if w.s.errq {
			w.s.drain()
			if (c == tf.ErrConnRefused || c == tf.ErrUnreachable) && retried != off {
				// With IP_RECVERR an ICMP error about any earlier packet, to any peer, fails the
				// next send call once. Send this message again; a second failure is its own.
				retried = off
				w.call(t, end, k, fl|tf.SettleRetry)
				continue
			}
		}
		// e.g. ENOBUFS (the qdisc dropped it), ECONNREFUSED from a closed local port, no route:
		// drop this one, go on
		ctr.abandoned.Add(1)
		if w.failed != nil {
			w.failed[off] = c
		}
		w.settle(off, off+1, t)
		w.call(t, end, k+1, fl|tf.SettleAbandoned)
		off++
	}
	if w.flushing != nil && w.n > 0 {
		w.flushing(false)
	}
	if w.tr != nil {
		w.tr.traceSent(w.meta[:w.n], w.failed[:w.n], start, trc.now())
	}
	if !w.handoff {
		ctr.out.Add(uint64(w.n))
	}
	w.drop() // settled messages must not retain packet buffers after the pool releases them
}

// drop clears packet references after a send or when a stopped writer abandons its queue.
func (w *writer) drop() {
	for i := range w.n {
		w.msgs[i].Buffers[0], w.msgs[i].Addr = nil, nil
	}
	w.n = 0
}

// ------------------------------------------------------------ the two directions

// wireGSO sets up -wire-gso on an encode loop's wire writer: its sends go through a gsoWriter
// and, with -k, its padding is chosen per run (issue #52).
func wireGSO(w *writer) {
	if !*fWireGSO || !gsoOn || !w.mmsg {
		return
	}
	if w.obfuscates() {
		w.run = newPadRun(*fGSOLimit, w.authOvh)
	}
	if aw, ok := w.bw.(*tunWireWriter); ok {
		aw.bw = newGSOWriter(aw.bw, *fGSOLimit)
	} else {
		w.bw = newGSOWriter(w.bw, *fGSOLimit)
	}
}

// encodeLoop reads plain packets from src, encodes, and writes them to dst towards *to.
// acceptSrc, if set, checks the source of a valid local payload before it is encoded.
// The client uses this to authorize or learn WireGuard's local endpoint.
// tx, if set, records what is sent (-trace).
//
// stop, if set, is closed by the server's reaper before it closes src: with -pipeline-tx,
// nothing more is sent after it, and what is queued is dropped.
func encodeLoop(src, dst sock, to func() net.Addr, k, m int, a *adapt, acceptSrc func(net.Addr) bool, tx *stream, stop <-chan struct{}) {
	p := &pool{}
	seq := rand.Uint32()
	e := newEncoder(k, m, seq, p, a)
	e.tr = tx
	e.minpar = *fMinPar
	tx.event(tf.EvOpen, seq, 0)
	w := newWriter(dst, ob)
	wireGSO(w)
	var tp *txPipe
	if txPipeMode > 1 {
		// -pipeline-tx: the encoder's writer only hands packets to the writing stage, which
		// sends them with w (issue #46)
		tp = newTxPipe(src, w, p, stop)
		w = tp.capture()
	}
	w.trace(tx)
	snd := newSender(w, p)
	snd.a = a
	register(snd)
	defer unregister(snd)
	x := &encPath{e: e, snd: snd, to: to, acceptSrc: acceptSrc}
	x.emit = func(b []byte) { snd.push(b, x.addr) }
	e.emitEps = func(b []byte) { snd.pushEps(b, x.addr) }
	if tp != nil {
		tp.run(x)
		return
	}
	x.inline(src, newReader(src, hdrLen), p, nil, nil)
}

// encPath is an encode loop's state and steps: the inline loop and -pipeline-tx's encoding
// stage run the same code.
type encPath struct {
	e         *encoder
	snd       *sender
	to        func() net.Addr
	acceptSrc func(net.Addr) bool
	addr      net.Addr
	emit      func([]byte)
}

// deadline is when the loop must act without input: the open block's timeout, or the next
// queued send (zero: none).
func (x *encPath) deadline() time.Time {
	var dl time.Time
	if x.e.n > 0 {
		dl = x.e.opened.Add(*fTimeout)
	}
	if t, ok := x.snd.next(); ok && (dl.IsZero() || t.Before(dl)) {
		dl = t
	}
	return dl
}

// idle runs when the deadline passed with nothing read: closes an expired block, sends what
// is due.
func (x *encPath) idle() {
	x.addr = x.to()
	if (x.addr != nil || tunAuth != nil) && x.e.n > 0 && time.Since(x.e.opened) >= *fTimeout {
		x.e.flush(x.emit)
		ctr.flushed.Add(1)
	}
	x.snd.send()
}

// batch encodes n received messages (payload at bufs[i][hdrLen:]) and sends what is due.
// take(i) follows each buffer the encoder keeps.
func (x *encPath) batch(msgs []ipv4.Message, bufs [][]byte, n int, take func(i int)) {
	x.addr = x.to()
	e := x.e
	// -status: every datagram read from WireGuard, whether encoded or not (oversize, empty,
	// no peer yet). A truncated read counts the bytes read, at most the buffer.
	var rb uint64
	for i := 0; i < n; i++ {
		rb += uint64(msgs[i].N)
	}
	if n > 0 {
		stc.dataPkts.Add(uint64(n))
		stc.dataBytes.Add(rb)
	}
	var enc uint64
	for i := 0; i < n; i++ {
		msg := &msgs[i]
		if msg.N > maxPayload {
			ctr.oversize.Add(1) // or truncated: the buffer holds more than maxPayload
			continue
		}
		if msg.N <= 0 {
			continue
		}
		if *fTun != "" && !tunIPOK(bufs[i][hdrLen:hdrLen+msg.N], nil) {
			tunBadIP.Add(1)
			continue
		}
		if x.acceptSrc != nil && !x.acceptSrc(msg.Addr) {
			ctr.localSrcRejected.Add(1)
			continue
		}
		if x.acceptSrc != nil || tunAuth != nil {
			x.addr = x.to()
		}
		if x.addr == nil {
			continue
		}
		e.add(bufs[i], msg.N, x.emit)
		take(i)
		enc++
	}
	ctr.enc.Add(enc)
	if e.n > 0 && time.Since(e.opened) >= *fTimeout {
		e.flush(x.emit)
		ctr.flushed.Add(1)
	}
	x.snd.send()
}

// inline is the encode loop on one goroutine: read with the deadline set, encode, send. after,
// if set, runs after every send (-pipeline-tx 2: publish to the writing stage).
// stopped, if set, ends the loop when true (checked after each step).
func (x *encPath) inline(src sock, r *reader, p *pool, after func(), stopped func() bool) {
	snd := x.snd
	o := snd.obs // -pace-obs: the loop's phases (nil: off)
	if o != nil {
		o.hold() // the loop's first observations
		defer o.free()
	}
	var deadline time.Time // the read deadline set: the block timeout, or the next queued send
	for {
		dl := x.deadline()
		if !dl.Equal(deadline) {
			src.setReadDeadline(dl)
			deadline = dl
		}
		if o != nil {
			o.wait(dl)
		}
		n, err := r.read(p)
		if o != nil {
			o.read(readHow(err))
		}
		if stopped != nil && stopped() {
			return
		}
		if err != nil {
			if errors.Is(err, os.ErrDeadlineExceeded) {
				x.idle()
				if after != nil {
					after()
				}
				continue
			}
			if errors.Is(err, net.ErrClosed) {
				snd.publish() // counts what was pushed; sends nothing
				return        // session reaped
			}
			log.Printf("read: %v", err)
			if o != nil {
				o.errSleep()
			}
			time.Sleep(10 * time.Millisecond)
			continue
		}
		x.batch(r.msgs, r.bufs, n, r.take)
		if after != nil {
			after()
		}
	}
}

// readHow classifies a read's return for -pace-obs (tf.Read*).
func readHow(err error) uint32 {
	switch {
	case err == nil:
		return tf.ReadData
	case errors.Is(err, os.ErrDeadlineExceeded):
		return tf.ReadDeadline
	case errors.Is(err, net.ErrClosed):
		return tf.ReadClosed
	}
	return tf.ReadError
}

var testDrops atomic.Uint64 // packets -drop dropped (shown in the stats line when -drop is set)

func lossy() bool {
	if *fDrop > 0 && rand.Float64() < *fDrop {
		testDrops.Add(1)
		return true
	}
	return false
}

// ------------------------------------------------------------ client

func client(k, mmin, mmax int, configuredPeer *net.UDPAddr) {
	la, err := net.ResolveUDPAddr("udp4", *fListen)
	check(err)
	ra, err := net.ResolveUDPAddr("udp4", *fRemote)
	check(err)
	var local sock
	var wireAddr *net.UDPAddr
	if *fTun != "" {
		if la.Port == 0 && (tunAuth == nil || *fServer) || (tunAuth == nil || *fClient) && (ra.Port == 0 || ra.IP == nil || ra.IP.IsUnspecified()) {
			log.Fatal("-tun hub/unsafe mode needs a local UDP port; initiator/unsafe mode needs a remote IP and port")
		}
		tun, err := openTun(*fTun)
		check(err)
		local.tun = tun
		wireAddr = la
	} else {
		lc, err := net.ListenUDP("udp4", la)
		check(err)
		local = newSock(lc)
	}
	// Not connected: the kernel picks the source address per send, so a new WAN
	// address (PPPoE re-dial) is used at once.
	rc, err := net.ListenUDP("udp4", wireAddr)
	check(err)
	remote := newWireSock(rc)
	if tunAuth != nil {
		tunAuth.start(rc, ra)
	}
	server := unmapped(ra)
	role := "client"
	if *fTun != "" && *fServer {
		role = "server"
	}
	txs := trc.newStream(role, "tx", addrString(rc.LocalAddr()), ra.String(), 0)
	rxs := trc.newStream(role, "rx", addrString(rc.LocalAddr()), ra.String(), 0)
	rxs.event(tf.EvOpen, 0, 0)

	peer := newLocalPeer(configuredPeer)
	acceptSrc := peer.accept
	if local.tun != nil {
		peer.addr.Store(ra) // fixed TUN destination; its device writer ignores the address
		acceptSrc = nil     // TUN has no UDP sender to learn or authorize
	}
	a := adaptFor(k, mmin, mmax)
	if a != nil {
		a.tr = txs
	}
	toPeer := func() net.Addr { return ra }
	if tunAuth != nil {
		toPeer = tunAuth.endpoint
	}
	go encodeLoop(local, remote, toPeer, k, mmax, a, acceptSrc, txs, nil)

	// decode: server -> local WireGuard
	x := &rxPath{rxs: rxs, txs: txs, a: a, rw: newWriter(remote, ob), rb: make([]byte, reportMax), cb: make([]byte, reportCLen), ra: ra, server: server}
	p := &pool{}
	var sp *spool
	if pipeMode > 1 {
		sp = &spool{}
		p.src = sp
	}
	x.d = newDecoder(p)
	go stats(func() (dcount, int) {
		x.mu.Lock()
		defer x.mu.Unlock()
		return x.d.counts(), -1
	})
	if pipeMode > 1 {
		newRxPipe(pipeMode, remote, newLocalWriter(local), x, sp, peer.addr.Load).start()
		select {} // the pipeline runs for the life of the process
	}
	r := newReader(remote, 0)
	w := newLocalWriter(local)
	var to net.Addr
	var at int64 // -pipe-prof: the batch's read time
	out := func(b []byte) { w.add(b, to) }
	if pm != nil {
		pm.latency(w)
		out = func(b []byte) { w.addAt(b, to, at) }
	}
	took := func(i int, kept bool) bool {
		if kept {
			r.take(i)
		}
		if len(p.pending)*bufSize >= receiveRetireBytes {
			// Limit pending buffers even within a batch. The writer may block.
			x.mu.Unlock()
			w.flush()
			p.release()
			x.mu.Lock()
		}
		return true
	}
	prof := profStage("inline")
	for {
		t := prof.mark()
		n, err := r.read(p)
		t = prof.add(phIO, t)
		if err != nil {
			if r.s.readErr(err) {
				continue
			}
			log.Printf("read: %v", err)
			time.Sleep(10 * time.Millisecond)
			continue
		}
		if a := peer.addr.Load(); a != nil {
			to = a
		} else {
			continue
		}
		now := time.Now()
		if pm != nil {
			at = monoAt(now)
		}
		x.batch(r.msgs[:n], r.bufs, now, traceNow(), out, took)
		t = prof.mark()
		w.flush()
		x.rw.flush()
		prof.add(phIO, t)
		p.release()
		prof.done(1)
	}
}

// rxPath is the client's decode of received wire packets: unwire, reports, FEC decode, and
// the reports it sends back. The inline loop and the -pipeline decoder share it.
type rxPath struct {
	d           *decoder
	rxs, txs    *stream
	a           *adapt
	rw          *writer // reports back to the server
	rb, cb      []byte  // report buffers
	lastRep     time.Time
	tunInstance uint64
	ra          *net.UDPAddr
	server      netip.AddrPort
	mu          sync.Mutex // the decoder's counters, for the stats line
}

// batch decodes received messages (bufs[i] holds msgs[i]) read at now (tnow: trace clock).
// Decoded packets go to out. took(i, kept) follows each packet the decoder was given: kept,
// the decoder keeps bufs[i] (the caller must not reuse it). A false return from took stops
// the batch once ownership of that input is settled.
func (x *rxPath) batch(msgs []ipv4.Message, bufs [][]byte, now time.Time, tnow int64, out func([]byte), took func(i int, kept bool) bool) {
	d, rxs := x.d, x.rxs
	got := false
	x.mu.Lock()
	for i := range msgs {
		msg := &msgs[i]
		ua, ok := msg.Addr.(*net.UDPAddr)
		if !ok || (tunAuth == nil && unmapped(ua) != x.server) || lossy() {
			continue
		}
		ln := msg.N
		if tunAuth != nil {
			ln = tunAuth.openWire(bufs[i], ln, ua, now)
			if ln == 0 {
				continue
			} // handshake or keepalive
		} else {
			ln = unwire(bufs[i], ln)
		}
		if ln < 0 {
			rxs.traceRx(bufs[i], -1, msg.N, unwireCode(msg.N), tnow)
			continue
		}
		if tunAuth != nil {
			instance := tunAuth.remoteInstance.Load()
			if x.tunInstance != instance {
				if x.tunInstance != 0 {
					d.restart()
					if x.a != nil {
						x.a.restartPeer()
					}
				}
				x.tunInstance = instance
				peerT.follow(instance)
			}
		}
		if isReport(bufs[i], ln) {
			ctr.reports.Add(1)
			x.txs.traceReport(tf.KReportRx, bufs[i], x.a.takeShare(now), tnow)
			if x.a != nil {
				x.a.report(bufs[i], now)
			}
			peerT.report(bufs[i], ln, now)
			continue
		}
		if isClassReport(bufs[i], ln) {
			x.a.classReport(bufs[i], now, x.txs, tnow)
			continue
		}
		ctr.in.Add(1)
		got = true
		var rec tf.Record
		bad, dups, stale := d.bad, d.dups, d.stale
		if rxs != nil {
			rec = rxRecord(bufs[i], ln, msg.N)
		}
		kept := d.packet(bufs[i], ln, out)
		if rxs != nil {
			rec.Code = rxCode(bad, dups, stale, d)
			rxs.rec(&rec, tnow)
		}
		if !took(i, kept) {
			break
		}
	}
	if got && now.Sub(x.lastRep) >= reportEvery {
		if *fReportClasses > 0 {
			x.rw.add(x.cb[:d.buildClasses(x.cb, rxs, tnow)], x.ra) // first: the report it goes with acts on it
		}
		x.rw.add(x.rb[:buildReport(d, x.rb, time.Now())], x.ra) // the target as of now, not the batch's read
		rxs.traceReport(tf.KReportTx, x.rb, 0, tnow)
		x.lastRep = now
	}
	x.mu.Unlock()
}

// ------------------------------------------------------------ server

type session struct {
	local   sock
	w       *writer
	out     func([]byte)
	d       *decoder
	a       *adapt // nil: fixed FEC
	peer    *net.UDPAddr
	lastRep time.Time
	got     bool          // packets decoded since the last report
	active  atomic.Int64  // unix seconds of the last packet either way (unixNow)
	done    chan struct{} // closed when the encode loop has ended (the socket was closed)
	stop    chan struct{} // closed by the reaper, before it closes the socket
	tx, rx  *stream       // -trace: what this session sends, and receives (nil: off)
}

// newSession starts a session for the client at peer on its own socket c towards WireGuard:
// its encode loop sends what WireGuard sends to c FEC-encoded to peer through pub.
func newSession(c *net.UDPConn, pub sock, p *pool, peer *net.UDPAddr, k, mmin, mmax int) *session {
	s := &session{local: newSock(c), d: newDecoder(p), a: adaptFor(k, mmin, mmax), peer: peer, done: make(chan struct{}), stop: make(chan struct{})}
	if trc != nil {
		id := trc.session.Add(1)
		la := addrString(pub.c.LocalAddr())
		s.tx = trc.newStream("server", "tx", la, peer.String(), id)
		s.rx = trc.newStream("server", "rx", la, peer.String(), id)
		s.rx.event(tf.EvOpen, 0, 0)
		if s.a != nil {
			s.a.tr = s.tx
		}
	}
	s.w = newLocalWriter(s.local)
	sw := s.w
	s.out = func(b []byte) { sw.add(b, nil) }
	s.touch()
	go func() {
		// WireGuard sending to the client keeps the session too (a stream the client only
		// receives). A client that re-dialled gets a new session, and WireGuard, roaming to
		// its socket, stops sending to the old one, which then expires.
		encodeLoop(s.local, pub, func() net.Addr { return peer }, k, mmax, s.a, func(net.Addr) bool { s.touch(); return true }, s.tx, s.stop)
		close(s.done)
	}()
	return s
}

// touch records traffic on the session: client data or reports, or WireGuard sending to it.
func (s *session) touch() { s.active.Store(unixNow()) }

var fakeNow atomic.Int64 // tests: the unix seconds unixNow returns (0: the real clock)

func unixNow() int64 {
	if t := fakeNow.Load(); t != 0 {
		return t
	}
	return time.Now().Unix()
}

// sessionTable reserves capacity from admission until the encoder has finished
// closing. Every entry in byIP corresponds to a live or closing session.
// The server mutex guards the table and the shared receive budget.
type sessionTable struct {
	live         map[netip.AddrPort]*session
	closing      map[netip.AddrPort]<-chan struct{}
	byIP         map[netip.Addr]int
	limit, perIP int
	attempts     workBudget
	closed       dcount
}

func newSessionTable(limit, perIP, rate, burst int) *sessionTable {
	return &sessionTable{live: make(map[netip.AddrPort]*session), closing: make(map[netip.AddrPort]<-chan struct{}),
		byIP: make(map[netip.Addr]int), limit: limit, perIP: perIP,
		attempts: newWorkBudget(rate, burst)}
}

func (t *sessionTable) add(ap netip.AddrPort, s *session) {
	t.live[ap] = s
	t.byIP[ap.Addr()]++
}

// collectClosed releases admission slots only after the worker has ended.
func (t *sessionTable) collectClosed() {
	for ap, done := range t.closing {
		select {
		case <-done:
			delete(t.closing, ap)
			ip := ap.Addr()
			t.byIP[ip]--
			if t.byIP[ip] == 0 {
				delete(t.byIP, ip)
			}
		default:
		}
	}
}

// admit checks a new peer's frame and quotas before the caller creates any
// socket, decoder or worker. Established sessions bypass admission limits.
func (t *sessionTable) admit(ap netip.AddrPort, buf []byte, n int, now time.Time, open func() (*session, error)) (*session, error) {
	if s := t.live[ap]; s != nil {
		return s, nil
	}
	if !validFrame(buf, n) || !ap.Addr().Is4() || ap.Port() == 0 {
		t.closed.bad++
		return nil, nil
	}
	t.collectClosed()
	if t.closing[ap] != nil || len(t.live)+len(t.closing) >= t.limit || t.byIP[ap.Addr()] >= t.perIP {
		ctr.sessionLimited.Add(1)
		return nil, nil
	}
	if !t.attempts.take(now, 1) {
		ctr.sessionRateLimited.Add(1)
		return nil, nil
	}
	s, err := open() // failed opens also spend an attempt
	if err != nil {
		return nil, err
	}
	t.add(ap, s)
	return s, nil
}

func server(k, mmin, mmax int) {
	la, err := net.ResolveUDPAddr("udp4", *fListen)
	check(err)
	wgAddr, err := net.ResolveUDPAddr("udp4", *fRemote)
	check(err)
	pc, err := net.ListenUDP("udp4", la)
	check(err)
	pub := newWireSock(pc)

	p := &pool{
		receive:     &receiveBudget{limit: *fServerRXBytes / bufSize},
		codecBudget: newServerCodecBudget(),
	} // shared receive budgets
	r := newReader(pub, 0)
	rw := newWriter(pub, ob) // reports back to the clients
	rb, cb := make([]byte, reportMax), make([]byte, reportCLen)
	// mu guards sessions and their decoders (the reaper and the stats line read them);
	// the read loop holds it for each batch, uncontended but for those two.
	var mu sync.Mutex
	sessions := newSessionTable(*fMaxSessions, *fMaxSessionsPerIP, *fSessionRate, *fSessionBurst)
	var touched, reporting []*session
	flushTouched := func() {
		for _, s := range touched {
			s.w.flush()
		}
		clear(touched)
		touched = touched[:0]
		p.release()
	}
	go reap(&mu, sessions)
	go stats(func() (dcount, int) {
		mu.Lock()
		defer mu.Unlock()
		c := sessions.closed
		for _, s := range sessions.live {
			c.add(s.d.counts())
		}
		return c, len(sessions.live)
	})

	for {
		n, err := r.read(p)
		if err != nil {
			if r.s.readErr(err) {
				continue
			}
			log.Printf("read: %v", err)
			time.Sleep(10 * time.Millisecond)
			continue
		}
		tnow := time.Now()
		ttr := traceNow()
		mu.Lock()
		for i := 0; i < n; i++ {
			msg := &r.msgs[i]
			ua, ok := msg.Addr.(*net.UDPAddr)
			if !ok || lossy() {
				continue
			}
			ap := unmapped(ua)
			ln := unwire(r.bufs[i], msg.N)
			if ln < 0 {
				if s := sessions.live[ap]; s != nil {
					s.rx.traceRx(r.bufs[i], -1, msg.N, unwireCode(msg.N), ttr)
				}
				continue // not ours: no session for it
			}
			s := sessions.live[ap]
			if isReport(r.bufs[i], ln) {
				ctr.reports.Add(1)
				if s != nil {
					s.takeReport(r.bufs[i], ln, tnow, ttr)
				}
				continue // never opens a session
			}
			if isClassReport(r.bufs[i], ln) {
				if s != nil {
					s.a.classReport(r.bufs[i], tnow, s.tx, ttr)
				}
				continue
			}
			ctr.in.Add(1)
			if s == nil {
				s, err = sessions.admit(ap, r.bufs[i], ln, time.Now(), func() (*session, error) {
					c, err := net.DialUDP("udp4", nil, wgAddr) // connected: only WireGuard's replies
					if err != nil {
						return nil, err
					}
					return newSession(c, pub, p, ua, k, mmin, mmax), nil
				})
				if err != nil {
					log.Printf("new session %v: %v", ap, err)
				}
				if s == nil {
					continue
				}
				log.Printf("session %v -> local %v", ap, s.local.c.LocalAddr())
			}
			var rec tf.Record
			bad, dups, stale := s.d.bad, s.d.dups, s.d.stale
			if s.rx != nil {
				rec = rxRecord(r.bufs[i], ln, msg.N)
			}
			if s.d.valid(r.bufs[i], ln) {
				s.touch()
				if !s.got {
					s.got = true
					reporting = append(reporting, s)
				}
				if s.d.packetValid(r.bufs[i], ln, s.out) {
					r.take(i)
				}
			} else {
				s.d.bad++
			}
			if s.rx != nil {
				rec.Code = rxCode(bad, dups, stale, s.d)
				s.rx.rec(&rec, ttr)
			}
			if s.w.n > 0 && (len(touched) == 0 || touched[len(touched)-1] != s) {
				touched = append(touched, s)
			}
			if len(p.pending)*bufSize >= receiveRetireBytes {
				mu.Unlock()
				flushTouched()
				mu.Lock()
			}
		}
		for _, s := range reporting {
			if tnow.Sub(s.lastRep) >= reportEvery {
				if *fReportClasses > 0 {
					rw.add(cb[:s.d.buildClasses(cb, s.rx, ttr)], s.peer) // first: the report it goes with acts on it
				}
				rw.add(rb[:buildReport(s.d, rb, time.Now())], s.peer) // the target as of now, not the batch's read
				s.rx.traceReport(tf.KReportTx, rb, 0, ttr)
				rw.flush() // rb and cb are reused: one session's reports per send (without -k, add keeps a reference)
				s.lastRep = tnow
			}
			s.got = false
		}
		clear(reporting)
		reporting = reporting[:0]
		mu.Unlock()
		flushTouched()
	}
}

// takeReport applies a report (either type) from the session's client, received at now.
func (s *session) takeReport(b []byte, n int, now time.Time, ttr int64) {
	s.tx.traceReport(tf.KReportRx, b, s.a.takeShare(now), ttr)
	s.touch() // the client is there, receiving what WireGuard sends it
	if s.a != nil {
		s.a.report(b, now)
	}
	peerT.report(b, n, now)
}

const idleAfter = 10 * time.Minute

// reap closes sessions with no traffic either way for idleAfter (a client that re-dialled has
// a new address). Closing the socket ends the session's encode loop (net.ErrClosed). Before
// 2026-12-06 the loop logged and retried every 10 ms forever instead (found on a live hub:
// ~100 log lines/s).
func reap(mu *sync.Mutex, sessions *sessionTable) {
	for range time.Tick(time.Minute) {
		reapIdle(mu, sessions, unixNow())
	}
}

func reapIdle(mu *sync.Mutex, sessions *sessionTable, now int64) {
	cut := now - int64(idleAfter/time.Second)
	mu.Lock()
	defer mu.Unlock()
	for ap, s := range sessions.live {
		if s.active.Load() < cut {
			close(s.stop) // -pipeline-tx: send nothing more
			s.local.c.Close()
			s.tx.close()
			s.rx.close()
			s.d.runs.end()                    // counts has finished runs only
			sessions.closed.add(s.d.counts()) // keep the server's totals monotonic
			s.d.discard()
			delete(sessions.live, ap)
			sessions.closing[ap] = s.done
			log.Printf("session %v closed (idle)", ap)
		}
	}
	sessions.collectClosed()
}

// decLine is the stats line's decoder counters. rx-limited counts blocks whose repair the
// receive buffer limit stopped: evicted (a packet could not be kept) or skipped (the missing
// shards did not fit).
func decLine(c dcount) string {
	return fmt.Sprintf(" delivered %d rebuilt %d dups %d stale %d bad %d codec-limited %d rx-limited %d (evict %d skip %d)",
		c.delivered, c.rebuilt, c.dups, c.stale, c.bad, c.codecLimited, c.rxLimited(), c.rxEvict, c.rxSkip)
}

// stats logs the counters every -stats. dec returns the decoder counters (on a server,
// summed over its live and reaped sessions) and the number of sessions (-1 on a client).
func stats(dec func() (dcount, int)) {
	if *fStats <= 0 {
		return
	}
	var pk0, ms0, mn0, mx0 uint64
	for range time.Tick(*fStats) {
		s := fmt.Sprintf("in %d out %d encoded %d short-blocks %d oversize %d", ctr.in.Load(), ctr.out.Load(), ctr.enc.Load(), ctr.flushed.Load(), ctr.oversize.Load())
		c, n := dec()
		s += decLine(c)
		s += fmt.Sprintf(" | wire expected %d lost %d late %d unrecovered %d reports %d peer-target accepted %d pending %d rejected %d", c.expected, c.lost, c.late, c.unrecovered, ctr.reports.Load(), peerT.accepted.Load(), peerT.pending.Load(), peerT.rejected.Load())
		s += c.runs.String() + c.long.String()
		s += c.cls.String()
		if n >= 0 {
			s += fmt.Sprintf(" sessions %d session-limited %d session-rate-limited %d", n, ctr.sessionLimited.Load(), ctr.sessionRateLimited.Load())
		} else if *fTun == "" {
			s += fmt.Sprintf(" local-src-rejected %d", ctr.localSrcRejected.Load())
		}
		if *fDrop > 0 {
			s += fmt.Sprintf(" testdrop %d", testDrops.Load())
		}
		s += sendLine()
		s += paceLine()
		s += paceObsLine()
		s += pipeLine()
		s += gsoLine()
		s += authLine()
		if *fPaceObs && trc != nil {
			paceMarkReq.Add(1) // each paced loop notes this line in its trace (EvPaceMark)
		}
		if adaptive {
			// since the last line, per data packet sent: average m, share at min and at max
			pk, ms, mn, mx := actr.pkts.Load(), actr.msum.Load(), actr.atMin.Load(), actr.atMax.Load()
			if d := pk - pk0; d > 0 {
				s += fmt.Sprintf(" | fec m %.1f at-min %d%% at-max %d%%", float64(ms-ms0)/float64(d), 100*(mn-mn0)/d, 100*(mx-mx0)/d)
				if *fSteer {
					s += fmt.Sprintf(" steer full %+.1f short x%.2f", float64(steerZ.full.Load())/1000, math.Exp(float64(steerZ.short.Load())/1000))
				}
			} else {
				s += " | fec idle"
			}
			pk0, ms0, mn0, mx0 = pk, ms, mn, mx
		}
		log.Print(s + memLine())
	}
}

// sendLine reports failed sends (issue #16): errors returned by send calls, by class (only the
// classes seen), partial sendmmsg batches (no class: Linux discards their cause), packets given
// up on, and ICMP errors drained from the wire socket's error queue. Drops the kernel doesn't
// report to the call (fq drops without IP_RECVERR, the NIC, the path) aren't here: the qdisc's
// counters (tc -s qdisc) and the kernel's UDP SndbufErrors stay the ground truth for fq drops.
func sendLine() string {
	var total uint64
	var classes string
	for c := range ctr.sendErrs {
		if n := ctr.sendErrs[c].Load(); n > 0 {
			total += n
			classes += fmt.Sprintf(" %s %d", errClassName(byte(c)), n)
		}
	}
	s := fmt.Sprintf(" | send-errors %d", total)
	if classes != "" {
		s += " (" + classes[1:] + ")"
	}
	return s + fmt.Sprintf(" partial-batches %d send-abandoned %d errqueue %d", ctr.partial.Load(), ctr.abandoned.Load(), ctr.errq.Load())
}

func errClassName(c byte) string {
	switch c {
	case tf.ErrConnRefused:
		return "refused"
	case tf.ErrUnreachable:
		return "unreach"
	case tf.ErrNoBufs:
		return "nobufs"
	case tf.ErrPerm:
		return "perm"
	}
	return "other"
}

// parseRate reads a rate in bit/s with an optional k, M or G suffix (powers of 1000).
func parseRate(s string) (bitsPerSec float64, err error) { return pace.ParseRate(s) }

var memSamples = []metrics.Sample{
	{Name: "/gc/heap/live:bytes"},
	{Name: "/gc/heap/goal:bytes"},
	{Name: "/memory/classes/heap/objects:bytes"},
	{Name: "/memory/classes/heap/free:bytes"},
	{Name: "/memory/classes/heap/released:bytes"},
	{Name: "/memory/classes/heap/stacks:bytes"},
	{Name: "/memory/classes/total:bytes"},
	{Name: "/gc/cycles/total:gc-cycles"},
}

// memLine reports the Go runtime's memory in MB: live heap, GC goal, heap in use
// (live + garbage), free but not returned, returned to the OS, stacks, all mapped,
// plus packet buffers allocated so far and GC cycles.
func memLine() string {
	metrics.Read(memSamples)
	mb := func(i int) float64 { return float64(memSamples[i].Value.Uint64()) / (1 << 20) }
	return fmt.Sprintf(" | MB live %.1f goal %.1f objs %.1f free %.1f released %.1f stacks %.1f mapped %.1f | bufs %d gc %d",
		mb(0), mb(1), mb(2), mb(3), mb(4), mb(5), mb(6), bufsMade.Load(), memSamples[7].Value.Uint64())
}

// unmapped gives a comparable address: ReadBatch reports IPv4 sources as IPv4-mapped IPv6.
func unmapped(a *net.UDPAddr) netip.AddrPort {
	ap := a.AddrPort()
	return netip.AddrPortFrom(ap.Addr().Unmap(), ap.Port())
}

var (
	adaptive bool          // -f k:min:max with min < max
	shortTbl fm.ShortTable // -shorteps: built once in main, before any session, and shared
)

func adaptFor(k, mmin, mmax int) *adapt {
	if mmin == mmax {
		return nil
	}
	a := newAdapt(k, mmin, mmax, *fTarget/100)
	a.useShortTable(*fShortEps/100, shortTbl)
	if *fSteer {
		a.setSteer()
	}
	return a
}

// parseFEC reads -f: k:m (fixed, min = max = m) or k:min:max.
func parseFEC(f string) (k, mmin, mmax int, err error) {
	p := strings.Split(f, ":")
	if len(p) < 2 || len(p) > 3 {
		return 0, 0, 0, fmt.Errorf("-f %q: want k:m or k:min:max", f)
	}
	v := make([]int, len(p))
	for i, x := range p {
		if v[i], err = strconv.Atoi(x); err != nil {
			return 0, 0, 0, fmt.Errorf("-f %q: %v", f, err)
		}
	}
	k, mmin, mmax = v[0], v[1], v[len(v)-1]
	// k = 1 (every packet its own block, parity = copies) has no real use; refused since adaptive FEC.
	if k < 2 || mmin < 0 || mmin > mmax || k+mmax > maxShards {
		return 0, 0, 0, fmt.Errorf("-f %q: want k >= 2, 0 <= min <= max, k+max <= %d", f, maxShards)
	}
	return
}

func check(err error) {
	if err != nil {
		log.Fatal(err)
	}
}

func main() {
	flag.Parse()
	log.SetFlags(0)
	configuredPeer, err := resolveLocalPeer(*fLocalPeer, *fClient && !*fServer, *fTun != "")
	check(err)
	k, mmin, mmax, err := parseFEC(*fFEC)
	check(err)
	adaptive = mmin < mmax
	parProf.k, parProf.max, parProf.adaptive = k, mmax, adaptive
	if *fTarget <= 0 || *fTarget >= 100 {
		log.Fatalf("-target %v: want a percentage between 0 and 100, e.g. 0.1", *fTarget)
	}
	// TUN's default payload fits the configured WAN MTU; explicit limits are validated.
	if *fTun != "" {
		explicit := false
		flag.Visit(func(f *flag.Flag) {
			if f.Name == "maxpkt" {
				explicit = true
			}
		})
		if !explicit {
			overhead := tunOverhead
			if *fTunUnsafe {
				overhead = 0
			}
			*fMaxPkt = *fTunPathMTU - 28 - hdrLen - 2 - overhead - tunKeyOvh()
		}
	}
	// The wire packet (payload + 10, + 18 with -k) must fit in one UDP datagram.
	if *fMaxPkt < 1 || *fMaxPkt > 65507-hdrLen-2-obfsOvh {
		log.Fatalf("-maxpkt %d: want 1..%d", *fMaxPkt, 65507-hdrLen-2-obfsOvh)
	}
	setMaxPayload(*fMaxPkt)
	if *fServer && *fTun == "" {
		if *fMaxSessions <= 0 || *fMaxSessionsPerIP <= 0 {
			log.Fatal("-max-sessions and -max-sessions-per-ip must be positive")
		}
		if *fSessionRate <= 0 || *fSessionBurst <= 0 || time.Duration(*fSessionBurst) > (1<<63-1)/workInterval(*fSessionRate) {
			log.Fatal("-session-rate and -session-burst must be positive, with a burst duration that fits in time.Duration")
		}
		if *fServerRXBytes < bufSize {
			log.Fatalf("-server-rx-bytes must allow at least one %d-byte packet buffer", bufSize)
		}
	}
	check(tunSetup())
	paceSetup()
	check(parsePipeline())
	check(parsePipelineTx())
	check(parseGSO())
	pipeProfSetup()
	if pipeMode > 1 && !*fClient && *fTun == "" {
		log.Fatalf("-pipeline %s: client only (-c) for now", *fPipeline)
	}
	if *fShortEps < 0 || *fShortEps >= 100 {
		log.Fatalf("-shorteps %v: want a percentage between 0 (off) and 100, e.g. 0.1", *fShortEps)
	}
	if *fSteer && !adaptive {
		log.Fatalf("-steer needs adaptive FEC (-f k:min:max with min < max)")
	}
	if *fReportClasses != 0 && (*fReportClasses < 2 || *fReportClasses >= maxShards) {
		log.Fatalf("-report-classes %d: want the peer's data packets per full block (its -f k), 2..%d, or 0 for off", *fReportClasses, maxShards-1)
	}
	if *fShortEps > 0 && !adaptive {
		log.Fatalf("-shorteps needs adaptive FEC (-f k:min:max with min < max): it sizes parity from the measured loss")
	}
	if *fShortEps > 0 {
		// Up to about a second for the largest blocks: here, not in a session's first packet.
		shortTbl = fm.NewShortTable(k, mmax, *fShortEps/100)
	}
	if *fPeerMax < 0 || *fPeerMax >= maxShards {
		log.Fatalf("-peer-max %d: want 0..%d", *fPeerMax, maxShards-1)
	}
	if *fMinPar < -1 || *fMinPar > maxShards {
		log.Fatalf("-minpar %d: want 0..%d, or -1 for the default", *fMinPar, maxShards)
	}
	if *fMinPar == -1 {
		*fMinPar = 0
		if adaptive {
			*fMinPar = 2
		}
	}
	if *fListen == "" || (*fRemote == "" && (tunAuth == nil || *fClient)) || *fClient == *fServer {
		fmt.Fprintln(os.Stderr, "usage: fecfwd -c|-s -l host:port -r host:port [-f k:m | k:min:max]")
		flag.PrintDefaults()
		os.Exit(2)
	}
	if *fKeyFile != "" {
		b, err := os.ReadFile(*fKeyFile)
		check(err)
		*fKey = strings.TrimSpace(string(b))
		if *fKey == "" {
			log.Fatalf("-kfile %s: empty", *fKeyFile)
		}
	}
	if key := *fKey; key != "" {
		if key == "-" { // -k - (issue #52): derived from the TUN link's preshared key
			if tunAuth == nil {
				log.Fatal("-k -: derives the key from the TUN preshared key; needs -tun with -tun-auth-keyfile")
			}
			key = tunAuth.obfsKey()
		}
		ob = newObfs(key)
		if tunAuth != nil {
			tunAuth.ob = ob
		}
	}
	if startDebug != nil {
		startDebug()
	}
	traceStart()
	check(statusStart(*fStatus, *fStatusOptional, nil))
	if trc != nil || tunAuth != nil && tunAuth.trace != nil {
		// Close the trace files cleanly (close events, buffers written) on SIGTERM or SIGINT.
		sig := make(chan os.Signal, 1)
		signal.Notify(sig, syscall.SIGTERM, syscall.SIGINT)
		go func() {
			<-sig
			if trc != nil {
				trc.stop()
			}
			if tunAuth != nil {
				tunAuth.trace.close()
			}
			os.Exit(0)
		}()
	}
	if *fClient || *fTun != "" {
		client(k, mmin, mmax, configuredPeer)
	} else {
		server(k, mmin, mmax)
	}
}
