// fecfwd: a lean forward-error-correction forwarder for UDP tunnels such as WireGuard.
//
// Client (-c): local WireGuard sends to -l; packets go FEC-encoded to the server at -r,
// and the server's packets come back decoded to whoever last sent to -l.
// Server (-s): clients reach it at -l; each client gets its own local socket towards
// -r (WireGuard), so WireGuard sees one endpoint per client.
//
// -f k:m sets the FEC this end adds to what it sends: m parity packets per k data
// packets. Each end chooses its own, e.g. 20:10 towards the lossy side, 20:1 back.
//
// Per direction it is one goroutine, with batched socket I/O (recvmmsg/sendmmsg on
// Linux) and SIMD Reed-Solomon (github.com/klauspost/reedsolomon).
package main

import (
	"errors"
	"flag"
	"fmt"
	"log"
	"math/rand/v2"
	"net"
	"net/netip"
	"os"
	"runtime/metrics"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/net/ipv4"
)

const batch = 64

var (
	fClient  = flag.Bool("c", false, "client mode: -l is where local WireGuard sends, -r is the server")
	fServer  = flag.Bool("s", false, "server mode: -l is the public FEC port, -r is local WireGuard")
	fListen  = flag.String("l", "", "listen address, host:port")
	fRemote  = flag.String("r", "", "remote address, host:port")
	fFEC     = flag.String("f", "20:10", "FEC for what this end sends, k:m (m=0: none)")
	fTimeout = flag.Duration("timeout", 4*time.Millisecond, "close a partly filled block after this long")
	fStats   = flag.Duration("stats", 0, "log counters at this interval (0: never)")
	fDrop    = flag.Float64("drop", 0, "TEST ONLY: drop this share of received FEC packets")
	fRcvBuf  = flag.Int("rcvbuf", 4<<20, "socket receive buffer, bytes")
	fKey     = flag.String("k", "", "obfuscation key; both ends must match (empty: plain wire format)")
	fKeyFile = flag.String("kfile", "", "read the obfuscation key from this file (keeps it out of ps)")
)

var ob *obfs // nil: no obfuscation

var startDebug func() // set by pprof.go in builds with -tags pprof

type counters struct {
	in, out, enc, flushed atomic.Uint64
}

var ctr counters

// ------------------------------------------------------------ batched socket I/O

type sock struct {
	c  *net.UDPConn
	pc *ipv4.PacketConn
}

func newSock(c *net.UDPConn) sock {
	c.SetReadBuffer(*fRcvBuf)
	c.SetWriteBuffer(*fRcvBuf)
	return sock{c, ipv4.NewPacketConn(c)}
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
	return r.s.pc.ReadBatch(r.msgs, 0)
}

// take marks message i's buffer as kept by the caller.
func (r *reader) take(i int) { r.bufs[i] = nil }

type writer struct {
	s    sock
	msgs []ipv4.Message
	n    int
	ob   *obfs // set on the wire side: packets are copied in wire form into obuf
	obuf [][]byte
}

func newWriter(s sock, o *obfs) *writer {
	w := &writer{s: s, msgs: make([]ipv4.Message, 4*batch), ob: o}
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
	if w.ob != nil {
		b = w.ob.wrap(w.obuf[w.n], b)
	}
	m.Buffers[0], m.Addr = b, to
	w.n++
}

// unwire turns a received wire packet into the plain inner packet; -1: not ours.
func unwire(buf []byte, n int) int {
	if ob == nil {
		return n
	}
	return ob.unwrap(buf, n)
}

func (w *writer) flush() {
	for off := 0; off < w.n; {
		k, err := w.s.pc.WriteBatch(w.msgs[off:w.n], 0)
		if err != nil {
			// e.g. ECONNREFUSED from a closed local port, or no route: drop this one, go on
			off += max(k, 1)
			continue
		}
		off += k
	}
	ctr.out.Add(uint64(w.n))
	w.n = 0
}

// ------------------------------------------------------------ the two directions

// encodeLoop reads plain packets from src, encodes, and writes them to dst towards *to.
// onSrc, if set, is told every packet's source (the client learns WireGuard's address).
func encodeLoop(src, dst sock, to func() net.Addr, k, m int, onSrc func(net.Addr)) {
	p := &pool{}
	e := newEncoder(k, m, rand.Uint32(), p)
	r := newReader(src, hdrLen)
	w := newWriter(dst, ob)
	var addr net.Addr
	emit := func(b []byte) { w.add(b, addr) }
	deadline := false
	for {
		if e.n > 0 {
			src.c.SetReadDeadline(e.opened.Add(*fTimeout))
			deadline = true
		} else if deadline {
			src.c.SetReadDeadline(time.Time{})
			deadline = false
		}
		n, err := r.read(p)
		addr = to()
		if err != nil {
			if errors.Is(err, os.ErrDeadlineExceeded) {
				if addr != nil {
					e.flush(emit)
					ctr.flushed.Add(1)
				}
				w.flush()
				p.release()
				continue
			}
			if errors.Is(err, net.ErrClosed) {
				return // session reaped
			}
			log.Printf("read: %v", err)
			time.Sleep(10 * time.Millisecond)
			continue
		}
		for i := 0; i < n; i++ {
			msg := &r.msgs[i]
			if onSrc != nil {
				onSrc(msg.Addr)
				addr = to()
			}
			if addr == nil || msg.N == 0 {
				continue
			}
			e.add(r.bufs[i], msg.N, emit)
			r.take(i)
			ctr.enc.Add(1)
		}
		if e.n > 0 && time.Since(e.opened) >= *fTimeout {
			e.flush(emit)
			ctr.flushed.Add(1)
		}
		w.flush()
		p.release()
	}
}

func lossy() bool { return *fDrop > 0 && rand.Float64() < *fDrop }

// ------------------------------------------------------------ client

func client(k, m int) {
	la, err := net.ResolveUDPAddr("udp4", *fListen)
	check(err)
	ra, err := net.ResolveUDPAddr("udp4", *fRemote)
	check(err)
	lc, err := net.ListenUDP("udp4", la)
	check(err)
	// Not connected: the kernel picks the source address per send, so a new WAN
	// address (PPPoE re-dial) is used at once.
	rc, err := net.ListenUDP("udp4", nil)
	check(err)
	local, remote := newSock(lc), newSock(rc)
	server := unmapped(ra)

	var wg atomic.Pointer[net.UDPAddr]
	learn := func(a net.Addr) {
		ua, ok := a.(*net.UDPAddr)
		if !ok {
			return
		}
		if cur := wg.Load(); cur == nil || unmapped(cur) != unmapped(ua) {
			wg.Store(ua)
		}
	}
	go encodeLoop(local, remote, func() net.Addr { return ra }, k, m, learn)

	// decode: server -> local WireGuard
	p := &pool{}
	d := newDecoder(p)
	r := newReader(remote, 0)
	w := newWriter(local, nil)
	var to net.Addr
	out := func(b []byte) { w.add(b, to) }
	var mu sync.Mutex // the decoder's counters, for the stats line
	go stats(func() (dcount, int) {
		mu.Lock()
		defer mu.Unlock()
		return d.counts(), -1
	})
	for {
		n, err := r.read(p)
		if err != nil {
			log.Printf("read: %v", err)
			time.Sleep(10 * time.Millisecond)
			continue
		}
		if a := wg.Load(); a != nil {
			to = a
		} else {
			continue
		}
		mu.Lock()
		for i := 0; i < n; i++ {
			msg := &r.msgs[i]
			ua, ok := msg.Addr.(*net.UDPAddr)
			if !ok || unmapped(ua) != server || lossy() {
				continue
			}
			ln := unwire(r.bufs[i], msg.N)
			if ln < 0 {
				continue
			}
			ctr.in.Add(1)
			if d.packet(r.bufs[i], ln, out) {
				r.take(i)
			}
		}
		mu.Unlock()
		w.flush()
		p.release()
	}
}

// ------------------------------------------------------------ server

type session struct {
	local  sock
	w      *writer
	out    func([]byte)
	d      *decoder
	peer   *net.UDPAddr
	active atomic.Int64 // unix seconds of the last packet either way
}

func server(k, m int) {
	la, err := net.ResolveUDPAddr("udp4", *fListen)
	check(err)
	wgAddr, err := net.ResolveUDPAddr("udp4", *fRemote)
	check(err)
	pc, err := net.ListenUDP("udp4", la)
	check(err)
	pub := newSock(pc)

	p := &pool{} // decode side buffers, all sessions
	r := newReader(pub, 0)
	// mu guards sessions and their decoders (the reaper and the stats line read them);
	// the read loop holds it for each batch, uncontended but for those two.
	var mu sync.Mutex
	sessions := map[netip.AddrPort]*session{}
	var closed dcount // counters of reaped sessions
	var touched []*session
	go reap(&mu, sessions, &closed)
	go stats(func() (dcount, int) {
		mu.Lock()
		defer mu.Unlock()
		c := closed
		for _, s := range sessions {
			c.add(s.d.counts())
		}
		return c, len(sessions)
	})

	for {
		n, err := r.read(p)
		if err != nil {
			log.Printf("read: %v", err)
			time.Sleep(10 * time.Millisecond)
			continue
		}
		now := time.Now().Unix()
		mu.Lock()
		for i := 0; i < n; i++ {
			msg := &r.msgs[i]
			ua, ok := msg.Addr.(*net.UDPAddr)
			if !ok || lossy() {
				continue
			}
			ln := unwire(r.bufs[i], msg.N)
			if ln < 0 {
				continue // not ours: no session for it
			}
			ap := unmapped(ua)
			s := sessions[ap]
			if s == nil {
				c, err := net.DialUDP("udp4", nil, wgAddr) // connected: only WireGuard's replies
				if err != nil {
					log.Printf("new session %v: %v", ap, err)
					continue
				}
				s = &session{local: newSock(c), d: newDecoder(p), peer: ua}
				s.w = newWriter(s.local, nil)
				sw := s.w
				s.out = func(b []byte) { sw.add(b, nil) }
				sessions[ap] = s
				log.Printf("session %v -> local %v", ap, c.LocalAddr())
				peer := ua
				go encodeLoop(s.local, pub, func() net.Addr { return peer }, k, m, nil)
			}
			s.active.Store(now)
			ctr.in.Add(1)
			if s.d.packet(r.bufs[i], ln, s.out) {
				r.take(i)
			}
			if s.w.n > 0 && (len(touched) == 0 || touched[len(touched)-1] != s) {
				touched = append(touched, s)
			}
		}
		mu.Unlock()
		for _, s := range touched {
			s.w.flush()
		}
		touched = touched[:0]
		p.release()
	}
}

// reap closes sessions idle for 10 minutes (a client that re-dialled has a new address).
// Closing the socket ends the session's encode loop (net.ErrClosed). Before 2026-12-06 the
// loop logged and retried every 10 ms forever instead (found on a live hub: ~100 log lines/s).
func reap(mu *sync.Mutex, sessions map[netip.AddrPort]*session, closed *dcount) {
	for range time.Tick(time.Minute) {
		cut := time.Now().Add(-10 * time.Minute).Unix()
		mu.Lock()
		for ap, s := range sessions {
			if s.active.Load() < cut {
				s.local.c.Close()
				closed.add(s.d.counts()) // keep the server's totals monotonic
				delete(sessions, ap)
				log.Printf("session %v closed (idle)", ap)
			}
		}
		mu.Unlock()
	}
}

// stats logs the counters every -stats. dec returns the decoder counters (on a server,
// summed over its live and reaped sessions) and the number of sessions (-1 on a client).
func stats(dec func() (dcount, int)) {
	if *fStats <= 0 {
		return
	}
	for range time.Tick(*fStats) {
		s := fmt.Sprintf("in %d out %d encoded %d short-blocks %d", ctr.in.Load(), ctr.out.Load(), ctr.enc.Load(), ctr.flushed.Load())
		c, n := dec()
		s += fmt.Sprintf(" delivered %d rebuilt %d dups %d stale %d bad %d", c.delivered, c.rebuilt, c.dups, c.stale, c.bad)
		if n >= 0 {
			s += fmt.Sprintf(" sessions %d", n)
		}
		log.Print(s + memLine())
	}
}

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

func check(err error) {
	if err != nil {
		log.Fatal(err)
	}
}

func main() {
	flag.Parse()
	log.SetFlags(0)
	km := strings.SplitN(*fFEC, ":", 2)
	k, err1 := strconv.Atoi(km[0])
	m, err2 := 0, error(nil)
	if len(km) == 2 {
		m, err2 = strconv.Atoi(km[1])
	}
	if err1 != nil || err2 != nil || k < 1 || m < 0 || k+m > maxShards {
		log.Fatalf("-f %q: want k:m with k >= 1, m >= 0, k+m <= %d", *fFEC, maxShards)
	}
	if *fListen == "" || *fRemote == "" || *fClient == *fServer {
		fmt.Fprintln(os.Stderr, "usage: fecfwd -c|-s -l host:port -r host:port [-f k:m]")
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
	if *fKey != "" {
		ob = newObfs(*fKey)
	}
	if startDebug != nil {
		startDebug()
	}
	if *fClient {
		client(k, m)
	} else {
		server(k, m)
	}
}
