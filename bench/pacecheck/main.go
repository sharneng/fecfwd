//go:build linux

// pacecheck: the -pace acceptance test of issue #16, run by bench/pace.sh.
//
//	gen:  stands in for WireGuard behind a fecfwd server (its -r). Waits for one packet (the
//	      session socket says hello), then sends -n packets of -size bytes back to it in line-rate
//	      bursts of -burst, -gap apart, each stamped with its sequence number and the wall-clock
//	      time just before its send call.
//	recv: stands in for the fecfwd client, on the far side of the veth pair. Opens a session at
//	      -server with one plain data packet, then records every wire packet's kernel arrival time
//	      (SO_TIMESTAMPNS), and judges the stream against -rate:
//	        rate:    bytes per 10 ms window (with 14+20+8 bytes of Ethernet, IP and UDP headers, as
//	                 fq counts them) at most the cap + 5 %, plus fq's burst allowance (-allow bytes:
//	                 initial_quantum + quantum) in a window where the flow starts after an idle gap;
//	        counts:  every data packet sent arrives;
//	        latency: queueing delay (arrival - send call) p50, p99, max, against the bound from the
//	                 burst's wire bytes over the cap.
package main

import (
	"encoding/binary"
	"flag"
	"fmt"
	"log"
	"math"
	"net"
	"os"
	"sort"
	"time"

	"golang.org/x/net/ipv4"
	"golang.org/x/sys/unix"
)

var (
	fListen = flag.String("l", "", "listen address")
	fServer = flag.String("server", "", "recv: the fecfwd server's public address")
	fN      = flag.Int("n", 40000, "data packets")
	fBurst  = flag.Int("burst", 400, "gen: packets per burst")
	fSize   = flag.Int("size", 1300, "gen: payload bytes")
	fGap    = flag.Duration("gap", 100*time.Millisecond, "gen: time between burst starts")
	fRate   = flag.Float64("rate", 0, "recv: the -pace cap, bit/s (0: report only)")
	fAllow  = flag.Int("allow", 18168, "recv: fq's burst allowance at activation, bytes (initial_quantum + quantum, MTU 1500)")
	fIdle   = flag.Duration("idle", 2*time.Second, "recv: stop after this long without packets")
	fBound  = flag.Float64("bound-ms", 0, "recv: latency bound, ms (0: derive from burst and rate)")
	fWireK  = flag.Int("k", 20, "recv: FEC k of the server, to estimate the burst's wire bytes")
	fWireM  = flag.Int("m", 10, "recv: FEC m of the server")
	fTo     = flag.String("to", "", "gen: control run without fecfwd: send straight to this address (recv -direct), paced by -pace")
	fPace   = flag.Float64("pace", 0, "gen -to: SO_MAX_PACING_RATE on the generator's own socket, bit/s")
	fDirect = flag.Bool("direct", false, "recv: the stream comes straight from gen -to (no session to open, no parity)")
)

const (
	tData   = 0xD1
	tParity = 0xF2
	hdrLen  = 8
	l2l3l4  = 14 + 20 + 8
)

func main() {
	log.SetFlags(0)
	if len(os.Args) < 2 {
		log.Fatal("usage: pacecheck gen|recv [flags]")
	}
	mode := os.Args[1]
	flag.CommandLine.Parse(os.Args[2:])
	switch mode {
	case "gen":
		gen()
	case "recv":
		recv()
	default:
		log.Fatal("usage: pacecheck gen|recv [flags]")
	}
}

func gen() {
	la, err := net.ResolveUDPAddr("udp4", *fListen)
	check(err)
	c, err := net.ListenUDP("udp4", la)
	check(err)
	c.SetWriteBuffer(32 << 20)
	po := 0 // where seq and time go in the payload
	var peer *net.UDPAddr
	if *fTo != "" {
		// Control: the generator's packets look like plain fecfwd data packets to recv.
		peer, err = net.ResolveUDPAddr("udp4", *fTo)
		check(err)
		po = hdrLen
		if *fPace > 0 {
			rc, _ := c.SyscallConn()
			var serr error
			rc.Control(func(fd uintptr) {
				serr = unix.SetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_MAX_PACING_RATE, int(*fPace/8))
			})
			check(serr)
		}
	} else {
		b := make([]byte, 2048)
		_, peer, err = c.ReadFromUDP(b)
		check(err)
		log.Printf("gen: session socket %v", peer)
	}
	pc := ipv4.NewPacketConn(c)
	bufs := make([][]byte, *fBurst)
	msgs := make([]ipv4.Message, *fBurst)
	for i := range msgs {
		bufs[i] = make([]byte, *fSize)
		bufs[i][0] = tData // read only in the control run (-to)
		msgs[i] = ipv4.Message{Buffers: [][]byte{bufs[i]}, Addr: peer}
	}
	start := time.Now()
	seq := 0
	for burst := 0; seq < *fN; burst++ {
		time.Sleep(time.Until(start.Add(time.Duration(burst) * *fGap)))
		n := min(*fBurst, *fN-seq)
		for off := 0; off < n; {
			k := min(64, n-off)
			now := time.Now().UnixNano()
			for i := off; i < off+k; i++ {
				binary.BigEndian.PutUint64(bufs[i][po:po+8], uint64(seq+i))
				binary.BigEndian.PutUint64(bufs[i][po+8:po+16], uint64(now))
			}
			w, err := pc.WriteBatch(msgs[off:off+k], 0)
			if err != nil {
				log.Fatalf("gen: send: %v", err)
			}
			off += w
		}
		seq += n
	}
	log.Printf("gen: sent %d packets in bursts of %d every %v", seq, *fBurst, *fGap)
}

type arrival struct {
	at   int64 // kernel receive time, unix ns
	wire int   // UDP payload bytes
	sent int64 // data: send call time, unix ns (0: parity or other)
	seq  int   // data: the generator's sequence number (-1: parity or other)
	// fecfwd wire header: type (tData, tParity; 0: anything else, e.g. a loss report), block,
	// index, and for parity the block's k and m
	typ  byte
	blk  uint32
	idx  byte
	k, m byte
}

func recv() {
	la, err := net.ResolveUDPAddr("udp4", *fListen)
	check(err)
	sa, err := net.ResolveUDPAddr("udp4", *fServer)
	check(err)
	c, err := net.ListenUDP("udp4", la)
	check(err)
	defer c.Close() // keeps c, and so fd, alive while the raw calls below use it
	rc, err := c.SyscallConn()
	check(err)
	var fd int
	rc.Control(func(f uintptr) { fd = int(f) })
	check(unix.SetsockoptInt(fd, unix.SOL_SOCKET, unix.SO_TIMESTAMPNS, 1))
	if unix.SetsockoptInt(fd, unix.SOL_SOCKET, unix.SO_RCVBUFFORCE, 64<<20) != nil {
		c.SetReadBuffer(64 << 20)
	}

	// Open a session: one plain fecfwd data packet (header, 2-byte length, payload).
	hello := make([]byte, hdrLen+5)
	hello[0] = tData
	binary.BigEndian.PutUint32(hello[1:5], 1)
	binary.BigEndian.PutUint16(hello[6:8], 5)
	copy(hello[hdrLen:], "hello")
	for i := 0; i < 3 && !*fDirect; i++ { // the session's first packet may race its socket's setup
		_, err = c.WriteToUDP(hello, sa)
		check(err)
		hello[5]++ // a new index in the block, not a dup
		time.Sleep(50 * time.Millisecond)
	}

	// Blocking reads from here on (Go opened the socket non-blocking), with SO_RCVTIMEO as the
	// idle timeout.
	check(unix.SetNonblock(fd, false))
	var arr []arrival
	buf := make([]byte, 4096)
	oob := make([]byte, 256)
	tv := unix.NsecToTimeval(int64(*fIdle))
	check(unix.SetsockoptTimeval(fd, unix.SOL_SOCKET, unix.SO_RCVTIMEO, &tv))
	giveUp := time.Now().Add(30 * time.Second) // nothing at all by then: the setup is broken
	for {
		n, oobn, _, _, err := unix.Recvmsg(fd, buf, oob, 0)
		if err == unix.EINTR { // Go's preemption signals interrupt a call with a timeout
			continue
		}
		if err == unix.EAGAIN {
			if len(arr) > 0 || time.Now().After(giveUp) {
				break // idle for -idle after the stream: done
			}
			continue
		}
		if err != nil {
			log.Fatalf("recv: %v", err)
		}
		at := stamp(oob[:oobn])
		a := arrival{at: at, wire: n, seq: -1}
		if n >= hdrLen && (buf[0] == tData || buf[0] == tParity) {
			a.typ, a.blk, a.idx = buf[0], binary.BigEndian.Uint32(buf[1:5]), buf[5]
			if a.typ == tParity {
				a.k, a.m = buf[6], buf[7]
			}
		}
		if n >= hdrLen+16 && buf[0] == tData { // plain wire format: the payload follows the header
			a.seq = int(binary.BigEndian.Uint64(buf[hdrLen : hdrLen+8]))
			a.sent = int64(binary.BigEndian.Uint64(buf[hdrLen+8 : hdrLen+16]))
			if a.seq >= *fN { // not ours (gen's own packet seen whole in the control run)
				a.seq = -1
			}
		}
		arr = append(arr, a)
	}
	judge(arr)
}

func stamp(oob []byte) int64 {
	cms, err := unix.ParseSocketControlMessage(oob)
	if err == nil {
		for _, cm := range cms {
			if cm.Header.Level == unix.SOL_SOCKET && cm.Header.Type == unix.SCM_TIMESTAMPNS && len(cm.Data) >= 16 {
				sec := int64(binary.NativeEndian.Uint64(cm.Data[0:8]))
				nsec := int64(binary.NativeEndian.Uint64(cm.Data[8:16]))
				return sec*1e9 + nsec
			}
		}
	}
	return time.Now().UnixNano()
}

func judge(arr []arrival) {
	if len(arr) == 0 {
		log.Fatal("recv: nothing arrived")
	}
	sort.Slice(arr, func(i, j int) bool { return arr[i].at < arr[j].at })
	// counts
	seen := make(map[int]bool)
	var delays []float64
	for _, a := range arr {
		if a.seq >= 0 && !seen[a.seq] {
			seen[a.seq] = true
			delays = append(delays, float64(a.at-a.sent)/1e6)
		}
	}
	// rate per 10 ms window, with an allowance in windows where the flow starts after idle
	const win = int64(10 * time.Millisecond)
	const idleGap = int64(10 * time.Millisecond)
	t0 := arr[0].at
	nw := int((arr[len(arr)-1].at-t0)/win) + 1
	bytes := make([]float64, nw)
	starts := make([]int, nw)
	for i, a := range arr {
		w := int((a.at - t0) / win)
		bytes[w] += float64(a.wire + l2l3l4)
		if i == 0 || a.at-arr[i-1].at >= idleGap {
			starts[w]++
		}
	}
	peak, peakAt, over := 0.0, 0, 0
	limit := *fRate / 8 * 0.010 * 1.05
	for w, b := range bytes {
		r := b * 8 / 0.010
		if r > peak {
			peak, peakAt = r, w
		}
		if *fRate > 0 && b > limit+float64(starts[w]**fAllow) {
			over++
		}
	}
	sort.Float64s(delays)
	pct := func(p float64) float64 { return delays[min(len(delays)-1, int(math.Ceil(p*float64(len(delays))))-1)] }
	want, got, problems := countFEC(arr, *fDirect, *fWireM > 0)
	fmt.Printf("arrived: %d wire packets; data %d of %d; FEC packets (data and parity) %d of %d\n", len(arr), len(seen), *fN, got, want)
	for i, p := range problems {
		if i == 10 {
			fmt.Printf("  ... %d more\n", len(problems)-i)
			break
		}
		fmt.Println("  " + p)
	}
	fmt.Printf("rate: peak 10 ms window %.0f Mbit/s (window %d)", peak/1e6, peakAt)
	pass := len(seen) == *fN && got == want && len(problems) == 0
	if *fRate > 0 {
		fmt.Printf("; cap %.0f Mbit/s, windows over cap+5%%+allowance: %d of %d\n", *fRate/1e6, over, nw)
		pass = pass && over == 0
	} else {
		fmt.Println()
	}
	fmt.Printf("queueing delay ms: p50 %.2f p99 %.2f max %.2f\n", pct(0.50), pct(0.99), delays[len(delays)-1])
	if *fRate > 0 {
		bound := *fBound
		if bound == 0 {
			// The last packet of a burst waits for the burst's wire bytes (data and parity) at the cap.
			wire := float64(*fBurst) * float64(*fWireK+*fWireM) / float64(*fWireK) * float64(*fSize+2+hdrLen+2+l2l3l4)
			bound = wire*8 / *fRate * 1e3 * 1.05 + 2 // + 5 % and 2 ms for fecfwd and the generator
		}
		fmt.Printf("latency bound %.1f ms: max %s\n", bound, okIf(delays[len(delays)-1] <= bound))
		pass = pass && delays[len(delays)-1] <= bound
	}
	if pass {
		fmt.Println("PASS")
	} else {
		fmt.Println("FAIL")
		os.Exit(1)
	}
}

// countFEC checks that every FEC packet arrived, parity included: each block seen must come to
// k+m distinct indices, with k and m from its parity packets' headers. A block of which no parity
// arrived can't be sized, and fails when parity is expected (withParity). Anything else (the
// server's loss reports) is not counted. direct: the control run, where every packet is a data
// packet of its own and there is no parity.
func countFEC(arr []arrival, direct, withParity bool) (want, got int, problems []string) {
	if direct {
		ids := map[int]bool{}
		for _, a := range arr {
			if a.seq >= 0 {
				ids[a.seq] = true
			}
		}
		return *fN, len(ids), nil
	}
	type block struct {
		k, m  int // 0: no parity seen
		have  map[byte]bool
		mixed bool
	}
	blocks := map[uint32]*block{}
	for _, a := range arr {
		if a.typ == 0 {
			continue
		}
		b := blocks[a.blk]
		if b == nil {
			b = &block{have: map[byte]bool{}}
			blocks[a.blk] = b
		}
		b.have[a.idx] = true
		if a.typ == tParity {
			if b.k != 0 && (b.k != int(a.k) || b.m != int(a.m)) {
				b.mixed = true
			}
			b.k, b.m = int(a.k), int(a.m)
		}
	}
	keys := make([]uint32, 0, len(blocks))
	for k := range blocks {
		keys = append(keys, k)
	}
	sort.Slice(keys, func(i, j int) bool { return keys[i] < keys[j] })
	for _, id := range keys {
		b := blocks[id]
		got += len(b.have)
		switch {
		case b.mixed:
			problems = append(problems, fmt.Sprintf("block %d: parity headers disagree on k and m", id))
			want += len(b.have)
		case b.k == 0:
			want += len(b.have)
			if withParity {
				problems = append(problems, fmt.Sprintf("block %d: %d packets, no parity arrived", id, len(b.have)))
			}
		default:
			want += b.k + b.m
			if len(b.have) != b.k+b.m {
				problems = append(problems, fmt.Sprintf("block %d: %d of %d packets (k %d m %d)", id, len(b.have), b.k+b.m, b.k, b.m))
			}
		}
	}
	return want, got, problems
}

func okIf(b bool) string {
	if b {
		return "within"
	}
	return "OVER"
}

func check(err error) {
	if err != nil {
		log.Fatal(err)
	}
}
