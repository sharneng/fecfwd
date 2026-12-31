// Command abtool holds the helpers of the A/B harness (bench/ab.sh, issue #73). It runs in the
// harness containers (built for linux) and on the host (report):
//
//	abtool flow-server -l ADDR -rate MBIT -len N   stream UDP to whoever last said hello
//	abtool flow-client -r ADDR -t DUR -o FILE      say hello, count what arrives
//	abtool attack -r ADDR -mode udp|tun ...        hostile load against a hub
//	abtool sample -i DUR -o FILE                   RSS and CPU of every fecfwd process
//	abtool report DIR                              the A/B tables (see report.go)
//	abtool reports DIR                             long loss runs left out against all reported (see reports.go)
//	abtool now                                     unix ns (marks an action's time)
//
// The flow pair stands in for WireGuard over UDP mode: the server sends to the address the
// latest hello came from, so a client that comes back from a new address (a restarted or
// redialled fecfwd client, which the hub sees as a new session with a new local socket) gets
// the stream again within one hello interval. iperf3 -u -R cannot follow that.
package main

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"flag"
	"fmt"
	"math/rand/v2"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync/atomic"
	"time"
)

func main() {
	if len(os.Args) < 2 {
		usage()
	}
	cmd, args := os.Args[1], os.Args[2:]
	switch cmd {
	case "flow-server":
		flowServer(args)
	case "flow-client":
		flowClient(args)
	case "attack":
		attack(args)
	case "sample":
		sample(args)
	case "report":
		report(args)
	case "reports":
		reports(args)
	case "settings":
		settings(args)
	case "now":
		fmt.Println(time.Now().UnixNano()) // the container's clock, for action times
	default:
		usage()
	}
}

func usage() {
	fmt.Fprintln(os.Stderr, "usage: abtool flow-server|flow-client|attack|sample|report|reports|settings|now [flags]")
	os.Exit(2)
}

func check(err error) {
	if err != nil {
		fmt.Fprintln(os.Stderr, "abtool:", err)
		os.Exit(1)
	}
}

// helloMagic starts a hello. Anything else the server receives (an attacker's payload that a
// hub session forwarded, say) is ignored, so it cannot take the stream.
var helloMagic = []byte("abtool-flow-hello")

const flowHdr = 16 // sequence (8), send time in ns (8)

func flowServer(args []string) {
	fs := flag.NewFlagSet("flow-server", flag.ExitOnError)
	addr := fs.String("l", ":5301", "listen address")
	rate := fs.Float64("rate", 50, "Mbit/s of UDP payload")
	size := fs.Int("len", 1300, "payload bytes per packet")
	burst := fs.Int("burst", 1, "packets sent back to back each time (same average rate): microbursts for a shallow bottleneck")
	spike := fs.Int("spike", 0, "once a second, this many packets back to back as well: a queue that overflows now and then")
	check(fs.Parse(args))
	*burst = max(*burst, 1)
	c, err := net.ListenPacket("udp", *addr)
	check(err)
	var to atomic.Pointer[net.UDPAddr]
	go func() {
		b := make([]byte, 2048)
		for {
			n, a, err := c.ReadFrom(b)
			check(err)
			if n >= len(helloMagic) && string(b[:len(helloMagic)]) == string(helloMagic) {
				ua := a.(*net.UDPAddr)
				if old := to.Load(); old == nil || old.String() != ua.String() {
					fmt.Fprintf(os.Stderr, "%s flow to %v\n", time.Now().Format(time.RFC3339Nano), ua)
				}
				to.Store(ua)
			}
		}
	}()
	pkt := make([]byte, max(*size, flowHdr))
	gap := time.Duration(float64(len(pkt)*8**burst) / (*rate * 1e6) * float64(time.Second))
	next := time.Now()
	nextSpike := next.Add(time.Second)
	seq := uint64(1)
	for {
		if d := time.Until(next); d > 0 {
			time.Sleep(d)
		}
		next = next.Add(gap)
		if time.Since(next) > 100*time.Millisecond {
			next = time.Now() // a stall (machine load) is not made up for with a burst
		}
		a := to.Load()
		if a == nil {
			continue
		}
		n := *burst
		if *spike > 0 && !time.Now().Before(nextSpike) {
			n += *spike
			nextSpike = time.Now().Add(time.Second)
		}
		for range n {
			binary.BigEndian.PutUint64(pkt, seq)
			binary.BigEndian.PutUint64(pkt[8:], uint64(time.Now().UnixNano()))
			c.WriteTo(pkt, a) // errors (no route for a moment) are loss, which the client counts
			seq++
		}
	}
}

// flowResult is what flow-client writes. The measurement window is the whole run, from the
// client's start to its end: Bps is over all of it. Expected and Lost cover the sequence numbers
// from the first packet received to the last; time before the first packet and after the last
// is LeadingGap and TrailingGap (a terminal outage shows there, not in Lost). Timeline counts
// the packets received in each bucket of TimelineMs from StartNs, so the report can see when
// delivery resumed after a restart or redial.
type flowResult struct {
	StartNs     int64    `json:"start_ns"` // unix ns, the container's clock
	Seconds     float64  `json:"seconds"`  // elapsed: the window, unless a read error cut it short
	Received    uint64   `json:"received"`
	Expected    uint64   `json:"expected"`
	Lost        uint64   `json:"lost"`
	Dups        uint64   `json:"dups"`
	Reordered   uint64   `json:"reordered"` // arrived after a higher sequence number
	Bytes       uint64   `json:"bytes"`
	Bps         float64  `json:"bits_per_second"`
	LongestGap  float64  `json:"longest_gap_ms"`  // longest time with nothing received between two packets
	LeadingGap  float64  `json:"leading_gap_ms"`  // from the start to the first packet (the whole window if none)
	TrailingGap float64  `json:"trailing_gap_ms"` // from the last packet to the end
	Holes64     uint64   `json:"holes_64"`        // runs of 64 or more consecutive sequence numbers lost
	LongestRun  uint64   `json:"longest_run"`     // the longest such run
	TimelineMs  int      `json:"timeline_ms"`
	Timeline    []uint32 `json:"timeline"`
	Error       string   `json:"error,omitempty"` // a read error other than the deadline; the exit status is then 1
}

const timelineMs = 250

func flowClient(args []string) {
	fs := flag.NewFlagSet("flow-client", flag.ExitOnError)
	raddr := fs.String("r", "127.0.0.1:5301", "server address (the local fecfwd client)")
	dur := fs.Duration("t", 20*time.Second, "duration")
	out := fs.String("o", "", "result file (JSON); default stdout")
	check(fs.Parse(args))
	ra, err := net.ResolveUDPAddr("udp", *raddr)
	check(err)
	c, err := net.ListenUDP("udp", nil)
	check(err)
	start := time.Now()
	end := start.Add(*dur)
	go func() {
		for time.Now().Before(end) {
			c.WriteToUDP(helloMagic, ra)
			time.Sleep(100 * time.Millisecond)
		}
	}()
	r := flowResult{StartNs: start.UnixNano(), TimelineMs: timelineMs,
		Timeline: make([]uint32, int(*dur/(timelineMs*time.Millisecond))+1)}
	var first, top uint64
	var seen bitset // by seq-first: a 2 h soak at 5,000 packets/s is 4.5 MB
	var t0, last time.Time
	b := make([]byte, 65536)
	for {
		c.SetReadDeadline(end)
		n, _, err := c.ReadFromUDP(b)
		if err != nil {
			if ne, ok := err.(net.Error); !ok || !ne.Timeout() || time.Now().Before(end) {
				r.Error = err.Error() // not the end of the window: the measurement is cut short
			}
			break
		}
		if n < flowHdr {
			continue
		}
		now := time.Now()
		seq := binary.BigEndian.Uint64(b)
		if first == 0 {
			first, top, t0, last = seq, seq, now, now
		}
		if seq < first {
			continue // from before the first packet received
		}
		if seen.testSet(seq - first) {
			r.Dups++
			continue
		}
		if g := now.Sub(last).Seconds() * 1000; g > r.LongestGap {
			r.LongestGap = g
		}
		last = now
		r.Received++
		r.Bytes += uint64(n)
		if i := int(now.Sub(start) / (timelineMs * time.Millisecond)); i >= 0 && i < len(r.Timeline) {
			r.Timeline[i]++
		}
		if seq < top {
			r.Reordered++
		}
		top = max(top, seq)
	}
	stop := time.Now()
	r.Seconds = stop.Sub(start).Seconds()
	r.Bps = float64(r.Bytes*8) / r.Seconds
	r.LeadingGap = r.Seconds * 1000
	if first != 0 {
		r.LeadingGap = t0.Sub(start).Seconds() * 1000
		r.TrailingGap = stop.Sub(last).Seconds() * 1000
		r.Expected = top - first + 1
		r.Lost = r.Expected - r.Received
		var run uint64
		for i := uint64(0); i <= top-first; i++ {
			if seen.has(i) {
				run = 0
				continue
			}
			if run++; run == 64 {
				r.Holes64++
			}
			r.LongestRun = max(r.LongestRun, run)
		}
	}
	j, _ := json.MarshalIndent(r, "", "  ")
	if *out == "" {
		os.Stdout.Write(append(j, '\n'))
	} else {
		check(os.WriteFile(*out, append(j, '\n'), 0o644))
	}
	if r.Error != "" {
		fmt.Fprintln(os.Stderr, "flow-client:", r.Error)
		os.Exit(1)
	}
}

type bitset []uint64

func (b bitset) has(i uint64) bool {
	w := int(i / 64)
	return w < len(b) && b[w]&(1<<(i%64)) != 0
}

// testSet reports whether bit i was set, and sets it.
func (b *bitset) testSet(i uint64) bool {
	w := int(i / 64)
	for len(*b) <= w {
		*b = append(*b, 0)
	}
	m := uint64(1) << (i % 64)
	was := (*b)[w]&m != 0
	(*b)[w] |= m
	return was
}

// attack sends hostile traffic to a hub's port. Each packet is one of three kinds, in turn:
//
//	garbage    random bytes from one of a few fixed sockets
//	new        from a fresh source address: a new port, cycling over the -ips addresses. In UDP
//	           mode a well-formed data frame (with the right obfs key), so each one asks the hub for a
//	           session; in TUN mode a masked FT01 handshake initiation with random contents
//	odd        passes the first check but is inconsistent. UDP mode: parity frames whose k, m and
//	           index change for one block, and data frames with sequence numbers far apart.
//	           TUN mode: masked FT01 data frames with random session IDs, counters and tags
//
// The attacker knows the obfuscation key (-k, or -kpsk for a TUN link's default key), the worst case.
func attack(args []string) {
	fs := flag.NewFlagSet("attack", flag.ExitOnError)
	raddr := fs.String("r", "", "hub address")
	mode := fs.String("mode", "udp", "udp or tun: the hub's mode")
	key := fs.String("k", "", "obfuscation key, as the hub's -k")
	kpsk := fs.String("kpsk", "", "TUN: preshared key file, for a hub with -k -")
	ips := fs.String("ips", "", "comma-separated local source addresses for new-source packets (default: any)")
	pps := fs.Int("pps", 2000, "packets per second, all kinds together")
	dur := fs.Duration("t", 10*time.Second, "duration")
	ports := fs.Int("ports", 64, "new-source ports used per address before they repeat")
	check(fs.Parse(args))
	ra, err := net.ResolveUDPAddr("udp", *raddr)
	check(err)
	k := *key
	if *kpsk != "" {
		psk, err := os.ReadFile(*kpsk)
		check(err)
		mac := hmac.New(sha256.New, psk)
		mac.Write([]byte("fecfwd FT01 obfuscation v1"))
		k = string(mac.Sum(nil))
	}
	var srcs []netip.Addr
	for _, s := range strings.Split(*ips, ",") {
		if s = strings.TrimSpace(s); s != "" {
			srcs = append(srcs, netip.MustParseAddr(s))
		}
	}
	if len(srcs) == 0 {
		srcs = []netip.Addr{netip.IPv4Unspecified()}
	}
	fixed := make([]*net.UDPConn, 4)
	for i := range fixed {
		fixed[i], err = net.ListenUDP("udp", nil)
		check(err)
	}
	// new-source sockets: srcs × ports, opened on first use, then reused (bounded fd count)
	pool := make([]*net.UDPConn, len(srcs)*(*ports))
	var nNew, sent int
	buf := make([]byte, 2048)
	inner := make([]byte, 2048)
	gap := time.Second / time.Duration(max(*pps, 1))
	end := time.Now().Add(*dur)
	next := time.Now()
	oddSeq := rand.Uint32()
	for i := 0; time.Now().Before(end); i++ {
		if d := time.Until(next); d > 0 {
			time.Sleep(d)
		}
		next = next.Add(gap)
		if time.Since(next) > 100*time.Millisecond {
			next = time.Now()
		}
		var pkt []byte
		c := fixed[i%len(fixed)]
		switch i % 3 {
		case 0: // garbage
			n := 20 + rand.IntN(1380)
			fill(buf[:n])
			pkt = buf[:n]
		case 1: // new source
			j := nNew % len(pool)
			nNew++
			if pool[j] == nil {
				pool[j], err = net.ListenUDP("udp", &net.UDPAddr{IP: srcs[j%len(srcs)].AsSlice()})
				check(err)
			}
			c = pool[j]
			var n int
			if *mode == "tun" {
				n = 32 + 32 + 16 // FT01 header, ephemeral, tag: a plausible initiation
				fill(inner[:n])
				copy(inner, "FT01")
				inner[4], inner[5], inner[6], inner[7] = 1, 2, 0, 0
			} else {
				n = 8 + 200 + rand.IntN(1000)
				fill(inner[:n])
				inner[0] = 0xD1
				binary.BigEndian.PutUint32(inner[1:5], rand.Uint32())
				inner[5] = 0
				binary.BigEndian.PutUint16(inner[6:8], uint16(n-8))
			}
			pkt = wrap(buf, inner[:n], k)
		default: // odd
			var n int
			if *mode == "tun" {
				n = 24 + 100 + rand.IntN(1100) + 16
				fill(inner[:n])
				copy(inner, "FT01")
				inner[4], inner[5], inner[6], inner[7] = 3, 2, 0, 0
			} else if i%2 == 0 {
				n = 8 + 2 + 100 + rand.IntN(1000)
				fill(inner[:n])
				km := 1 + rand.IntN(200)
				m := 1 + rand.IntN(254-km)
				inner[0] = 0xF2
				binary.BigEndian.PutUint32(inner[1:5], oddSeq)
				inner[5] = byte(km + rand.IntN(m))
				inner[6], inner[7] = byte(km), byte(m)
			} else {
				n = 8 + 100 + rand.IntN(1000)
				fill(inner[:n])
				oddSeq += 1 << 20 // far ahead of the last
				inner[0] = 0xD1
				binary.BigEndian.PutUint32(inner[1:5], oddSeq)
				inner[5] = byte(rand.IntN(20))
				binary.BigEndian.PutUint16(inner[6:8], uint16(n-8))
			}
			pkt = wrap(buf, inner[:n], k)
		}
		if _, err := c.WriteToUDP(pkt, ra); err == nil {
			sent++
		}
	}
	fmt.Printf("attack sent %d packets, %d new-source sockets\n", sent, min(nNew, len(pool)))
}

func fill(b []byte) {
	for i := range b {
		b[i] = byte(rand.Uint32())
	}
}

// wrap is fecfwd's obfuscation (obfs.go): salt, inner with its first 24 bytes masked by
// SHA-256(key|salt), padding, and the padding length masked by the mask's byte 24.
func wrap(dst, inner []byte, key string) []byte {
	if key == "" {
		return append(dst[:0], inner...)
	}
	salt := uint16(rand.Uint32())
	h := sha256.Sum256(append([]byte(key), byte(salt>>8), byte(salt)))
	p := rand.IntN(16)
	dst = dst[:2+len(inner)+p+1]
	binary.BigEndian.PutUint16(dst, salt)
	copy(dst[2:], inner)
	for i := 0; i < min(len(inner), 24); i++ {
		dst[2+i] ^= h[i]
	}
	fill(dst[2+len(inner) : 2+len(inner)+p])
	dst[2+len(inner)+p] = byte(p) ^ h[24]
	return dst
}

// sample appends a line per fecfwd process every -i: unix ns, pid, VmRSS in KiB, CPU ticks
// (utime+stime; USER_HZ is 100 on Linux).
func sample(args []string) {
	fs := flag.NewFlagSet("sample", flag.ExitOnError)
	iv := fs.Duration("i", time.Second, "interval")
	out := fs.String("o", "", "output file")
	name := fs.String("comm", "fecfwd", "process name")
	check(fs.Parse(args))
	f, err := os.OpenFile(*out, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o644)
	check(err)
	for {
		now := time.Now().UnixNano()
		dirs, _ := filepath.Glob("/proc/[0-9]*")
		for _, d := range dirs {
			comm, err := os.ReadFile(d + "/comm")
			if err != nil || strings.TrimSpace(string(comm)) != *name {
				continue
			}
			st, err1 := os.ReadFile(d + "/stat")
			status, err2 := os.ReadFile(d + "/status")
			if err1 != nil || err2 != nil {
				continue
			}
			// fields after the ")" that ends comm: state is field 3, utime 14, stime 15
			s := string(st)
			fl := strings.Fields(s[strings.LastIndexByte(s, ')')+1:])
			if len(fl) < 13 {
				continue
			}
			ut, _ := strconv.ParseUint(fl[11], 10, 64)
			stt, _ := strconv.ParseUint(fl[12], 10, 64)
			var rss uint64
			for _, line := range strings.Split(string(status), "\n") {
				if strings.HasPrefix(line, "VmRSS:") {
					rss, _ = strconv.ParseUint(strings.Fields(line)[1], 10, 64)
				}
			}
			fmt.Fprintf(f, "%d %s %d %d\n", now, filepath.Base(d), rss, ut+stt)
		}
		time.Sleep(*iv)
	}
}
