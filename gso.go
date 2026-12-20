package main

// -gso (issue #46): send the decoded packets to local WireGuard with UDP segmentation offload.
//
// The writer's batches to local WireGuard are runs of equal-size packets to one address (a
// decoded burst of full-size WireGuard packets). gsoWriter turns each such run, up to -gso-limit
// packets and 64 KiB, into one datagram with a UDP_SEGMENT control message: the kernel splits it
// back into the same packets, but the send path runs once per run instead of once per packet.
// It pays off only when packets arrive in bursts (a saturated line); behind a smooth shaper the
// batches hold a packet or two and there is nothing to group.
//
// Linux only (4.18+). Startup probes the option on a socket: a kernel without it would ignore the
// control message and send the run as one large datagram. A send the kernel refuses as a group
// (EIO: the route can't checksum it; EINVAL) turns -gso off for the process, logs once, and sends
// the batch as plain packets.

import (
	"errors"
	"flag"
	"fmt"
	"log"
	"net"
	"sync/atomic"
	"syscall"

	"golang.org/x/net/ipv4"
)

var (
	fWireGSO  = flag.Bool("wire-gso", false, "group equal-size wire packets using UDP_SEGMENT (with -k, padding is chosen per run of equal-size packets, issue #52)")
	fGSO      = flag.Bool("gso", false, "send decoded packets to local WireGuard with UDP segmentation offload, grouping runs of equal-size packets (Linux 4.18+; helps on a saturated line, issue #46)")
	fGSOLimit = flag.Int("gso-limit", 64, "with -gso or -wire-gso: most packets per group (2..64)")
)

const gsoMaxBytes = 65507 // a UDP datagram's payload, the group's limit

var gsoOn bool // -gso, after the probe

// gctr counts -gso's work, for the stats line.
var gctr struct {
	pkts, sends, grouped atomic.Uint64 // packets sent, datagrams sent, packets that went in a group of 2+
	off                  atomic.Bool   // turned off by a refused send
}

func parseGSO() error {
	if !*fGSO && !*fWireGSO {
		return nil
	}
	if *fGSOLimit < 2 || *fGSOLimit > 64 {
		return fmt.Errorf("-gso-limit %d: want 2..64", *fGSOLimit)
	}
	if err := gsoProbe(); err != nil {
		if *fGSO {
			return fmt.Errorf("-gso: %v", err)
		}
		log.Printf("-wire-gso unavailable: %v; using ordinary UDP sends", err)
		return nil
	}
	gsoOn = true
	return nil
}

// newLocalWriter is the writer towards local WireGuard: with -gso, through a gsoWriter.
func newLocalWriter(s sock) *writer {
	w := newWriter(s, nil)
	if *fGSO && gsoOn && w.mmsg {
		w.bw = newGSOWriter(w.bw, *fGSOLimit)
	}
	return w
}

type gsoWriter struct {
	bw     batchWriter
	limit  int
	out    []ipv4.Message // the call's datagrams
	ends   []int          // per datagram: one past its last packet in the batch
	iovs   [][][]byte     // per datagram: its packets
	oobs   [][]byte       // per datagram: its UDP_SEGMENT control message
	gsoBad func(error) bool
}

func newGSOWriter(bw batchWriter, limit int) *gsoWriter {
	return &gsoWriter{bw: bw, limit: limit, gsoBad: gsoRefused}
}

// sameAddr reports whether a and b are the same UDP address.
func sameAddr(a, b net.Addr) bool {
	if a == b {
		return true
	}
	x, ok1 := a.(*net.UDPAddr)
	y, ok2 := b.(*net.UDPAddr)
	return ok1 && ok2 && x.Port == y.Port && x.IP.Equal(y.IP) && x.Zone == y.Zone
}

// group splits ms into datagrams: runs of equal-size packets to one address, at most limit
// packets and gsoMaxBytes each. It returns the number of datagrams.
func (g *gsoWriter) group(ms []ipv4.Message) int {
	g.out, g.ends = g.out[:0], g.ends[:0]
	n := 0
	for i := 0; i < len(ms); {
		lo, size := i, len(ms[i].Buffers[0])
		i++
		if size > 0 {
			for i < len(ms) && i-lo < g.limit && (i-lo+1)*size <= gsoMaxBytes &&
				len(ms[i].Buffers[0]) == size && sameAddr(ms[lo].Addr, ms[i].Addr) {
				i++
			}
		}
		if n == len(g.iovs) {
			g.iovs = append(g.iovs, make([][]byte, 0, g.limit))
			g.oobs = append(g.oobs, make([]byte, segCmsgSpace))
		}
		if i-lo == 1 {
			g.out = append(g.out, ipv4.Message{Buffers: ms[lo].Buffers[:1], Addr: ms[lo].Addr})
		} else {
			iov := g.iovs[n][:0]
			for j := lo; j < i; j++ {
				iov = append(iov, ms[j].Buffers[0])
			}
			g.iovs[n] = iov
			g.out = append(g.out, ipv4.Message{Buffers: iov, OOB: putSegCmsg(g.oobs[n], size), Addr: ms[lo].Addr})
		}
		g.ends = append(g.ends, i)
		n++
	}
	return n
}

// WriteBatch sends ms grouped. It returns the number of packets of ms sent (a prefix: whole
// datagrams), as the writer expects of a send call.
func (g *gsoWriter) WriteBatch(ms []ipv4.Message, flags int) (int, error) {
	if gctr.off.Load() {
		return g.bw.WriteBatch(ms, flags)
	}
	n := g.group(ms)
	k, err := g.bw.WriteBatch(g.out[:n], flags)
	sent := 0
	if k > 0 {
		sent = g.ends[k-1]
		gctr.pkts.Add(uint64(sent))
		gctr.sends.Add(uint64(k))
		gctr.grouped.Add(uint64(sent - g.single(k)))
	}
	g.release(n)
	if err != nil && k <= 0 && len(g.out) > 0 && g.ends[0] > 1 && g.gsoBad(err) {
		// The first datagram was a group the kernel won't take: plain packets from here on.
		if gctr.off.CompareAndSwap(false, true) {
			log.Printf("-gso: the kernel refused a group (%v): sending plain packets from now on", err)
		}
		return g.bw.WriteBatch(ms, flags)
	}
	return sent, err
}

// single counts the datagrams among the first k that carry one packet.
func (g *gsoWriter) single(k int) int {
	c, prev := 0, 0
	for _, e := range g.ends[:k] {
		if e-prev == 1 {
			c++
		}
		prev = e
	}
	return c
}

// release drops the call's references to the packets.
func (g *gsoWriter) release(n int) {
	for i := range n {
		g.out[i] = ipv4.Message{}
		clear(g.iovs[i])
	}
}

// gsoRefused reports whether err is the kernel refusing a segmented send.
func gsoRefused(err error) bool {
	return errors.Is(err, syscall.EIO) || errors.Is(err, syscall.EINVAL)
}

// gsoLine is -gso's part of the stats line.
func gsoLine() string {
	if !gsoOn {
		return ""
	}
	s := fmt.Sprintf(" | gso pkts %d sends %d grouped %d", gctr.pkts.Load(), gctr.sends.Load(), gctr.grouped.Load())
	if gctr.off.Load() {
		s += " OFF"
	}
	return s
}
