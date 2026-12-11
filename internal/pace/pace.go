// Package pace spaces a sender's packets at a fixed rate ceiling (issue #24).
//
// A Pacer decides when each queued packet may leave. It tracks sizes and enqueue times only; the
// caller keeps the packets themselves, in the same FIFO order, and sends as many from the head as
// Release says.
//
// Normal mode is a token bucket at Rate with Burst bytes of credit: packets leave no faster than
// the ceiling, so a clump (a stalled vCPU's backlog, a read batch, a block's parity) leaves spread
// out instead of at line rate. Set Rate to what the path downstream takes (the shaper's rate plus
// room for parity). Escape mode: a packet that has waited MaxAge, or what the queue holds beyond
// MaxBytes, leaves at once, above the ceiling, without taking credit from later packets. Each
// escape is counted with its trigger and its excess. The bounds are targets: a stalled process,
// timer or socket can't send sooner, and nothing here drops a packet.
package pace

import (
	"fmt"
	"math"
	"strconv"
	"strings"
)

// Config is a pacer's setting. Rate is bytes/s; times are ns.
type Config struct {
	Rate     float64 // the ceiling, bytes/s (> 0)
	Burst    float64 // token credit, bytes (> 0)
	MaxAge   int64   // queue-age bound: older packets escape (> 0)
	MaxBytes int     // queue-size bound: beyond it packets escape (> 0)
}

// Check reports a setting the pacer can't work with.
func (c Config) Check() error {
	switch {
	case !(c.Rate > 0) || math.IsInf(c.Rate, 0):
		return fmt.Errorf("rate %v: want a positive, finite rate", c.Rate)
	case !(c.Burst > 0) || math.IsInf(c.Burst, 0):
		return fmt.Errorf("burst %v: want a positive number of bytes", c.Burst)
	case c.MaxAge <= 0:
		return fmt.Errorf("delay %v ns: want a positive duration", c.MaxAge)
	case float64(c.MaxBytes) < c.Burst:
		return fmt.Errorf("queue size %d: want at least the burst credit (%v)", c.MaxBytes, c.Burst)
	}
	return nil
}

// ParseRate reads a rate in bit/s: a number with an optional k (or K), M or G suffix, powers of
// 1000, e.g. 500M. It must be positive and finite.
func ParseRate(s string) (bitsPerSec float64, err error) {
	mul := 1.0
	switch {
	case strings.HasSuffix(s, "k"), strings.HasSuffix(s, "K"):
		mul = 1e3
	case strings.HasSuffix(s, "M"):
		mul = 1e6
	case strings.HasSuffix(s, "G"):
		mul = 1e9
	}
	if mul != 1 {
		s = s[:len(s)-1]
	}
	v, err := strconv.ParseFloat(s, 64)
	if err != nil || !(v > 0) || math.IsInf(v*mul, 0) {
		return 0, fmt.Errorf("want a positive rate in bit/s, e.g. 500M")
	}
	return v * mul, nil
}

// IPUDP is the IPv4 and UDP header bytes a packet takes on the wire, beyond its UDP payload.
const IPUDP = 28

// Charge is the bytes a packet is charged: its largest UDP payload (inner length plus wrapOvh,
// the most -k adds) plus IPv4/UDP headers, so Rate is in the units shapers and links count.
func Charge(inner, wrapOvh int) int { return inner + wrapOvh + IPUDP }

// minStep is the shortest wait Next gives while the credit is spent, ns: waking again a few ns
// later would only spin.
const minStep = 20_000

// Stats are a pacer's counters, cumulative.
type Stats struct {
	In, Out           uint64 // packets queued, released
	InBytes, OutBytes uint64
	Escapes           uint64 // escape events (one per Release that had to escape)
	AgeEscapes        uint64 // of which triggered by MaxAge (the rest by MaxBytes)
	ExcessPkts        uint64 // packets released above the ceiling
	ExcessBytes       uint64
	MaxQueuePkts      int // largest queue seen
	MaxQueueBytes     int
	MaxAge            int64 // longest wait of a released packet, ns
	WaitSum           int64 // total wait of released packets, ns
}

type item struct {
	size int
	at   int64
}

// Pacer is not safe for concurrent use.
type Pacer struct {
	c      Config
	tokens float64
	lastT  int64
	q      []item // ring
	head   int
	n      int
	bytes  int
	S      Stats
}

// New returns a pacer with full burst credit.
func New(c Config) *Pacer {
	return &Pacer{c: c, tokens: c.Burst, lastT: math.MinInt64, q: make([]item, 64)}
}

// Len is the number of queued packets; Bytes their total size.
func (p *Pacer) Len() int   { return p.n }
func (p *Pacer) Bytes() int { return p.bytes }

// Push queues a packet of size bytes at now.
func (p *Pacer) Push(size int, now int64) {
	if p.n == len(p.q) {
		q := make([]item, 2*len(p.q))
		for i := 0; i < p.n; i++ {
			q[i] = p.q[(p.head+i)%len(p.q)]
		}
		p.q, p.head = q, 0
	}
	p.q[(p.head+p.n)%len(p.q)] = item{size, now}
	p.n++
	p.bytes += size
	p.S.In++
	p.S.InBytes += uint64(size)
	p.S.MaxQueuePkts = max(p.S.MaxQueuePkts, p.n)
	p.S.MaxQueueBytes = max(p.S.MaxQueueBytes, p.bytes)
}

func (p *Pacer) refill(now int64) {
	if p.lastT != math.MinInt64 && now > p.lastT {
		p.tokens = math.Min(p.c.Burst, p.tokens+p.c.Rate*float64(now-p.lastT)/1e9)
	}
	p.lastT = max(p.lastT, now)
}

func (p *Pacer) pop(now int64) item {
	it := p.q[p.head]
	p.head = (p.head + 1) % len(p.q)
	p.n--
	p.bytes -= it.size
	w := max(now-it.at, 0)
	p.S.Out++
	p.S.OutBytes += uint64(it.size)
	p.S.WaitSum += w
	p.S.MaxAge = max(p.S.MaxAge, w)
	return it
}

// Release returns how many packets from the head of the queue to send now: those the credit
// allows (the last may take it below zero; later packets wait until it is back), then any over
// the age or size bound (an escape).
func (p *Pacer) Release(now int64) int {
	p.refill(now)
	k := 0
	for p.n > 0 && p.tokens >= 0 {
		p.tokens -= float64(p.pop(now).size)
		k++
	}
	esc, byAge := false, false
	for p.n > 0 {
		age := now-p.q[p.head].at >= p.c.MaxAge
		if !age && p.bytes <= p.c.MaxBytes {
			break
		}
		if !esc {
			esc, byAge = true, age
		}
		it := p.pop(now)
		p.S.ExcessPkts++
		p.S.ExcessBytes += uint64(it.size)
		k++
	}
	if esc {
		p.S.Escapes++
		if byAge {
			p.S.AgeEscapes++
		}
	}
	return k
}

// Next is when Release will next have something to send: now or later; ok is false with an
// empty queue.
func (p *Pacer) Next(now int64) (at int64, ok bool) {
	if p.n == 0 {
		return 0, false
	}
	p.refill(now)
	at = p.q[p.head].at + p.c.MaxAge
	if p.tokens >= 0 {
		return now, true
	}
	t := now + max(int64(math.Ceil(-p.tokens/p.c.Rate*1e9)), minStep)
	return min(at, t), true
}

// Replay runs packets through a pacer the way fecfwd's encode loop drives it: it wakes at each
// arrival time (pushing every packet of that time, then releasing) and whenever Next says
// something is due. at must be sorted; size is what the sender charges (Charge). It
// returns each packet's release time, in order, and the pacer, for its stats.
func Replay(c Config, at []int64, size []int) ([]int64, *Pacer) {
	p := New(c)
	rel := make([]int64, 0, len(at))
	if len(at) == 0 {
		return rel, p
	}
	i := 0
	now := at[0]
	for i < len(at) || p.Len() > 0 {
		next := int64(math.MaxInt64)
		if i < len(at) {
			next = at[i]
		}
		if t, ok := p.Next(now); ok && t < next {
			next = max(t, now)
		}
		now = next
		for i < len(at) && at[i] <= now {
			p.Push(size[i], now)
			i++
		}
		for k := p.Release(now); k > 0; k-- {
			rel = append(rel, now)
		}
	}
	return rel, p
}
