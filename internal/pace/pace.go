// Package pace smooths a sender's bursts without capping its rate (issue #24).
//
// A Pacer decides when each queued packet may leave. It tracks sizes and enqueue times only; the
// caller keeps the packets themselves, in the same FIFO order, and sends as many from the head as
// Release says.
//
// Normal mode is a token bucket whose rate follows the input and the queue: max(Floor, X × the
// input rate averaged over Tau, the queued bytes over MaxAge/2), with Burst bytes of credit. With
// X ≥ 1 it doesn't fall behind a steady input; the queue term spreads a clump over about half the
// age target, and covers the time the input average takes to rise at the start of a stream. Escape mode: when the oldest packet has
// waited MaxAge, or the queue holds MaxBytes, the packets over the limit leave at once, above the
// budget. Each escape is counted with its trigger and its excess. The queue limits are targets: a
// stalled process, timer or socket can't drain faster, and nothing here drops a packet.
package pace

import "math"

// Config is a pacer's setting. Rates are bytes/s; times are ns.
type Config struct {
	MaxAge   int64   // queue-age target: older packets escape (> 0)
	MaxBytes int     // queue-size target: beyond it packets escape (> 0)
	Floor    float64 // budget rate when the input is slow or just started (> 0)
	X        float64 // budget rate as a multiple of the input rate (≥ 1)
	Burst    float64 // token credit, bytes (> 0)
	Tau      int64   // input rate averaging time
}

// minStep is the shortest wait Next gives while the budget is spent, ns.
const minStep = 20_000

// DefaultTau averages the input rate over about 100 ms.
const DefaultTau = int64(100e6)

// Stats are a pacer's counters, cumulative.
type Stats struct {
	In, Out           uint64 // packets queued, released
	InBytes, OutBytes uint64
	Escapes           uint64 // escape events (one per Release that had to escape)
	AgeEscapes        uint64 // of which triggered by MaxAge (the rest by MaxBytes)
	ExcessPkts        uint64 // packets released above the budget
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
	rin    float64 // input rate, bytes/s
	lastIn int64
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
	if c.Tau <= 0 {
		c.Tau = DefaultTau
	}
	if c.X < 1 {
		c.X = 1
	}
	return &Pacer{c: c, tokens: c.Burst, lastT: math.MinInt64, lastIn: math.MinInt64, q: make([]item, 64)}
}

// Len is the number of queued packets; Bytes their total size.
func (p *Pacer) Len() int   { return p.n }
func (p *Pacer) Bytes() int { return p.bytes }

// Rate is the budget rate at now, bytes/s: the input rate decays between packets.
func (p *Pacer) Rate(now int64) float64 {
	r := p.rin
	if p.lastIn != math.MinInt64 && now > p.lastIn {
		r *= math.Exp(-float64(now-p.lastIn) / float64(p.c.Tau))
	}
	drain := float64(p.bytes) / (float64(p.c.MaxAge) / 2 / 1e9)
	return math.Max(math.Max(p.c.Floor, p.c.X*r), drain)
}

// Push queues a packet of size bytes at now.
func (p *Pacer) Push(size int, now int64) {
	p.refill(now) // credit earned so far at the old rate
	if p.lastIn != math.MinInt64 && now > p.lastIn {
		p.rin *= math.Exp(-float64(now-p.lastIn) / float64(p.c.Tau))
	}
	p.lastIn = max(p.lastIn, now)
	p.rin += float64(size) / (float64(p.c.Tau) / 1e9)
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
		p.tokens = math.Min(p.c.Burst, p.tokens+p.Rate(now)*float64(now-p.lastT)/1e9)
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

// Release returns how many packets from the head of the queue to send now: those the budget
// allows, then any over the age or size target (an escape).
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
	// At least minStep ahead: the rate decays meanwhile, so the exact time can fall a little short,
	// and waking again a few ns later would only spin.
	t := now + max(int64(math.Ceil(-p.tokens/p.Rate(now)*1e9)), minStep)
	return min(at, t), true
}

// Replay runs packets through a pacer the way fecfwd's encode loop drives it: it wakes at each
// arrival time (pushing every packet of that time, then releasing) and whenever Next says
// something is due. at must be sorted; size is what the sender charges (the inner length). It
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
