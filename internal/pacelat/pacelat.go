// Package pacelat splits paced packets' waits from fecfwd's -debug pace-obs traces (issue #44).
//
// A -debug pace-obs TX stream records, exact to the ns, every packet's enqueue E, the Release that let
// it go (R) and the start of the send call that settled it (C), plus the encode loop's phases.
// Replaying the enqueues through the same pacer at ideal service (pace.ReplayDetail: a loop that
// wakes at every arrival and exactly when Next says) gives each packet's ideal release I. Then
//
//	W = C - E = Q + L + F,  Q = I - E (ideal wait),  L = R - I (service lateness, signed),  F = C - R (writer)
//
// A packet is late if W > MaxAge (strict, as fecfwd's online counter). Each late packet is exactly
// one of: ideal-late (Q > MaxAge), else service-late (R - E > MaxAge), else writer-late.
//
// Only a verified prefix is used: from part 0's open event to the first sign that records may be
// missing, or the pacer's setting changed (a gap, suspension or resume, a lost pace observation, a missing or truncated part, an
// ordinal that doesn't follow, a send call of unknown duration). Every enqueue in it is
// replayed; a packet is classified only if it settled inside it and its ideal release is before
// the horizon (the last verified observation, or never after a clean close): a later, unseen
// enqueue could still change an ideal release at or after it.
package pacelat

import (
	"errors"
	"fmt"
	"io"
	"math"
	"sort"

	"github.com/sharneng/fecfwd/internal/pace"
	tf "github.com/sharneng/fecfwd/internal/tracefmt"
	"github.com/sharneng/fecfwd/internal/tracejoin"
)

// ErrNoObs means a stream has no pace observations (not written with -debug pace-obs).
var ErrNoObs = errors.New("no pace observations (the trace needs pace and -debug pace-obs)")

// Packet is one enqueued packet; times are ns on the trace clock.
type Packet struct {
	E, I, R, C int64
	Charge     int
	Released   bool
	Settled    bool
	Escaped    bool // released without credit
	IdealEsc   bool
	Abandoned  bool
}

// Phase is an encode-loop phase transition.
type Phase struct {
	At       int64
	Ph, Arg  uint32
	position int
}

// Mark is an EvPaceMark: the online late counter as the loop saw it, after Settled packets.
type Mark struct {
	At      int64
	Settled uint64
	Late    uint32
	Gen     uint32
	Loops   byte
}

// Obs is one stream's verified observations.
type Obs struct {
	ID     string
	Header tf.Header
	Cfg    pace.Config

	Packets           []Packet
	Released, Settled uint64
	Calls, Partials   int
	Retries, Errors   int
	Abandoned         int
	CallNS, CallMaxNS int64
	Phases            []Phase
	Marks             []Mark
	From, Last        int64  // first and last verified observation, ns
	Clean             bool   // the stream closed cleanly inside the prefix
	Cut               string // why the prefix ends ("" with Clean)
	Horizon           int64  // ideal releases at or after it are unknown
	opened, cutDone   bool
	lastEnq           int64
	lastRel, lastSet  int64
}

// Collect reads a set's verified prefix.
func Collect(s *tracejoin.Set) (*Obs, error) {
	h := s.Header
	if h.Version < tf.VersionPace || !h.PaceObs || h.Pace == nil {
		return nil, ErrNoObs
	}
	c := pace.Config{Rate: h.Pace.RateBps, Burst: h.Pace.Burst, MaxAge: h.Pace.MaxAgeNS, MaxBytes: h.Pace.MaxBytes}
	if err := c.Check(); err != nil {
		return nil, fmt.Errorf("%s: pace setting: %v", s.ID, err)
	}
	o := &Obs{ID: s.ID, Header: h, Cfg: c, From: -1}
	o.scan(s.Parts)
	o.Horizon = o.Last
	if o.Clean {
		o.Horizon = math.MaxInt64
	}
	return o, nil
}

func (o *Obs) cut(why string) {
	if !o.cutDone {
		o.Cut, o.cutDone = why, true
	}
}

func (o *Obs) scan(parts []*tf.File) {
	if len(parts) == 0 || parts[0].Header.Part != 0 {
		o.cut("part 0 missing")
		return
	}
	ended := false // the previous part ended with its part-end event
	for pi, f := range parts {
		fh := &f.Header
		if pi > 0 {
			prev := parts[pi-1]
			if fh.Part != prev.Header.Part+1 {
				o.cut(fmt.Sprintf("part %d missing", prev.Header.Part+1))
				return
			}
			vouched := fh.PrevRecords > 0 && !prev.Partial && uint64(len(prev.Records)) == fh.PrevRecords
			if !ended && !vouched {
				o.cut(fmt.Sprintf("part %d incomplete", prev.Header.Part))
				return
			}
		}
		ended = false
		for i := range f.Records {
			r := &f.Records[i]
			if r.Kind == tf.KEvent {
				if _, _, ok := r.Hole(); ok {
					o.cut(fmt.Sprintf("%s event", tf.EventName(r.Idx)))
					return
				}
				switch r.Idx {
				case tf.EvOpen:
					if pi == 0 && !o.opened {
						o.opened = true
					}
				case tf.EvClose:
					o.Clean = o.opened
					if !o.opened {
						o.cut("no open event")
					}
					return
				case tf.EvPartEnd:
					ended = true
				case tf.EvSuspend, tf.EvPaceClip, tf.EvPaceStop:
					o.cut(fmt.Sprintf("%s event", tf.EventName(r.Idx)))
					return
				case tf.EvPaceMark:
					if o.opened {
						o.Marks = append(o.Marks, Mark{At: (fh.BaseMonoUS + int64(r.Time)) * 1000,
							Settled: o.Settled, Late: r.Seq, Gen: r.B, Loops: r.H0})
					}
				}
				continue
			}
			if !tf.IsPace(r.Kind) {
				continue
			}
			if !o.opened {
				o.cut("observation before the open event")
				return
			}
			t := fh.PaceNS(r)
			if !o.take(r, t) {
				return
			}
			if o.From < 0 {
				o.From = t
			}
			o.Last = max(o.Last, t)
		}
		if f.Partial {
			o.cut(fmt.Sprintf("part %d ends in a partial record", fh.Part))
			return
		}
	}
	if !o.opened {
		o.cut("no open event")
		return
	}
	o.cut("trace ends without a close event")
}

// take applies one pace record; false: it breaks an invariant (the prefix ends before it).
func (o *Obs) take(r *tf.Record, t int64) bool {
	switch r.Kind {
	case tf.KEnq:
		if r.Seq != uint32(len(o.Packets)+1) {
			o.cut(fmt.Sprintf("enqueue ordinal %d after %d", r.Seq, len(o.Packets)))
			return false
		}
		if len(o.Packets) > 0 && t < o.lastEnq {
			o.cut("enqueue time went back")
			return false
		}
		o.lastEnq = t
		o.Packets = append(o.Packets, Packet{E: t, Charge: int(r.B)})
	case tf.KRelease:
		d := uint64(r.Seq - uint32(o.Released))
		n := o.Released + d
		switch {
		case d == 0 || n > uint64(len(o.Packets)):
			o.cut(fmt.Sprintf("release to ordinal %d with %d queued so far", r.Seq, len(o.Packets)))
			return false
		case uint64(r.B) > d:
			o.cut("release escapes more than it releases")
			return false
		case o.Settled != o.Released:
			o.cut("release before the previous one settled")
			return false
		case o.Released > 0 && t < o.lastRel:
			o.cut("release time went back")
			return false
		}
		o.lastRel = t
		for i := o.Released; i < n; i++ {
			p := &o.Packets[i]
			p.R, p.Released = t, true
			p.Escaped = i >= n-uint64(r.B)
		}
		o.Released = n
	case tf.KSettle:
		d := uint64(r.Seq - uint32(o.Settled))
		n := o.Settled + d
		fl := r.Idx & 0x0f
		switch {
		case n > o.Released:
			o.cut(fmt.Sprintf("settle to ordinal %d with %d released", r.Seq, o.Released))
			return false
		case fl&tf.SettleAbandoned != 0 && d == 0:
			o.cut("abandon that settles nothing")
			return false
		case r.B == tf.DurUnknown:
			o.cut("send call of unknown duration")
			return false
		case o.Calls > 0 && t < o.lastSet:
			o.cut("send call time went back")
			return false
		case n > 0 && t < o.Packets[n-1].R:
			o.cut("send call before its packets' release")
			return false
		}
		o.lastSet = t
		for i := o.Settled; i < n; i++ {
			p := &o.Packets[i]
			p.C, p.Settled = t, true
		}
		if fl&tf.SettleAbandoned != 0 {
			o.Packets[n-1].Abandoned = true
			o.Abandoned++
		}
		o.Settled = n
		o.Calls++
		o.CallNS += int64(r.B)
		o.CallMaxNS = max(o.CallMaxNS, int64(r.B))
		if fl&tf.SettlePartial != 0 {
			o.Partials++
		}
		if fl&tf.SettleRetry != 0 {
			o.Retries++
		}
		if fl&tf.SettleError != 0 {
			o.Errors++
		}
	case tf.KPhase:
		if n := len(o.Phases); n > 0 && t < o.Phases[n-1].At {
			o.cut("phase time went back")
			return false
		}
		o.Phases = append(o.Phases, Phase{At: t, Ph: r.Seq, Arg: r.B})
	}
	return true
}

// Category indices for time and L attribution: the phases (tf.Ph*), plus the part of a wait
// past its deadline: oversleep when the read returned on the deadline, late wake when it
// returned otherwise (data, an error, a close).
const (
	catOversleep = tf.PhErrSleep + 1
	catLateWake  = catOversleep + 1
	nCat         = catLateWake + 1
)

var catNames = [nCat]string{"?", "wait", "proc", "rel", "flush", "errsleep", "oversleep", "late-wake"}

type segment struct {
	from, to int64
	cat      int
}

// timeline turns the phase transitions into segments, splitting waits at their deadline.
func timeline(ph []Phase) []segment {
	var segs []segment
	for i := 0; i+1 < len(ph); i++ {
		a, b := ph[i].At, ph[i+1].At
		c := int(ph[i].Ph)
		if c < 1 || c > tf.PhErrSleep {
			c = 0
		}
		// A wait with a deadline that a read return ended: the part past the deadline (from
		// the wait's start if the deadline was already past) is oversleep when the read
		// returned on the deadline, late wake when it returned otherwise, as the live counters
		// have it. A wait the trace ends in (no return seen) stays wait.
		if c == tf.PhWait && ph[i].Arg < tf.WaitFar && ph[i+1].Ph == tf.PhProc {
			if d := a + int64(ph[i].Arg); d < b {
				past := catLateWake
				if ph[i+1].Arg == tf.ReadDeadline {
					past = catOversleep
				}
				segs = append(segs, segment{a, d, c}, segment{d, b, past})
				continue
			}
		}
		segs = append(segs, segment{a, b, c})
	}
	return segs
}

// sweeper gives the time per category from the timeline's start up to x, for nondecreasing x.
type sweeper struct {
	segs []segment
	j    int
	acc  [nCat]int64
}

func (s *sweeper) at(x int64) [nCat]int64 {
	for s.j < len(s.segs) && s.segs[s.j].to <= x {
		g := s.segs[s.j]
		s.acc[g.cat] += g.to - g.from
		s.j++
	}
	r := s.acc
	if s.j < len(s.segs) && s.segs[s.j].from < x {
		g := s.segs[s.j]
		r[g.cat] += x - g.from
	}
	return r
}

// Dist summarizes values, ns.
type Dist struct {
	N                       int
	Sum                     int64
	P50, P90, P99, Max, Min int64
}

func dist(v []int64) Dist {
	d := Dist{N: len(v)}
	if len(v) == 0 {
		return d
	}
	sort.Slice(v, func(i, j int) bool { return v[i] < v[j] })
	for _, x := range v {
		d.Sum += x
	}
	q := func(p float64) int64 { return v[min(len(v)-1, int(math.Ceil(p*float64(len(v))))-1)] }
	d.P50, d.P90, d.P99, d.Max, d.Min = q(0.5), q(0.9), q(0.99), v[len(v)-1], v[0]
	return d
}

// Reason of a release: 0 credit, 1 age (escaped at an age of at least MaxAge), 2 size.
func reason(escaped bool, age, maxAge int64) int {
	switch {
	case !escaped:
		return 0
	case age >= maxAge:
		return 1
	}
	return 2
}

var reasonNames = [3]string{"credit", "age", "size"}

// Interval is one online/offline late comparison between two marks.
type Interval struct {
	From, To        int64 // ns
	Online, Offline uint64
	Comparable      bool
	Why             string // not comparable: why
}

// Report is a stream's analysis.
type Report struct {
	O                                        *Obs
	Enqueued                                 int
	SettledLate                              int // W > MaxAge over every settled packet (no replay needed)
	Classified, BeyondHorizon, Unsettled     int
	Late, IdealLate, ServiceLate, WriterLate int
	IdealLateAvoided                         int
	NegL                                     int
	NegLSum                                  int64
	W, Q, L, F                               Dist
	Reasons                                  [3][3]int // [actual][ideal]
	LAll, LService                           [nCat]int64
	LAllUnattr, LServiceUnattr               int64
	PhaseTime                                [nCat]int64
	Online                                   []Interval
}

// Analyze replays the verified prefix and classifies its packets.
func (o *Obs) Analyze() *Report {
	rp := &Report{O: o, Enqueued: len(o.Packets)}
	at := make([]int64, len(o.Packets))
	size := make([]int, len(o.Packets))
	for i, p := range o.Packets {
		at[i], size[i] = p.E, p.Charge
	}
	rel, esc, _ := pace.ReplayDetail(o.Cfg, at, size)
	for i := range o.Packets {
		o.Packets[i].I, o.Packets[i].IdealEsc = rel[i], esc[i]
	}
	maxAge := o.Cfg.MaxAge
	segs := timeline(o.Phases)
	var tlFrom, tlTo int64 = math.MaxInt64, math.MinInt64
	if len(segs) > 0 {
		tlFrom, tlTo = segs[0].from, segs[len(segs)-1].to
	}
	for _, g := range segs {
		rp.PhaseTime[g.cat] += g.to - g.from
	}
	si, sr := &sweeper{segs: segs}, &sweeper{segs: segs}
	var w, q, l, f []int64
	for i := range o.Packets {
		p := &o.Packets[i]
		if !p.Settled {
			rp.Unsettled++
			continue
		}
		if p.C-p.E > maxAge {
			rp.SettledLate++
		}
		if p.I >= o.Horizon {
			rp.BeyondHorizon++
			continue
		}
		rp.Classified++
		W, Q, L, F := p.C-p.E, p.I-p.E, p.R-p.I, p.C-p.R
		w, q, l, f = append(w, W), append(q, Q), append(l, L), append(f, F)
		late := W > maxAge
		service := false
		switch {
		case late && Q > maxAge:
			rp.IdealLate++
		case late && p.R-p.E > maxAge:
			rp.ServiceLate++
			service = true
		case late:
			rp.WriterLate++
		case Q > maxAge:
			rp.IdealLateAvoided++
		}
		if late {
			rp.Late++
		}
		rp.Reasons[reason(p.Escaped, p.R-p.E, maxAge)][reason(p.IdealEsc, p.I-p.E, maxAge)]++
		if L < 0 {
			rp.NegL++
			rp.NegLSum += L
		}
		// The sweepers need nondecreasing times: I and R are, in FIFO order.
		a, b := si.at(p.I), sr.at(p.R)
		if L <= 0 {
			continue
		}
		if p.I < tlFrom || p.R > tlTo {
			rp.LAllUnattr += L
			if service {
				rp.LServiceUnattr += L
			}
			continue
		}
		for c := range a {
			d := b[c] - a[c]
			rp.LAll[c] += d
			if service {
				rp.LService[c] += d
			}
		}
	}
	rp.W, rp.Q, rp.L, rp.F = dist(w), dist(q), dist(l), dist(f)
	rp.Online = o.online()
	return rp
}

// online pairs consecutive marks: the online late counter's change against the late packets
// settled between them, where only this loop was registered throughout.
func (o *Obs) online() []Interval {
	var out []Interval
	for i := 0; i+1 < len(o.Marks); i++ {
		a, b := o.Marks[i], o.Marks[i+1]
		iv := Interval{From: a.At, To: b.At, Online: uint64(b.Late - a.Late)}
		switch {
		case a.Loops != 1 || b.Loops != 1:
			iv.Why = fmt.Sprintf("%d, %d paced loops registered", a.Loops, b.Loops)
		case a.Gen != b.Gen:
			iv.Why = "paced loops registered or unregistered in between"
		default:
			iv.Comparable = true
			for j := a.Settled; j < b.Settled; j++ {
				if p := &o.Packets[j]; p.C-p.E > o.Cfg.MaxAge {
					iv.Offline++
				}
			}
		}
		out = append(out, iv)
	}
	return out
}

func msStr(ns int64) string { return fmt.Sprintf("%.3f", float64(ns)/1e6) }

func pct(a, b int) string {
	if b == 0 {
		return "-"
	}
	return fmt.Sprintf("%.2f%%", 100*float64(a)/float64(b))
}

// Print writes the report as text.
func (rp *Report) Print(w io.Writer) {
	o := rp.O
	c := o.Cfg
	fmt.Fprintf(w, "== %s\n", o.ID)
	fmt.Fprintf(w, "pace %.1f Mbit/s, burst %.0f bytes, max age %s ms, max %d bytes (times exact to the ns)\n",
		c.Rate*8/1e6, c.Burst, msStr(c.MaxAge), c.MaxBytes)
	span := "none"
	if o.From >= 0 {
		span = fmt.Sprintf("%.3f s of observations", float64(o.Last-o.From)/1e9)
	}
	end := "clean close"
	if !o.Clean {
		end = "cut: " + o.Cut
	}
	fmt.Fprintf(w, "verified prefix: %s, %s\n", span, end)
	fmt.Fprintf(w, "packets: enqueued %d, released %d, settled %d (abandoned %d); classified %d; excluded: ideal release at or after the horizon %d, not settled %d\n",
		rp.Enqueued, o.Released, o.Settled, o.Abandoned, rp.Classified, rp.BeyondHorizon, rp.Unsettled)
	fmt.Fprintf(w, "late (W > max age), every settled packet: %d (%s)\n", rp.SettledLate, pct(rp.SettledLate, int(o.Settled)))
	fmt.Fprintf(w, "late, classified: %d (%s): ideal-late %d, service-late %d, writer-late %d; ideal-late avoided (Q > max age, W not) %d\n",
		rp.Late, pct(rp.Late, rp.Classified), rp.IdealLate, rp.ServiceLate, rp.WriterLate, rp.IdealLateAvoided)
	fmt.Fprintf(w, "early against ideal (L < 0): %d packets, sum %s ms\n", rp.NegL, msStr(rp.NegLSum))
	fmt.Fprintf(w, "%-3s %10s %10s %10s %10s %10s %10s   ms\n", "", "mean", "p50", "p90", "p99", "max", "min")
	for _, x := range []struct {
		n string
		d Dist
	}{{"W", rp.W}, {"Q", rp.Q}, {"L", rp.L}, {"F", rp.F}} {
		mean := int64(0)
		if x.d.N > 0 {
			mean = x.d.Sum / int64(x.d.N)
		}
		fmt.Fprintf(w, "%-3s %10s %10s %10s %10s %10s %10s\n", x.n, msStr(mean), msStr(x.d.P50), msStr(x.d.P90), msStr(x.d.P99), msStr(x.d.Max), msStr(x.d.Min))
	}
	fmt.Fprintf(w, "release reason, actual (rows) by ideal (columns):\n%-8s", "")
	for _, n := range reasonNames {
		fmt.Fprintf(w, " %10s", n)
	}
	fmt.Fprintln(w)
	for a, n := range reasonNames {
		fmt.Fprintf(w, "%-8s", n)
		for i := range reasonNames {
			fmt.Fprintf(w, " %10d", rp.Reasons[a][i])
		}
		fmt.Fprintln(w)
	}
	attr := func(name string, v [nCat]int64, un int64) {
		var tot int64 = un
		for _, x := range v {
			tot += x
		}
		fmt.Fprintf(w, "L > 0 by loop phase, %s (ms, share):", name)
		for c := 1; c < nCat; c++ {
			fmt.Fprintf(w, " %s %s (%s)", catNames[c], msStr(v[c]), pctI(v[c], tot))
		}
		fmt.Fprintf(w, " unattributed %s (%s)\n", msStr(un), pctI(un, tot))
	}
	attr("all classified", rp.LAll, rp.LAllUnattr)
	attr("service-late", rp.LService, rp.LServiceUnattr)
	fmt.Fprint(w, "loop time (ms):")
	for c := 1; c < nCat; c++ {
		fmt.Fprintf(w, " %s %s", catNames[c], msStr(rp.PhaseTime[c]))
	}
	fmt.Fprintln(w, "  (past the read deadline: oversleep when the read returned on it, late-wake when it returned data, an error or a close)")
	avg := int64(0)
	if o.Calls > 0 {
		avg = o.CallNS / int64(o.Calls)
	}
	fmt.Fprintf(w, "send calls: %d, avg %s ms, max %s ms; partial %d, error %d, retried %d, abandoned %d\n",
		o.Calls, msStr(avg), msStr(o.CallMaxNS), o.Partials, o.Errors, o.Retries, o.Abandoned)
	n, eq := 0, 0
	for _, iv := range rp.Online {
		if iv.Comparable {
			n++
			if iv.Online == iv.Offline {
				eq++
			}
		}
	}
	switch {
	case len(rp.Online) == 0:
		fmt.Fprintln(w, "online/offline late: unavailable (fewer than two stats-line marks in the verified prefix; run with log-interval)")
	case n == 0:
		fmt.Fprintf(w, "online/offline late: unavailable (%d intervals, none comparable: %s)\n", len(rp.Online), rp.Online[0].Why)
	default:
		fmt.Fprintf(w, "online/offline late: %d of %d stats intervals comparable (one paced loop throughout), %d equal\n", n, len(rp.Online), eq)
		shown := 0
		for _, iv := range rp.Online {
			if iv.Comparable && iv.Online != iv.Offline && shown < 5 {
				fmt.Fprintf(w, "  mismatch over %s ms: online %d, offline %d\n", msStr(iv.To-iv.From), iv.Online, iv.Offline)
				shown++
			}
		}
	}
}

func pctI(a, b int64) string {
	if b == 0 {
		return "-"
	}
	return fmt.Sprintf("%.1f%%", 100*float64(a)/float64(b))
}
