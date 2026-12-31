// Package tracejoin pairs and joins fecfwd trace files (issue #14): each packet one end sent is
// matched to what the other end received, and classified delivered, late, lost, send-failed or
// unknown (where either end wasn't demonstrably recording).
package tracejoin

import (
	"fmt"
	"math"
	"path/filepath"
	"sort"
	"strings"

	fm "github.com/sharneng/fecfwd/internal/fecmodel"
	tf "github.com/sharneng/fecfwd/internal/tracefmt"
)

// holdBlocks mirrors the decoder: a packet arriving after the receiver has seen a block this many
// newer is too late for its block's repair. ringSize mirrors the decoder's ring: a packet
// ringSize/2 or more blocks behind is stale (dropped), and one ringSize or more behind is a sender
// restart the decoder follows.
const (
	holdBlocks = 64
	ringSize   = 4096
)

// Set is one stream: all parts (files) of one tx or rx stream of one process (and session).
type Set struct {
	ID     string
	Header tf.Header // part 0's
	Parts  []*tf.File
}

// opened is when the set begins to record: with its first file, or for a later series, whose file is
// created before the reload, with its open event (ok false: never).
func (s *Set) opened() (at int64, ok bool) {
	f := s.Parts[0]
	if f.Header.Series == 0 || f.Header.Part != 0 {
		return f.Header.BaseWallNS / 1000, true
	}
	for _, f := range s.Parts {
		for i := range f.Records {
			if r := &f.Records[i]; r.Kind == tf.KEvent && r.Idx == tf.EvOpen {
				return wall(f, r.Time), true
			}
		}
	}
	return f.Header.BaseWallNS / 1000, false
}

// blocks is a TX set's part of its session's block numbers: from from, if first, and before to, if
// last. Another series has the others.
type blocks struct {
	from, to    uint32
	first, last bool
}

func (s *Set) blocks() (b blocks) {
	for _, f := range s.Parts {
		for i := range f.Records {
			switch r := &f.Records[i]; {
			case r.Kind != tf.KEvent:
			case r.Idx == tf.EvOpen && s.Header.Series > 0:
				b.from, b.first = r.A(), true
			case r.Idx == tf.EvReload:
				b.to, b.last = r.A(), true
			}
		}
	}
	return
}

func (b *blocks) has(seq uint32) bool {
	return !(b.first && int32(seq-b.from) < 0) && !(b.last && int32(seq-b.to) >= 0)
}

// StreamOf is the ID of set s without its series: what one direction of one session recorded.
func StreamOf(s *Set) string {
	h := s.Header
	h.Series = 0
	return h.StreamID()
}

// JoinSeries puts the series of each stream together as one set, for what doesn't depend on the
// settings that a reload changes.
func JoinSeries(sets []*Set) []*Set {
	by := map[string]*Set{}
	var out []*Set
	for _, s := range sets {
		id := StreamOf(s)
		if by[id] == nil {
			by[id] = &Set{ID: id}
			out = append(out, by[id])
		}
		by[id].Parts = append(by[id].Parts, s.Parts...)
	}
	for _, s := range out {
		sort.SliceStable(s.Parts, func(i, j int) bool {
			a, b := &s.Parts[i].Header, &s.Parts[j].Header
			return a.Series < b.Series || a.Series == b.Series && a.Part < b.Part
		})
		s.Header = s.Parts[0].Header
	}
	return out
}

func (s *Set) Kind() string { return s.Header.Stream }

// Span is the wall-clock interval the set covers, µs.
func (s *Set) Span() (from, to int64) {
	from, _ = s.opened()
	to = from
	for _, iv := range s.Coverage() {
		to = max(to, iv.To)
	}
	return
}

// Interval is [From, To) in wall-clock µs.
type Interval struct{ From, To int64 }

// Load reads files and groups them into sets.
func Load(paths []string) ([]*Set, error) {
	by := map[string]*Set{}
	for _, p := range paths {
		f, err := tf.ReadFile(p)
		if err != nil {
			return nil, err
		}
		id := f.Header.StreamID()
		s := by[id]
		if s == nil {
			s = &Set{ID: id}
			by[id] = s
		}
		s.Parts = append(s.Parts, f)
	}
	sets := make([]*Set, 0, len(by))
	for _, s := range by {
		sort.Slice(s.Parts, func(i, j int) bool { return s.Parts[i].Header.Part < s.Parts[j].Header.Part })
		s.Header = s.Parts[0].Header
		// Wire sizes are computed per part: parts of one stream must agree on them. And one
		// receiver sent all its reports with one max of the peer, or all by what it learned.
		for _, f := range s.Parts[1:] {
			if h := &f.Header; h.FixedWireOverhead != s.Header.FixedWireOverhead || h.Obfs != s.Header.Obfs {
				return nil, fmt.Errorf("%s: part %d has fixed_wire_overhead %d, obfs %v; part %d has %d, %v",
					f.Path, h.Part, h.FixedWireOverhead, h.Obfs, s.Header.Part, s.Header.FixedWireOverhead, s.Header.Obfs)
			}
			if h := &f.Header; h.PeerMax != s.Header.PeerMax {
				return nil, fmt.Errorf("%s: part %d has peer_max %d; part %d has %d", f.Path, h.Part, h.PeerMax, s.Header.Part, s.Header.PeerMax)
			}
			if h := &f.Header; (h.Learned == nil) != (s.Header.Learned == nil) {
				return nil, fmt.Errorf("%s: only one of parts %d and %d has learned_peer_max", f.Path, s.Header.Part, h.Part)
			}
		}
		// The replay runs one controller over all of a sender's parts.
		for _, f := range s.Parts[1:] {
			if h := &f.Header; h.Steer != s.Header.Steer {
				return nil, fmt.Errorf("%s: part %d has steer %v; part %d has %v", f.Path, h.Part, h.Steer, s.Header.Part, s.Header.Steer)
			}
		}
		sets = append(sets, s)
	}
	sort.Slice(sets, func(i, j int) bool { return sets[i].ID < sets[j].ID })
	return sets, nil
}

func wall(f *tf.File, t uint32) int64 { return f.Header.BaseWallNS/1000 + int64(t) }

// Coverage is when the set was demonstrably recording: each part from its base to its close or
// part-end event, or to the next part's base if the writer vouched for it there (PrevRecords) and
// this copy holds exactly that many whole records, or else (a crash, a failed write, a truncated copy) to its last record;
// minus the holes of gap and resume events (wherever they fall, also in earlier parts) and a
// suspension never resumed.
func (s *Set) Coverage() []Interval {
	var cov, holes []Interval
	for i, f := range s.Parts {
		from := f.Header.BaseWallNS / 1000
		to := from
		closed := false
		var suspAt int64 = -1
		base := f.Header.BaseWallNS / 1000
		for _, r := range f.Records {
			t := wall(f, r.Time)
			if hf, ht, ok := r.Hole(); ok {
				holes = append(holes, Interval{base + hf, base + ht})
			}
			if r.Kind == tf.KEvent {
				switch r.Idx {
				case tf.EvClose, tf.EvPartEnd:
					to, closed = max(to, t), true
				case tf.EvSuspend:
					suspAt = t
				case tf.EvResume:
					suspAt = -1
				}
			}
			if !closed {
				to = max(to, t)
			}
		}
		if !closed && i+1 < len(s.Parts) {
			if n := s.Parts[i+1].Header; n.Part == f.Header.Part+1 && n.PrevRecords > 0 &&
				!f.Partial && uint64(len(f.Records)) == n.PrevRecords {
				to = max(to, n.BaseWallNS/1000)
			}
		}
		if suspAt >= 0 {
			to = min(to, suspAt) // suspended to the end
		}
		cov = append(cov, Interval{from, to})
	}
	if at, ok := s.opened(); !ok {
		return nil
	} else if at > s.Parts[0].Header.BaseWallNS/1000 {
		holes = append(holes, Interval{math.MinInt64, at})
	}
	return subtract(merge(cov), merge(holes))
}

func merge(iv []Interval) []Interval {
	if len(iv) == 0 {
		return nil
	}
	sort.Slice(iv, func(i, j int) bool { return iv[i].From < iv[j].From })
	out := []Interval{iv[0]}
	for _, x := range iv[1:] {
		l := &out[len(out)-1]
		if x.From <= l.To {
			l.To = max(l.To, x.To)
		} else {
			out = append(out, x)
		}
	}
	return out
}

func subtract(a, b []Interval) []Interval {
	var out []Interval
	for _, x := range a {
		cur := []Interval{x}
		for _, h := range b {
			var next []Interval
			for _, c := range cur {
				if h.To <= c.From || h.From >= c.To {
					next = append(next, c)
					continue
				}
				if h.From > c.From {
					next = append(next, Interval{c.From, h.From})
				}
				if h.To < c.To {
					next = append(next, Interval{h.To, c.To})
				}
			}
			cur = next
		}
		out = append(out, cur...)
	}
	return out
}

// covers reports whether [from, to] lies within one interval of iv (sorted, disjoint).
func covers(iv []Interval, from, to int64) bool {
	i := sort.Search(len(iv), func(i int) bool { return iv[i].To >= to })
	return i < len(iv) && iv[i].From <= from
}

// ------------------------------------------------------------ pairing

// Pair is a TX set and the RX set of the other end that received it.
type Pair struct {
	TX, RX   *Set
	Coverage float64 // share of RX packet IDs found in TX
	Explicit bool
}

// Problem is a pairing that couldn't be made or verified.
type Problem struct {
	RX         *Set
	Candidates []string // TX set IDs that qualified (more than one), or were tried
	Reason     string
}

// MinCoverage is the share of RX IDs that must be found in the TX set to accept a pairing.
const MinCoverage = 0.99

type keySet []uint64 // sorted

func key(seq uint32, idx byte) uint64 { return uint64(seq)<<8 | uint64(idx) }

func txKeys(s *Set) keySet {
	var k keySet
	for _, f := range s.Parts {
		for _, r := range f.Records {
			if r.Kind == tf.KTxData || r.Kind == tf.KTxParity {
				k = append(k, key(r.Seq, r.Idx))
			}
		}
	}
	sort.Slice(k, func(i, j int) bool { return k[i] < k[j] })
	return k
}

func (k keySet) has(x uint64) bool {
	i := sort.Search(len(k), func(i int) bool { return k[i] >= x })
	return i < len(k) && k[i] == x
}

// coverage is the share of rx's packet records, within tx's span, whose ID is in tk.
func coverage(rx *Set, tx *Set, tk keySet) float64 {
	from, to := tx.Span()
	mine := tx.blocks()
	n, hit := 0, 0
	for _, f := range rx.Parts {
		for _, r := range f.Records {
			if r.Kind != tf.KRxData && r.Kind != tf.KRxParity {
				continue
			}
			if t := wall(f, r.Time); t < from || t > to+60e6 || !mine.has(r.Seq) {
				continue
			}
			n++
			if tk.has(key(r.Seq, r.Idx)) {
				hit++
			}
		}
	}
	if n == 0 {
		return 0
	}
	return float64(hit) / float64(n)
}

func overlap(a, b *Set) bool {
	af, at := a.Span()
	bf, bt := b.Span()
	return af <= bt+60e6 && bf <= at+60e6
}

// find returns the set whose ID equals or uniquely contains s.
func find(sets []*Set, s string) (*Set, error) {
	var hit []*Set
	for _, x := range sets {
		if x.ID == s || filepath.Base(x.Parts[0].Path) == s {
			return x, nil
		}
		if strings.Contains(x.ID, s) {
			hit = append(hit, x)
		}
	}
	if len(hit) != 1 {
		return nil, fmt.Errorf("%q matches %d sets", s, len(hit))
	}
	return hit[0], nil
}

// MakePairs pairs every RX set with the TX set that sent to it. explicit holds "TX=RX" set IDs
// (or unique substrings) from the operator; the rest are paired automatically: same leg and
// direction, the other role, overlapping time. Every pair, explicit or not, must pass
// verification (MinCoverage); anything else is a Problem, never resolved silently.
func MakePairs(sets []*Set, explicit []string) ([]Pair, []Problem, error) {
	keys := map[*Set]keySet{}
	tk := func(s *Set) keySet {
		if k, ok := keys[s]; ok {
			return k
		}
		k := txKeys(s)
		keys[s] = k
		return k
	}
	var pairs []Pair
	var probs []Problem
	done := map[*Set]bool{}
	for _, e := range explicit {
		a, b, ok := strings.Cut(e, "=")
		if !ok {
			return nil, nil, fmt.Errorf("-pair %q: want TX=RX", e)
		}
		tx, err := find(sets, a)
		if err != nil {
			return nil, nil, fmt.Errorf("-pair %q: %v", e, err)
		}
		rx, err := find(sets, b)
		if err != nil {
			return nil, nil, fmt.Errorf("-pair %q: %v", e, err)
		}
		if tx.Kind() != "tx" || rx.Kind() != "rx" {
			return nil, nil, fmt.Errorf("-pair %q: want a tx set = an rx set", e)
		}
		done[rx] = true
		c := coverage(rx, tx, tk(tx))
		if c < MinCoverage {
			probs = append(probs, Problem{RX: rx, Candidates: []string{tx.ID},
				Reason: fmt.Sprintf("explicit pair fails verification: %.2f%% of RX IDs found in TX (need %.0f%%)", 100*c, 100*MinCoverage)})
			continue
		}
		pairs = append(pairs, Pair{TX: tx, RX: rx, Coverage: c, Explicit: true})
	}
	for _, rx := range sets {
		if rx.Kind() != "rx" || done[rx] {
			continue
		}
		var tried, ok []string
		var best []Pair
		for _, tx := range sets {
			h, rh := tx.Header, rx.Header
			if tx.Kind() != "tx" || h.Leg != rh.Leg || h.Dir != rh.Dir || h.Role == rh.Role || !overlap(tx, rx) {
				continue
			}
			tried = append(tried, tx.ID)
			if c := coverage(rx, tx, tk(tx)); c >= MinCoverage {
				ok = append(ok, tx.ID)
				best = append(best, Pair{TX: tx, RX: rx, Coverage: c})
			}
		}
		one := true // one stream sent it, if in several series
		for _, p := range best {
			one = one && StreamOf(p.TX) == StreamOf(best[0].TX)
		}
		switch {
		case len(ok) > 0 && one:
			pairs = append(pairs, best...)
		case len(ok) == 0:
			r := "no TX set of the same leg and direction overlaps it"
			if len(tried) > 0 {
				r = fmt.Sprintf("no candidate reaches %.0f%% ID coverage", 100*MinCoverage)
			}
			probs = append(probs, Problem{RX: rx, Candidates: tried, Reason: r})
		default:
			probs = append(probs, Problem{RX: rx, Candidates: ok, Reason: "ambiguous: more than one TX set verifies; give -pair"})
		}
	}
	return pairs, probs, nil
}

// ------------------------------------------------------------ join

// Outcome of a TX packet.
type Outcome byte

const (
	Delivered Outcome = iota
	Late              // arrived after its block could still be repaired (or the decoder called it stale); see Stale
	Lost
	SendFailed
	Unknown // either end not demonstrably recording around it
)

func (o Outcome) String() string {
	return [...]string{"delivered", "late", "lost", "send-failed", "unknown"}[o]
}

// Packet is one TX packet's joined result.
type Packet struct {
	Seq     uint32
	Idx     byte
	Parity  bool
	Len     uint16 // inner length
	Wire    uint16 // bytes on the wire: UDP payload (with obfs: salt, padding, length byte) + IPv4 and UDP headers
	TX      int64  // wall µs at the sender
	RX      int64  // wall µs at the receiver, first arrival (0: none)
	Outcome Outcome
	// Stale: the decoder dropped it as too old (RxStale), so a late data packet was not forwarded.
	// A late packet that isn't stale was forwarded if it is data, but too late to help repair.
	Stale bool
	// FEC, data packets of blocks judged (complete TX records, none unknown): Judged; Unrecovered if it
	// didn't arrive in time and its block got fewer than k packets in time.
	Judged, Unrecovered bool
}

// DataDelivered says whether p is a data packet the receiver forwarded: in time for its block, or
// late but accepted by the decoder. Arrival, delivery and use for repair are separate facts: a late
// data packet is delivered but doesn't count toward its block's repair.
func (p *Packet) DataDelivered() bool {
	return !p.Parity && (p.Outcome == Delivered || p.Outcome == Late && !p.Stale)
}

// Result of joining one pair.
type Result struct {
	Pair     Pair
	Grace    int64    // µs
	Packets  []Packet // in send order
	Count    [5]int   // by Outcome
	Data     [5]int   // data packets only, by Outcome
	LateData int      // late data packets the decoder still forwarded (not stale)
	Dups     int      // extra arrivals of matched packets
	Unmatch  int      // RX packet records with no TX record (e.g. sent in a TX gap)
	Bad      int      // RX records the decoder rejected, or unwrap failed
	MinDelay int64    // µs, min over matched (clock offset + path delay)
	DriftPPM float64  // slope of the delay floor
	// Blocks judged (every packet sent has a TX record, block size known, none unknown) and
	// data lost after FEC in them.
	Blocks, BlocksLost, DataJudged, DataUnrecovered int
	Runs                                            map[int]int // loss run length -> count
	MaxRun                                          int
	Reports, ReportsRx, Adapts                      int
	TXGaps, RXGaps                                  int
	// The sender's side of adaptive FEC, for replays: the loss reports it received, in order,
	// and when each block closed (µs, by sequence).
	ReportLog []ReportRx
	Closes    map[uint32]int64
	// The controller's recorded decisions, for checking a replay of it (issue #33): its m changes
	// (KAdapt) and every block close with its k, m and short-target bound, in record order.
	AdaptLog []AdaptRx
	CloseLog []BlockClose
}

// IPUDP is the IPv4 and UDP header bytes a datagram adds on the wire.
const IPUDP = 28

// AdaptRx is a recorded change of the controller's m: when (µs), from Old to New.
type AdaptRx struct {
	At       int64
	Old, New byte
}

// BlockClose is a recorded block close: when (µs), the block's sequence, its data packets K,
// parity M and the short-target bound in force (0: none).
type BlockClose struct {
	At          int64
	Seq         uint32
	K, M, Bound byte
}

// ClassRx is one received class report, and the sender's mix it was read by.
type ClassRx struct {
	At  int64
	R   fm.ClassReport
	Mix fm.Mix
}

// ReportRx is a loss report as the sender received it: when (µs), and its counters (shards
// expected, lost net of late arrivals, data unrecovered; cumulative, mod 2^16). They leave out
// long loss runs (Result.PeerMax), so they are what the controller
// saw, not the line's loss. The packets give that.
type ReportRx struct {
	At      int64
	E, L, U uint16
	Classes []ClassRx // class reports received since the last one, which it acts on (issue #82)
	Share   uint16    // with steering: the data share it was judged at, in 1/65535 (0: unknown)
}

// LossRate is lost / (delivered + late + lost): the line's loss on judged packets.
func (r *Result) LossRate() float64 {
	n := r.Count[Delivered] + r.Count[Late] + r.Count[Lost]
	if n == 0 {
		return 0
	}
	return float64(r.Count[Lost]) / float64(n)
}

// Unrecovered is data lost after FEC, as a share of judged data.
func (r *Result) Unrecovered() float64 {
	if r.DataJudged == 0 {
		return 0
	}
	return float64(r.DataUnrecovered) / float64(r.DataJudged)
}

type rxPkt struct {
	key   uint64
	t     int64
	late  bool // too late for its block's repair
	stale bool // the decoder dropped it (RxStale)
	ok    bool
}

// Join classifies every packet of p.TX. grace is how long (µs) after a packet's expected arrival
// the RX end must still have been recording for its absence to count as lost.
func Join(p Pair, grace int64) *Result {
	res := &Result{Pair: p, Grace: grace, Runs: map[int]int{}, Closes: map[uint32]int64{}}
	// TX packets, block sizes
	type bk struct{ k, m int }
	blocks := map[uint32]bk{}
	var cr tf.ClassReader
	var classes []ClassRx
	fixedK0 := strings.HasSuffix(p.TX.Header.FEC, ":0") && strings.Count(p.TX.Header.FEC, ":") == 1
	for _, f := range p.TX.Parts {
		for _, r := range f.Records {
			switch r.Kind {
			case tf.KTxData, tf.KTxParity:
				pk := Packet{Seq: r.Seq, Idx: r.Idx, Parity: r.Kind == tf.KTxParity, Len: r.Len,
					Wire: uint16(p.TX.Header.WireLen(&r) + IPUDP), TX: wall(f, r.Time)}
				if r.Outcome == tf.OutFailed {
					pk.Outcome = SendFailed
				}
				res.Packets = append(res.Packets, pk)
			case tf.KBlockClose:
				blocks[r.Seq] = bk{int(r.Idx), int(r.H0)}
				res.Closes[r.Seq] = wall(f, r.Time)
				res.CloseLog = append(res.CloseLog, BlockClose{At: wall(f, r.Time), Seq: r.Seq, K: r.Idx, M: r.H0, Bound: r.H1})
			case tf.KReportRx:
				res.ReportsRx++
				b := r.Report()
				res.ReportLog = append(res.ReportLog, ReportRx{At: wall(f, r.Time),
					E: uint16(b[0])<<8 | uint16(b[1]), L: uint16(b[2])<<8 | uint16(b[3]), U: uint16(b[4])<<8 | uint16(b[5]), Share: r.Len, Classes: classes})
				classes = nil
			case tf.KClassRx:
				if cr.Add(&r) {
					classes = append(classes, ClassRx{At: wall(f, r.Time), R: fm.ClassReport{K: cr.K, Gen: cr.Gen, Seq: cr.Seq, C: cr.C}, Mix: fm.Mix{Full: cr.Mix[0], Short: cr.Mix[1], NoPar: cr.Mix[2], Up: uint8(cr.Mix[3] >> 8), Down: uint8(cr.Mix[3])}})
				}
			case tf.KAdapt:
				res.Adapts++
				res.AdaptLog = append(res.AdaptLog, AdaptRx{At: wall(f, r.Time), Old: r.H0, New: r.H1})
			case tf.KEvent:
				if _, _, ok := r.Hole(); ok {
					res.TXGaps++
				}
			}
		}
	}
	sort.SliceStable(res.Packets, func(i, j int) bool { return res.Packets[i].TX < res.Packets[j].TX })

	// RX packets, in arrival order, with lateness as the decoder would judge it.
	var rx []rxPkt
	mine := p.TX.blocks()
	var top uint32
	started := false
	for _, f := range p.RX.Parts {
		for _, r := range f.Records {
			switch r.Kind {
			case tf.KRxData, tf.KRxParity:
				if r.Code == tf.RxBad {
					res.Bad++
					continue
				}
				stale := r.Code == tf.RxStale
				late := stale
				if !started {
					top, started = r.Seq, true
				} else if d := int32(r.Seq - top); d > 0 {
					top = r.Seq // newer, or a sender restart far ahead: the decoder follows both
				} else if d <= -ringSize {
					top = r.Seq // a sender restart far behind: the decoder follows it
				} else if d <= -holdBlocks {
					late = true
				}
				if !mine.has(r.Seq) {
					continue
				}
				rx = append(rx, rxPkt{key: key(r.Seq, r.Idx), t: wall(f, r.Time), late: late, stale: stale, ok: true})
			case tf.KRxOther:
				res.Bad++
			case tf.KReportTx:
				res.Reports++
			case tf.KEvent:
				if _, _, ok := r.Hole(); ok {
					res.RXGaps++
				}
			}
		}
	}
	// First arrival per ID.
	sort.SliceStable(rx, func(i, j int) bool {
		if rx[i].key != rx[j].key {
			return rx[i].key < rx[j].key
		}
		return rx[i].t < rx[j].t
	})
	first := rx[:0]
	for i, x := range rx {
		if i > 0 && x.key == rx[i-1].key {
			res.Dups++
			continue
		}
		first = append(first, x)
	}
	rx = first

	// Match.
	idx := make([]int, len(res.Packets))
	for i := range idx {
		idx[i] = i
	}
	sort.Slice(idx, func(a, b int) bool {
		pa, pb := &res.Packets[idx[a]], &res.Packets[idx[b]]
		return key(pa.Seq, pa.Idx) < key(pb.Seq, pb.Idx)
	})
	late := make([]bool, len(res.Packets))
	stale := make([]bool, len(res.Packets))
	j := 0
	matched := 0
	for _, i := range idx {
		pk := &res.Packets[i]
		k := key(pk.Seq, pk.Idx)
		for j < len(rx) && rx[j].key < k {
			res.Unmatch++
			j++
		}
		if j < len(rx) && rx[j].key == k {
			pk.RX = rx[j].t
			late[i] = rx[j].late
			stale[i] = rx[j].stale
			matched++
			j++
		}
	}
	res.Unmatch += len(rx) - j

	// Clock: the delay floor (offset + path delay), and its drift over the trace.
	res.MinDelay, res.DriftPPM = delayFloor(res.Packets)
	txCov, rxCov := p.TX.Coverage(), p.RX.Coverage()
	for i := range res.Packets {
		pk := &res.Packets[i]
		switch {
		case pk.RX != 0 && late[i]:
			pk.Outcome = Late
			pk.Stale = stale[i]
			if !pk.Parity && !pk.Stale {
				res.LateData++
			}
		case pk.RX != 0:
			pk.Outcome = Delivered
		case pk.Outcome == SendFailed:
		default:
			at := pk.TX + res.MinDelay + int64(res.DriftPPM*float64(pk.TX-res.Packets[0].TX)/1e6)
			if covers(txCov, pk.TX, pk.TX) && covers(rxCov, at, at+grace) {
				pk.Outcome = Lost
			} else {
				pk.Outcome = Unknown
			}
		}
		res.Count[pk.Outcome]++
		if !pk.Parity {
			res.Data[pk.Outcome]++
		}
	}

	// Loss runs, in send order; unknown and send-failed packets end a run.
	run := 0
	for i := range res.Packets {
		if res.Packets[i].Outcome == Lost {
			run++
			continue
		}
		if run > 0 {
			res.Runs[run]++
			res.MaxRun = max(res.MaxRun, run)
		}
		run = 0
	}
	if run > 0 {
		res.Runs[run]++
		res.MaxRun = max(res.MaxRun, run)
	}

	// FEC: a block is judged only if every packet it was sent as has a TX record (k and m from its
	// block-close, or one data packet under fixed k:0; without either, its size is unknown) and
	// none is unknown. It's repaired if at least k of its packets arrived in time; if not, its data
	// that the receiver forwarded anyway (in time, or late) isn't unrecovered.
	type agg struct {
		data, par, got, dataGot, unknown int
		idx                              [4]uint64 // indices seen
		distinct                         int
	}
	has := func(a *agg, i int) bool { return a.idx[i>>6]&(1<<(i&63)) != 0 }
	per := map[uint32]*agg{}
	for i := range res.Packets {
		pk := &res.Packets[i]
		a := per[pk.Seq]
		if a == nil {
			a = &agg{}
			per[pk.Seq] = a
		}
		if i := int(pk.Idx); !has(a, i) {
			a.idx[i>>6] |= 1 << (i & 63)
			a.distinct++
		}
		if pk.Parity {
			a.par++
		} else {
			a.data++
		}
		switch pk.Outcome {
		case Delivered:
			a.got++
		case Unknown:
			a.unknown++
		}
		if pk.DataDelivered() {
			a.dataGot++
		}
	}
	complete := func(seq uint32, a *agg) (k int, ok bool) {
		if a.unknown > 0 {
			return 0, false
		}
		if b, found := blocks[seq]; found {
			n := b.k + b.m
			if a.data != b.k || a.par != b.m || a.distinct != n {
				return 0, false
			}
			for i := 0; i < n; i++ {
				if i > 255 || !has(a, i) {
					return 0, false
				}
			}
			return b.k, true
		}
		if fixedK0 && a.data == 1 && a.par == 0 && has(a, 0) {
			return 1, true
		}
		return 0, false
	}
	judged := map[uint32]bool{}
	lostBlk := map[uint32]bool{}
	for seq, a := range per {
		k, ok := complete(seq, a)
		if !ok {
			continue
		}
		judged[seq] = true
		res.Blocks++
		res.DataJudged += a.data
		if a.got < k && a.dataGot < a.data {
			res.BlocksLost++
			res.DataUnrecovered += a.data - a.dataGot
			lostBlk[seq] = true
		}
	}
	for i := range res.Packets {
		pk := &res.Packets[i]
		if pk.Parity || !judged[pk.Seq] {
			continue
		}
		pk.Judged = true
		pk.Unrecovered = lostBlk[pk.Seq] && !pk.DataDelivered()
	}
	return res
}

// delayFloor fits the minimum delay per 10-minute window with a line: its value at the first
// packet (µs) and its slope (ppm). One window: the minimum, no drift.
func delayFloor(pk []Packet) (int64, float64) {
	const win = 600e6
	type w struct {
		t, d int64
	}
	var ws []w
	var cur *w
	var t0 int64
	for i := range pk {
		if pk[i].RX == 0 {
			continue
		}
		if cur == nil {
			t0 = pk[i].TX
		}
		d := pk[i].RX - pk[i].TX
		slot := (pk[i].TX - t0) / win
		if cur == nil || (cur.t-t0)/win != slot {
			ws = append(ws, w{pk[i].TX, d})
			cur = &ws[len(ws)-1]
		} else if d < cur.d {
			cur.t, cur.d = pk[i].TX, d
		}
	}
	if len(ws) == 0 {
		return 0, 0
	}
	if len(ws) < 3 {
		m := ws[0].d
		for _, x := range ws {
			m = min(m, x.d)
		}
		return m, 0
	}
	// Least squares on the window minima, then shift down so the line is a floor.
	var sx, sy, sxx, sxy float64
	ref := pk[0].TX
	for _, x := range ws {
		fx, fy := float64(x.t-ref), float64(x.d)
		sx, sy, sxx, sxy = sx+fx, sy+fy, sxx+fx*fx, sxy+fx*fy
	}
	n := float64(len(ws))
	b := (n*sxy - sx*sy) / (n*sxx - sx*sx)
	if math.IsNaN(b) || math.IsInf(b, 0) {
		b = 0
	}
	a := (sy - b*sx) / n
	lo := math.Inf(1)
	for _, x := range ws {
		lo = math.Min(lo, float64(x.d)-(a+b*float64(x.t-ref)))
	}
	return int64(a + lo), b * 1e6
}

// DelayVariation returns delivered packets' delay above the floor, µs, sorted.
func (r *Result) DelayVariation() []int64 {
	var v []int64
	ref := int64(0)
	if len(r.Packets) > 0 {
		ref = r.Packets[0].TX
	}
	for i := range r.Packets {
		pk := &r.Packets[i]
		if pk.RX == 0 {
			continue
		}
		floor := r.MinDelay + int64(r.DriftPPM*float64(pk.TX-ref)/1e6)
		v = append(v, max(pk.RX-pk.TX-floor, 0))
	}
	sort.Slice(v, func(i, j int) bool { return v[i] < v[j] })
	return v
}

// Window is one time window's figures (stats).
type Window struct {
	From                    int64
	Count, Data             [5]int
	DataJudged, DataUnrecov int
	MaxRun                  int
}

// Windows splits the result into windows of w µs (send time), from the first packet's. Only
// windows with packets are returned, so a long gap between packets (or timestamps far apart in
// a malformed trace) costs nothing; MaxRun still follows a run of losses across windows. It is
// an error if w < 1 or a window's number or start is out of the int64 range.
func (r *Result) Windows(w int64) ([]Window, error) {
	if w < 1 {
		return nil, fmt.Errorf("window %d µs, want at least 1", w)
	}
	if len(r.Packets) == 0 {
		return nil, nil
	}
	t0 := r.Packets[0].TX
	var out []Window
	at := map[int64]int{} // window number → index in out
	get := func(t int64) (int, error) {
		n, ok := relIndex(t, t0, w) // floor, for packets out of order
		if !ok {
			return 0, fmt.Errorf("packet at %d µs is out of range of windows from %d µs", t, t0)
		}
		i, ok := at[n]
		if !ok {
			from, ok := windowStart(t, t0, w)
			if !ok {
				return 0, fmt.Errorf("window of the packet at %d µs starts out of range", t)
			}
			i = len(out)
			at[n] = i
			out = append(out, Window{From: from})
		}
		return i, nil
	}
	// Indexes, not pointers: out grows. (A run's window is where it starts.)
	run, runW := 0, 0
	for i := range r.Packets {
		pk := &r.Packets[i]
		xi, err := get(pk.TX)
		if err != nil {
			return nil, err
		}
		x := &out[xi]
		x.Count[pk.Outcome]++
		if !pk.Parity {
			x.Data[pk.Outcome]++
		}
		if pk.Judged {
			x.DataJudged++
			if pk.Unrecovered {
				x.DataUnrecov++
			}
		}
		if pk.Outcome == Lost {
			if run == 0 {
				runW = xi
			}
			run++
			out[runW].MaxRun = max(out[runW].MaxRun, run)
		} else {
			run = 0
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].From < out[j].From })
	return out, nil
}
