package tracejoin

import (
	"slices"
	"testing"

	tf "github.com/sharneng/fecfwd/internal/tracefmt"
)

// What the reports left out, from the headers and events of a receiver's trace (issue #93).
func TestPeerMaxLog(t *testing.T) {
	type ev struct{ at, max, n uint32 }
	type part struct {
		base int64 // µs
		old  int
		l    *tf.LearnedMax
		evs  []ev
	}
	learned := func(max int, n uint32) *tf.LearnedMax { return &tf.LearnedMax{Max: max, Changes: n} }
	mk := func(ps []part) *Result {
		s := &Set{}
		for i, p := range ps {
			f := &tf.File{Header: tf.Header{Stream: "rx", Part: i, BaseWallNS: p.base * 1000, PeerMax: p.old, Learned: p.l}}
			f.Records = append(f.Records, tf.Record{Kind: tf.KRxData})
			for _, e := range p.evs {
				r := tf.Record{Kind: tf.KEvent, Idx: tf.EvPeerMax, Time: e.at, B: e.n, Seq: e.max}
				f.Records = append(f.Records, r)
			}
			f.Records = append(f.Records, tf.Record{Kind: tf.KRxData, Time: 1000})
			s.Parts = append(s.Parts, f)
		}
		s.Header = s.Parts[0].Header
		return &Result{Pair: Pair{RX: s}}
	}
	for _, x := range []struct {
		what   string
		parts  []part
		spans  [][2]int64 // from, max
		missed bool
		one    int // -1: none held throughout
	}{
		{"old, off", []part{{base: 5000}}, [][2]int64{{5000, 0}}, false, 0},
		{"old, the peer's max 25", []part{{base: 5000, old: 25}, {base: 7000, old: 25}}, [][2]int64{{5000, 25}}, false, 25},
		{"never known", []part{{base: 5000, l: learned(0, 0)}}, [][2]int64{{5000, 0}}, false, 0},
		{"known throughout, over a new file", []part{{base: 5000, l: learned(25, 1)}, {base: 7000, l: learned(25, 1)}}, [][2]int64{{5000, 25}}, false, 25},
		{"learned at once", []part{{base: 5000, l: learned(0, 0), evs: []ev{{0, 25, 1}}}}, [][2]int64{{5000, 25}}, false, 25},
		{"changes, expires", []part{{base: 5000, l: learned(0, 0), evs: []ev{{10, 25, 1}, {500, 10, 2}, {900, 0, 3}}}},
			[][2]int64{{5000, 0}, {5010, 25}, {5500, 10}, {5900, 0}}, false, -1},
		{"in the second file", []part{{base: 5000, l: learned(25, 1)}, {base: 7000, l: learned(25, 1), evs: []ev{{5, 0, 2}}}},
			[][2]int64{{5000, 25}, {7005, 0}}, false, -1},
		{"away and back in a gap", []part{{base: 5000, l: learned(25, 1), evs: []ev{{50, 25, 3}}}}, [][2]int64{{5000, 25}}, true, -1},
		{"away and back in a part not given", []part{{base: 5000, l: learned(25, 1)}, {base: 9000, l: learned(25, 3)}}, [][2]int64{{5000, 25}}, true, -1},
	} {
		l := mk(x.parts).PeerMax()
		var got [][2]int64
		for i, s := range l.Spans {
			got = append(got, [2]int64{s.From, int64(s.Max)})
			if s.To <= s.From || i > 0 && l.Spans[i-1].To != s.From {
				t.Errorf("%s: spans %+v", x.what, l.Spans)
			}
		}
		one, ok := l.One()
		if !ok {
			one = -1
		}
		if !slices.Equal(got, x.spans) || l.Missed != x.missed || one != x.one || l.Learned != (x.parts[0].l != nil) {
			t.Errorf("%s: %+v, one %d; want %v, missed %v, one %d", x.what, l, one, x.spans, x.missed, x.one)
		}
		if l.Any() != (x.one != 0) {
			t.Errorf("%s: any %v", x.what, l.Any())
		}
	}
	if l := (&Result{}).PeerMax(); l.Any() || len(l.Spans) != 0 {
		t.Errorf("no receiver's trace: %+v", l)
	}
}
