package tracejoin

import tf "github.com/sharneng/fecfwd/internal/tracefmt"

// PeerMaxSpan is a time, wall µs at the receiver, in which its loss reports left out the loss runs
// that began in it and were over twice Max. Max 0: none, it reported all loss.
type PeerMaxSpan struct {
	From, To int64
	Max      int
}

// PeerMaxLog is what the receiver's reports left out over a capture. Until issue #93 an option set
// that for the whole process. Since then the receiver learns it from the peer's reports, so it can
// change, and is 0 until the first one.
type PeerMaxLog struct {
	Spans   []PeerMaxSpan // in order, neighbours differ; empty without a receiver's trace
	Learned bool
	Missed  bool // it changed at times that weren't recorded: in a trace gap, or a part not given
}

// One is the max that held for the whole capture; ok is false if it changed.
func (l PeerMaxLog) One() (max int, ok bool) {
	switch {
	case l.Missed || len(l.Spans) > 1:
		return 0, false
	case len(l.Spans) == 0:
		return 0, true
	}
	return l.Spans[0].Max, true
}

// Any says whether loss runs were left out at any time.
func (l PeerMaxLog) Any() bool {
	for _, s := range l.Spans {
		if s.Max > 0 {
			return true
		}
	}
	return l.Missed
}

// PeerMax is what the receiver's reports left out while it recorded.
func (r *Result) PeerMax() (l PeerMaxLog) {
	rx := r.Pair.RX
	if rx == nil {
		return
	}
	from, to := rx.Span()
	set := func(at int64, max int) {
		if n := len(l.Spans); n > 0 {
			last := &l.Spans[n-1]
			if last.Max == max {
				return
			}
			last.To = at
			if last.To <= last.From { // it never held
				l.Spans = l.Spans[:n-1]
				if n > 1 && l.Spans[n-2].Max == max {
					l.Spans[n-2].To = to
					return
				}
			}
		}
		l.Spans = append(l.Spans, PeerMaxSpan{From: at, To: to, Max: max})
	}
	h := &rx.Header
	if h.Learned == nil {
		set(from, h.PeerMax)
		return
	}
	l.Learned = true
	changes := h.Learned.Changes
	for _, f := range rx.Parts {
		if h := f.Header.Learned; h != nil {
			l.Missed = l.Missed || h.Changes != changes
			changes = h.Changes
			set(max(from, f.Header.BaseWallNS/1000), h.Max)
		}
		for i := range f.Records {
			if r := &f.Records[i]; r.Kind == tf.KEvent && r.Idx == tf.EvPeerMax {
				changes++
				l.Missed = l.Missed || r.B != changes
				changes = r.B
				set(wall(f, r.Time), int(r.A()))
			}
		}
	}
	return
}
