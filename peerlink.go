package main

// What this end's loss reports need to know of the peer (issue #93): k, its data packets per full
// block, for the class report (classes.go), and max, its largest parity, for the long loss runs
// that the reports leave out (longrun.go). Both come from the peer's own tReportT (reportmeta.go),
// by the same rules as the status file's peer_* fields, but one per session.
//
// They are unknown until the first valid report, after the peer restarts, while a report of an
// unfamiliar generation awaits its confirmation, and once the last report is older than peerFor.
// Then the reports have all loss, and no class report goes with them.

import (
	"fmt"
	"time"

	tf "github.com/sharneng/fecfwd/internal/tracefmt"
)

// peerFor is how long a report's k and max hold. The peer sends one every reportEvery while it
// receives, so it isn't receiving, or its reports don't get here.
const peerFor = 10 * time.Second

type peerLink struct {
	gate   metaGate
	k, max int   // k 0: unknown
	at     int64 // when the last accepted report came (monoAt)

	tr  *stream // the trace of what this end receives (nil: off), and its time now
	trT int64
}

func (p *peerLink) fresh(now time.Time) bool { return p.k > 0 && monoAt(now)-p.at <= int64(peerFor) }

// tick is called with the time (tnow: on the trace clock) before packets are decoded, and before
// a report is built: values that are too old aren't used for either.
func (d *decoder) tick(now time.Time, tnow int64) {
	d.peer.trT = tnow
	if d.peer.k > 0 && !d.peer.fresh(now) {
		d.setPeer(0, 0)
	}
}

// peerReport takes a report from the peer, received at now. tReport says nothing about it.
func (d *decoder) peerReport(b []byte, n int, now time.Time) {
	if n != reportTLen || b[0] != tReportT {
		return
	}
	m, p := readMeta(b), &d.peer
	switch p.gate.accept(&m, monoAt(now)) {
	case metaAccepted:
		if p.gate.cand == 0 {
			p.at = monoAt(now)
			d.setPeer(m.k, m.max)
		}
	case metaPending:
		d.setPeer(0, 0)
	}
}

// followPeer (TUN) sets the transport's remote instance, whose reports count from now on.
func (d *decoder) followPeer(instance uint64) {
	if d.peer.gate.follow(instance) {
		d.setPeer(0, 0)
	}
}

// setPeer has the accounting go by k and max from the next block on; k 0: unknown.
func (d *decoder) setPeer(k, max int) {
	p := &d.peer
	if p.k == k && p.max == max {
		return
	}
	p.k, p.max = k, max
	d.cls.setK(k)
	if conf.keepLongRuns {
		max = 0
	}
	d.rep.limit = 2 * max
	p.tr.peerMax(max, p.trT)
}

// peerCount is what is known of the peers of the live sessions, for the stats line.
type peerCount struct{ n, k, max int } // n: with known k and max; k and max -1: they differ

func (p *peerLink) count(now time.Time) peerCount {
	if !p.fresh(now) {
		return peerCount{}
	}
	return peerCount{1, p.k, p.max}
}

func (a *peerCount) add(b peerCount) {
	switch {
	case b.n == 0:
	case a.n == 0:
		*a = b
	default:
		a.n += b.n
		if a.k != b.k {
			a.k = -1
		}
		if a.max != b.max {
			a.max = -1
		}
	}
}

func (a peerCount) String() string {
	num := func(v int) string {
		if v < 0 {
			return "mixed"
		}
		return fmt.Sprint(v)
	}
	if a.n == 0 {
		return " | peers known 0"
	}
	return fmt.Sprintf(" | peers known %d k %s max %s", a.n, num(a.k), num(a.max))
}

// peerMaxRecord is the event of a new limit: long loss runs that begin from here on are left out of
// the reports sent if they are longer than twice max (0: none is). changes counts these events.
func peerMaxRecord(max int, changes uint32) tf.Record {
	return tf.Record{Kind: tf.KEvent, Idx: tf.EvPeerMax, Seq: uint32(max), B: changes}
}
