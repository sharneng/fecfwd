package main

import (
	"flag"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"strconv"
	"sync"
	"sync/atomic"
	"time"
)

// -status FILE (issue #30): a status line for the hub's shaper controller, rewritten every
// statusEvery. Written to a temp file in FILE's directory and renamed over FILE, so a reader
// sees a whole line or the previous one. The writer only reads atomics and briefly holds the
// wire totals' lock, never across I/O, so a slow reader or a slow disk can't hold up packet
// handling.
var fStatus = flag.String("status", "", "every 100 ms, write counters as one key=value line to this file (temp file + rename; empty: off)")

// -status-optional (issue #62): a failed first write is logged, not fatal, so telemetry can never
// stop a working tunnel; the writer keeps retrying every statusEvery.
var fStatusOptional = flag.Bool("status-optional", false, "with -status: if the first write fails, log it and keep forwarding (and retrying) instead of exiting")

const statusEvery = 100 * time.Millisecond

// Status counters, process-wide and cumulative: every session's encode loop adds to them, so
// they stay monotonic when sessions are reaped.
var stc struct {
	dataPkts, dataBytes atomic.Uint64 // read from local WireGuard and encoded
	parityPkts, mSum    atomic.Uint64 // parity packets; Σ over data packets of their block's m
	wire                wireCtr
}

// wireCtr holds the wire totals, which a sender adds and the status writer reads together, under
// one lock: a reader that saw eps without the batch's wire bytes could get Δeps > Δwire between
// two lines (issue #40).
type wireCtr struct {
	mu                  sync.Mutex
	pkts, bytes, epsByt uint64
}

// add commits one batch: pkts FEC packets of bytes wire bytes, eps of them -shorteps parity.
func (c *wireCtr) add(pkts, bytes, eps uint64) {
	c.mu.Lock()
	c.pkts += pkts
	c.bytes += bytes
	c.epsByt += eps
	c.mu.Unlock()
}

func (c *wireCtr) load() (pkts, bytes, eps uint64) {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.pkts, c.bytes, c.epsByt
}

// parProf is the FEC profile (-f), for par_k, par_max and par_target's defaults (issue #42):
// k data packets per full block, and max parity (adaptive) or m (fixed).
var parProf struct {
	k, max   int
	adaptive bool
}

// Live encode loops, for the gauges: one per session on a server, one on a client.
var senders struct {
	sync.Mutex
	set map[*sender]struct{}
}

func register(s *sender) {
	senders.Lock()
	if senders.set == nil {
		senders.set = map[*sender]struct{}{}
	}
	senders.set[s] = struct{}{}
	if s.pc != nil {
		paced.loops.Add(1)
		paced.gen.Add(1)
	}
	senders.Unlock()
}

func unregister(s *sender) {
	senders.Lock()
	if _, ok := senders.set[s]; ok && s.pc != nil {
		paced.loops.Add(^uint64(0))
		paced.gen.Add(1)
	}
	delete(senders.set, s)
	senders.Unlock()
}

// status is what one line holds.
type status struct {
	start, seq, time                         int64
	dataPkts, dataBytes, wirePkts, wireBytes uint64
	epsWireBytes                             uint64 // of wireBytes, -shorteps parity (issue #40)
	parityPkts, mSum, escapes, excessBytes   uint64
	sessions                                 int
	queueBytes                               int64
	queueAge                                 int64 // ns; 0: every queue empty
	// par_target (issue #42): parity shards per full block of parK at sample time, the highest
	// adapt.target across live encode loops (adaptive; parMax with none), or the fixed m.
	parTarget, parK, parMax int
	// -pace-obs (issue #44): cumulative pacer counters, all paced loops.
	obs                             bool
	obsCredit, obsAge, obsSize      uint64 // released packets by reason
	obsLate, obsBacklog, obsClipped uint64 // late packets (wait > -pace-delay); backlog ns; clipped credit bytes
	// peer_* (issue #62): the peer's last accepted target report; nil: none shown.
	peer *peerMeta
}

// snapshot reads the counters and gauges. now is the monotonic clock (monoNow) for the queue age.
func snapshot(now int64) status { return snapshotAt(now, time.Now()) }

// snapshotAt is snapshot with the wall clock at which every session's parity target is taken.
func snapshotAt(now int64, wall time.Time) status {
	st := status{
		dataPkts: stc.dataPkts.Load(), dataBytes: stc.dataBytes.Load(),
		parityPkts: stc.parityPkts.Load(), mSum: stc.mSum.Load(),
		escapes: sctr.escapes.Load(), excessBytes: sctr.excessBytes.Load(),
	}
	st.wirePkts, st.wireBytes, st.epsWireBytes = stc.wire.load()
	if *fPaceObs && paceCfg != nil {
		st.obs = true
		st.obsCredit, st.obsAge, st.obsSize = octr.funded.Load(), octr.age.Load(), octr.size.Load()
		st.obsLate, st.obsBacklog, st.obsClipped = sctr.late.Load(), octr.backlogNS.Load(), octr.clipped.Load()
	}
	st.parK, st.parMax = parProf.k, parProf.max
	st.peer = peerT.shown.Load()
	senders.Lock()
	st.sessions = len(senders.set)
	st.parTarget = parTargetLocked(wall)
	for s := range senders.set {
		b, at, any := s.queue()
		st.queueBytes += b
		if any {
			st.queueAge = max(st.queueAge, now-at)
		}
	}
	senders.Unlock()
	return st
}

func (s *status) line() []byte {
	b := make([]byte, 0, 400)
	kv := func(k string, v int64) {
		if len(b) > 0 {
			b = append(b, ' ')
		}
		b = append(b, k...)
		b = append(b, '=')
		b = strconv.AppendInt(b, v, 10)
	}
	ku := func(k string, v uint64) {
		b = append(b, ' ')
		b = append(b, k...)
		b = append(b, '=')
		b = strconv.AppendUint(b, v, 10)
	}
	kv("start", s.start)
	kv("seq", s.seq)
	kv("time", s.time)
	ku("data_pkts", s.dataPkts)
	ku("data_bytes", s.dataBytes)
	ku("wire_pkts", s.wirePkts)
	ku("wire_bytes", s.wireBytes)
	ku("eps_wire_bytes", s.epsWireBytes)
	ku("parity_pkts", s.parityPkts)
	ku("m_sum", s.mSum)
	ku("escapes", s.escapes)
	ku("excess_bytes", s.excessBytes)
	kv("sessions", int64(s.sessions))
	kv("pace_queue_bytes", s.queueBytes)
	kv("pace_queue_age_ns", s.queueAge)
	kv("par_target", int64(s.parTarget))
	kv("par_k", int64(s.parK))
	kv("par_max", int64(s.parMax))
	if p := s.peer; p != nil {
		kv("peer_par_target", int64(p.t))
		kv("peer_par_k", int64(p.k))
		kv("peer_par_max", int64(p.max))
		b = append(b, " peer_gen="...)
		b = fmt.Appendf(b, "%016x", p.gen)
		ku("peer_seq", uint64(p.seq))
		kv("peer_report_age_ns", max(s.time-p.at, 0))
	}
	if s.obs {
		ku("pace_credit_pkts", s.obsCredit)
		ku("pace_age_pkts", s.obsAge)
		ku("pace_size_pkts", s.obsSize)
		ku("pace_late_pkts", s.obsLate)
		ku("pace_backlog_ns", s.obsBacklog)
		ku("pace_clipped_bytes", s.obsClipped)
	}
	return append(b, '\n')
}

// statusWriter writes path's lines; start identifies the process (its start, ns).
type statusWriter struct {
	path, dir, base string
	start, seq      int64
	failing         bool // the last write failed (logged once until one succeeds)
}

func newStatusWriter(path string, start time.Time) *statusWriter {
	return &statusWriter{path: path, dir: filepath.Dir(path), base: filepath.Base(path), start: start.UnixNano()}
}

// write writes one line: st with start, the next seq and the wall clock filled in.
func (w *statusWriter) write(st status, now time.Time) error {
	w.seq++
	st.start, st.seq, st.time = w.start, w.seq, now.UnixNano()
	err := w.replace(st.line())
	if err != nil && !w.failing {
		log.Printf("status %s: %v", w.path, err)
	}
	w.failing = err != nil
	return err
}

// writeNow writes a line sampled now: the parity targets at the line's time.
func (w *statusWriter) writeNow() error {
	t := time.Now()
	return w.write(snapshotAt(monoNow(), t), t)
}

func (w *statusWriter) replace(b []byte) error {
	f, err := os.CreateTemp(w.dir, "."+w.base+".*")
	if err != nil {
		return err
	}
	tmp := f.Name()
	_, err = f.Write(b)
	if err == nil {
		err = f.Chmod(0o644)
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err == nil {
		err = os.Rename(tmp, w.path)
	}
	if err != nil {
		os.Remove(tmp)
	}
	return err
}

// statusStart starts -status's writer for path (empty: off) until stop is closed (nil: never).
// A failed first write is an error, unless optional (-status-optional): then write has logged it,
// and forwarding goes on while the writer keeps trying.
func statusStart(path string, optional bool, stop <-chan struct{}) error {
	if path == "" {
		return nil
	}
	w := newStatusWriter(path, time.Now())
	if err := w.writeNow(); err != nil && !optional {
		return fmt.Errorf("-status %s: %w", path, err)
	}
	log.Printf("status: %s every %v", path, statusEvery)
	go func() {
		tk := time.NewTicker(statusEvery)
		defer tk.Stop()
		for {
			select {
			case <-tk.C:
				w.writeNow()
			case <-stop:
				return
			}
		}
	}()
	return nil
}
