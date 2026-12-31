package main

// Per-packet trace (trace DIR), issue #14: every wire packet sent and received, with its ID
// (block sequence, index), header bytes, sizes and times, plus send calls, block closes, FEC
// changes, reports and events. Format: internal/tracefmt. Analysis: cmd/fectrace.
//
// The packet path never waits on the disk. Records go into fixed-size chunks taken from one
// process-wide pool (trace-buf); a writer goroutine writes full chunks (and partial ones every
// traceFlushEvery) and gives them back. With no free chunk, records are dropped and counted, and
// a gap event says how many and for how long once a chunk is free again. Below trace-min-free
// the streams stop recording, with suspend and resume events.
//
// A file proves recording only up to its close or part-end event (tracefmt), the last record of
// its last chunk: if any chunk of a file fails to be written (create or write error), the file is
// abandoned as it stands, never appended to (a partial write would misalign every later record),
// so it lacks that event and its coverage ends at its last record on disk. The stream is told to
// start a new file. Nothing needs to reach the disk later to make the loss visible.

import (
	"encoding/binary"
	"errors"
	"fmt"
	"log"
	"math"
	"net"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	fm "github.com/sharneng/fecfwd/internal/fecmodel"
	"github.com/sharneng/fecfwd/internal/pace"
	tf "github.com/sharneng/fecfwd/internal/tracefmt"
)

const (
	traceChunk      = 64 << 10
	traceFlushEvery = 2 * time.Second
	traceSpaceEvery = 5 * time.Second
	// traceRotateAt is a file's age (µs) at which the next record, or the ticker, starts a new
	// one: early enough that every time fits in the u32 µs of a record.
	traceRotateAt = tf.MaxSpanUS - 30_000_000
)

// tracer is the process-wide trace state; nil when trace is off.
type tracer struct {
	dir     string
	leg     string
	host    string
	bootID  string
	start   time.Time
	t0      time.Time // the monotonic origin of all trace times
	free    chan *chunk
	work    chan *chunk // full or flushed chunks, and nil to stop
	done    chan struct{}
	minFree int64
	// suspended: 0 recording, else the reason (tf.SuspendLowSpace).
	suspended atomic.Int32
	failing   bool // writer: the last write failed (log once per streak)

	mu      sync.Mutex
	streams map[*stream]struct{}
	tracks  map[*track]struct{} // the open ones; commitMu is held to change it
	session atomic.Uint64
	closing bool

	freeSpace func(dir string) (int64, error) // tests replace it
	// writer only: the segment of each stream the writer last handled, to vouch for it in the
	// next part's header (PrevRecords)
	last map[*stream]*segment
	// failWrite, if set (tests), is asked before each chunk write: an error fails it after
	// writing the first n bytes.
	failWrite func(h *tf.Header) (n int, err error)
}

type chunk struct {
	st    *stream
	seg   *segment
	buf   []byte
	n     int
	final bool // the segment's last chunk: close the file after it
}

// track is what one direction of a session records, from its start to its end: one stream, and
// after each reload that changes a setting in the header another one, a new series.
type track struct {
	tr                        *tracer
	role, kind, local, remote string
	session                   uint64
	newest                    *stream // commitMu is held to change it
}

// segment is one file of a stream: its header and base time.
type segment struct {
	file   *os.File // created before the first chunk (openSeries); the writer takes it
	hdr    tf.Header
	baseUS int64 // µs since tracer.t0
	dead   bool  // writer only: a write failed, later chunks of this segment are not written
	// writer only: records written to the file, for the next part's header (PrevRecords)
	written uint64
	// failed mirrors dead for the stream, which then skips the part-end event (it would not
	// reach the disk anyway).
	failed atomic.Bool
}

// stream is one direction's records with one set of settings: tx (what this end sends, plus reports
// received) or rx.
type stream struct {
	tr    *tracer
	track *track
	prev  *stream // the series before it
	mu    sync.Mutex
	hdr   tf.Header // template for each segment's header
	seg   *segment
	part  int
	ch    *chunk

	dropped   uint64 // over the stream's life
	gapN      uint64 // records dropped in the current gap (no free chunk)
	gapStart  int64  // µs, valid while gapN > 0
	susp      bool
	suspN     uint64
	suspStart int64
	rotate    bool // start a new segment at the next record (the writer failed this one)
	closed    bool

	// RX streams: the limit on the long loss runs that the reports leave out (peerlink.go), and how
	// often it changed. said is the latter as far as the current file tells.
	limit         int
	limitN, saidN uint32

	// -debug pace-obs (issue #44), TX streams only: the stream holds exact pace observations, and a new
	// part's base is never later than one still pending. fence is the earliest trace-clock time
	// (µs) the encode loop may yet record, fenceNone when nothing is pending: the loop publishes
	// it before it reads the clock for an observation and clears it once written (paceObs).
	obs   bool
	fence atomic.Int64
}

const fenceNone = math.MaxInt64

// fenceMax is how far back a new part's base may go for a pending observation, µs. An older one
// (a send call stuck for 15 minutes, say) is not waited for: the base is now, and the observation,
// once taken, is lost with an EvPaceClip event rather than clamped (and analysis stops there).
// Below traceRotateAt, so the part never starts already due for rotation.
const fenceMax = 15 * 60_000_000

var trc *tracer

// traceStart sets up tracing if trace is given.
func traceStart() {
	if conf.trace == "" {
		return
	}
	if err := os.MkdirAll(conf.trace, 0o755); err != nil {
		log.Fatalf("trace: %v", err)
	}
	n := conf.traceBuf / traceChunk
	if n < 4 {
		n = 4
	}
	t := newTracer(conf.trace, conf.traceLeg, n, conf.traceMinFree)
	trc = t
	go t.run()
	log.Printf("trace: writing to %s (%d buffers of %d KiB)", t.dir, n, traceChunk>>10)
}

func newTracer(dir, leg string, chunks int, minFree int64) *tracer {
	host, _ := os.Hostname()
	if leg == "" {
		leg = host
	}
	boot, _ := os.ReadFile("/proc/sys/kernel/random/boot_id")
	now := time.Now()
	t := &tracer{
		dir: dir, leg: leg, host: host, bootID: strings.TrimSpace(string(boot)),
		start: now, t0: now,
		tracks: map[*track]struct{}{}, free: make(chan *chunk, chunks), work: make(chan *chunk, chunks+1), done: make(chan struct{}),
		minFree: minFree, streams: map[*stream]struct{}{}, freeSpace: freeSpace, last: map[*stream]*segment{},
	}
	for i := 0; i < chunks; i++ {
		t.free <- &chunk{buf: make([]byte, traceChunk)}
	}
	return t
}

// now returns µs on the trace clock (monotonic).
func (t *tracer) now() int64 { return int64(time.Since(t.t0) / time.Microsecond) }

// newStream opens a stream: role "client"/"server", kind "tx"/"rx".
func (t *tracer) newStream(role, kind, local, remote string, session uint64) *stream {
	if t == nil {
		return nil
	}
	k := &track{tr: t, role: role, kind: kind, local: local, remote: remote, session: session}
	s := k.series(live().settings)
	k.newest = s
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.closing {
		return nil
	}
	t.streams[s], t.tracks[k] = struct{}{}, struct{}{}
	return s
}

// traceSettings puts the settings s that a trace header has into h.
func traceSettings(s *settings, h *tf.Header) {
	h.FEC, h.Target, h.Steer = s.fec, fmt.Sprint(s.target), s.steer
	if s.shortEps > 0 {
		h.ShortEps = fmt.Sprint(s.shortEps)
	}
	if h.Stream == "tx" && s.paceObs && s.pace != nil {
		h.Version, h.PaceObs, h.Pace = tf.VersionPace, true, new(paceConfig(s.pace))
	}
}

func paceConfig(c *pace.Config) tf.PaceConfig {
	return tf.PaceConfig{RateBps: c.Rate, Burst: c.Burst, MaxAgeNS: c.MaxAge, MaxBytes: c.MaxBytes}
}

// sameTrace says whether traces with settings a and b have the same headers.
func sameTrace(a, b *settings) bool {
	x, y := tf.Header{Stream: "tx"}, tf.Header{Stream: "tx"}
	traceSettings(a, &x)
	traceSettings(b, &y)
	return reflect.DeepEqual(x, y)
}

// series makes the track's next stream, with settings c in its header.
func (k *track) series(c *settings) *stream {
	t := k.tr
	dir := "up"
	if (k.role == "server") == (k.kind == "tx") {
		dir = "down"
	}
	s := &stream{tr: t, track: k, prev: k.newest, hdr: tf.Header{
		Version: tf.Version, Role: k.role, Leg: t.leg, Dir: dir, Stream: k.kind,
		Host: t.host, BootID: t.bootID, PID: os.Getpid(), Start: t.start.UTC().Format(time.RFC3339Nano),
		Obfs: ob != nil, FixedWireOverhead: tunWireOverhead(),
		Local: k.local, Remote: k.remote, Session: k.session,
	}}
	traceSettings(c, &s.hdr)
	if s.hdr.PaceObs {
		s.obs = true
		s.fence.Store(fenceNone)
	}
	if p := s.prev; p != nil {
		s.hdr.Series = p.hdr.Series + 1
		s.limit = p.peerLimit()
	}
	return s
}

// openSeries opens the files of the next series, with g's settings, of every track that has none in
// g yet. After an error none is left.
func (t *tracer) openSeries(g *generation) error {
	commitMu.Lock()
	var ks []*track
	for k := range t.tracks {
		if g.trace[k] == nil {
			ks = append(ks, k)
		}
	}
	commitMu.Unlock()
	for _, k := range ks {
		s := k.series(g.settings)
		s.newSegment(t.now())
		f, err := t.create(&s.seg.hdr)
		if err != nil {
			for _, s := range g.trace {
				s.discard()
			}
			return &inputError{"trace", "can't open new files: " + fileProblem(err)}
		}
		s.seg.file = f
		g.trace[k] = s
	}
	return nil
}

// hasSeries says whether every track has its next series in g. commitMu is held.
func (t *tracer) hasSeries(g *generation) bool {
	for k := range t.tracks {
		if g.trace[k] == nil {
			return false
		}
	}
	return true
}

// startSeries makes g's series the newest ones, once g is published. commitMu is held.
func (t *tracer) startSeries(g *generation) {
	t.mu.Lock()
	defer t.mu.Unlock()
	for k, s := range g.trace {
		if _, open := t.tracks[k]; !open {
			s.discard() // its session ended meanwhile
			continue
		}
		k.newest = s
		t.streams[s] = struct{}{}
	}
}

// discard removes the file of a stream that was never used.
func (s *stream) discard() {
	s.seg.file.Close()
	os.Remove(s.seg.file.Name())
}

func (s *stream) trackOf() *track {
	if s == nil {
		return nil
	}
	return s.track
}

// close ends every series of the track. commitMu is held.
func (k *track) close() {
	if k == nil {
		return
	}
	for s := k.newest; s != nil; s = s.prev {
		s.close()
	}
	k.tr.mu.Lock()
	delete(k.tr.tracks, k)
	k.tr.mu.Unlock()
}

// in is the series of s's track with g's settings: s itself, if they are the same. It ends series
// between the two, which nothing was recorded in.
func (s *stream) in(g *generation) *stream {
	if s == nil {
		return nil
	}
	n := g.trace[s.track]
	if n == nil || n.hdr.Series <= s.hdr.Series {
		return s
	}
	for x := n.prev; x != s; x = x.prev {
		x.close()
	}
	return n
}

// reloaded notes that the blocks from number seq on are in the series next.
func (s *stream) reloaded(seq uint32, next *stream) {
	if s != nil {
		s.event(tf.EvReload, seq, uint32(next.hdr.Series))
	}
}

// peerLimit is the limit of peerMax now.
func (s *stream) peerLimit() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.limit
}

// follow is the trace of what the decoder receives from now on: cur, or its next series with g's
// settings.
func (d *decoder) follow(g *generation, cur *stream) *stream {
	next := cur.in(g)
	if next != cur {
		now := next.tr.now()
		next.event(tf.EvOpen, 0, 0)
		next.peerMax(cur.peerLimit(), now) // it may have changed since next was prepared
		cur.close()
		d.peer.tr = next
	}
	return next
}

// newSegment starts the stream's next file at µs now. Called with s.mu held.
func (s *stream) newSegment(now int64) {
	now = s.baseFor(now)
	h := s.hdr
	h.Part = s.part
	s.part++
	if h.Stream == "rx" {
		h.Learned = &tf.LearnedMax{Max: s.limit, Changes: s.limitN}
		s.saidN = s.limitN
	}
	h.BaseMonoUS = now
	h.BaseWallNS = s.tr.t0.Add(time.Duration(now) * time.Microsecond).UnixNano()
	s.seg = &segment{hdr: h, baseUS: now}
}

// baseFor is the base of a part started at µs now: now, or on a -debug pace-obs stream the pending
// observation's fence if earlier (and not older than fenceMax). now must have been read before
// the fence is: a fence published later is for an observation taken later still, at or after now.
func (s *stream) baseFor(now int64) int64 {
	if !s.obs {
		return now
	}
	if f := s.fence.Load(); f < now && now-f < fenceMax {
		return f
	}
	return now
}

// rec adds one record at µs now. The packet path calls it: it never blocks (but on s.mu, which
// the stream's other goroutine holds only as briefly).
func (s *stream) rec(r *tf.Record, now int64) {
	if s == nil {
		return
	}
	s.mu.Lock()
	if rel, ok := s.fastRel(now); ok {
		s.writeRel(r, rel)
	} else {
		s.recLocked(r, now)
	}
	s.mu.Unlock()
}

// fastRel says whether a record at µs now can go straight into the current chunk (nothing to
// rotate, end or start first: no gap, limit change, suspension, close or full chunk), and its time relative
// to the file. Called with s.mu held. recLocked handles every other case.
func (s *stream) fastRel(now int64) (uint32, bool) {
	if s.ch == nil || s.rotate || s.susp || s.gapN != 0 || s.saidN != s.limitN || s.closed || s.tr.suspended.Load() != 0 {
		return 0, false
	}
	d := now - s.seg.baseUS
	if d < 0 || d >= traceRotateAt {
		return 0, false
	}
	return uint32(d), true
}

func (s *stream) recLocked(r *tf.Record, now int64) {
	if s.closed {
		return
	}
	t := s.tr
	if s.seg == nil {
		s.newSegment(now)
	} else if s.rotate || now-s.seg.baseUS >= traceRotateAt {
		// The writer failed this file, or the hour is up (u32 µs times wrap at 71.6 min; the
		// writer's ticker normally rotates first, see rotateIdle).
		s.nextSegment(max(now, s.seg.baseUS))
	}
	if tf.IsPace(r.Kind) && now < s.seg.baseUS {
		// Taken before this file began (its fence was older than fenceMax): lost, said so.
		r = &tf.Record{Kind: tf.KEvent, Idx: tf.EvPaceClip, Seq: uint32(r.Kind)}
	}
	if why := t.suspended.Load(); why != 0 {
		if !s.susp {
			s.susp, s.suspN, s.suspStart = true, 0, now
			s.put(&tf.Record{Kind: tf.KEvent, Idx: tf.EvSuspend, Seq: uint32(why)}, now)
			if s.ch != nil {
				s.submit(false)
			}
		}
		s.suspN++
		s.dropped++
		return
	}
	if s.susp {
		s.susp = false
		r := tf.HoleRecord(tf.EvResume, s.suspN, s.suspStart, now, now)
		if !s.put(&r, now) {
			s.dropped++
			return
		}
	}
	if !s.put(r, now) {
		s.dropped++
	}
}

// put writes r (time at µs at) into the current chunk, taking one if needed, after any pending
// gap or lost event; false: no buffer free, r is dropped and counted in the current gap.
func (s *stream) put(r *tf.Record, at int64) bool {
	for {
		if s.ch == nil {
			select {
			case c := <-s.tr.free:
				c.st, c.seg, c.n, c.final = s, s.seg, 0, false
				s.ch = c
			default:
				if s.gapN == 0 {
					s.gapStart = at
				}
				s.gapN++
				return false
			}
		}
		switch {
		case s.gapN > 0:
			g := tf.HoleRecord(tf.EvGap, s.gapN, s.gapStart, at, at)
			s.gapN = 0
			s.write(&g, at)
		case s.saidN != s.limitN:
			e := peerMaxRecord(s.limit, s.limitN)
			s.saidN = s.limitN
			s.write(&e, at)
			if r == nil {
				return true
			}
		default:
			if r == nil {
				return true
			}
			s.write(r, at)
			return true
		}
	}
}

// write puts r, recorded at µs at, into the current chunk (which has room) and submits the
// chunk when full.
func (s *stream) write(r *tf.Record, at int64) {
	s.writeRel(r, uint32(min(max(at-s.seg.baseUS, 0), tf.MaxSpanUS))) // before: taken on another goroutine just before this file began
}

// writeRel is write with the time already relative to the file's base.
func (s *stream) writeRel(r *tf.Record, rel uint32) {
	r.Time = rel
	c := s.ch
	r.Put(c.buf[c.n:])
	c.n += tf.RecordLen
	if c.n+tf.RecordLen > len(c.buf) {
		s.submit(false)
	}
}

// peerMax records at µs now that the reports leave out loss runs over twice max from here on (0:
// none). If it can't be written now, the next record that can be brings it.
func (s *stream) peerMax(max int, now int64) {
	if s == nil {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.limit == max {
		return
	}
	s.limit = max
	s.limitN++
	if s.seg == nil || s.closed || s.susp || s.rotate || now-s.seg.baseUS >= traceRotateAt || s.tr.suspended.Load() != 0 {
		return // the next record starts a file, or resumes: that says it
	}
	if !s.put(nil, now) {
		s.dropped++
	}
}

// nextSegment ends the current file with a part-end event at µs now (if a buffer is free; if
// not, the file just ends at its last record) and starts the next one. Called with s.mu held.
func (s *stream) nextSegment(now int64) {
	if !s.seg.failed.Load() {
		s.put(&tf.Record{Kind: tf.KEvent, Idx: tf.EvPartEnd}, min(now, s.seg.baseUS+tf.MaxSpanUS))
	}
	if s.ch != nil {
		s.submit(true)
	}
	s.rotate = false
	s.newSegment(now)
}

// writeFailed is the writer's report that segment seg is abandoned: if it's still current, the
// next record starts a new file.
func (s *stream) writeFailed(seg *segment, n int) {
	s.mu.Lock()
	s.dropped += uint64(n)
	if s.seg == seg {
		s.rotate = true
	}
	s.mu.Unlock()
}

// rotateIdle starts a new file for streams whose file is nearly an hour old, so a quiet stream's
// file still ends with a part-end event close to the hour. The writer's ticker calls it.
func (t *tracer) rotateIdle() {
	now := t.now()
	for _, s := range t.snapshot() {
		s.mu.Lock()
		if !s.closed && s.seg != nil && now-s.seg.baseUS >= traceRotateAt {
			s.nextSegment(now)
		}
		s.mu.Unlock()
	}
}

// pruneLast forgets streams that have closed (writer only). A closed stream starts no new part,
// so there is nothing left to vouch for.
func (t *tracer) pruneLast() {
	t.mu.Lock()
	defer t.mu.Unlock()
	for s := range t.last {
		if _, ok := t.streams[s]; !ok {
			delete(t.last, s)
		}
	}
}

func (t *tracer) snapshot() []*stream {
	t.mu.Lock()
	defer t.mu.Unlock()
	ss := make([]*stream, 0, len(t.streams))
	for s := range t.streams {
		ss = append(ss, s)
	}
	return ss
}

func (s *stream) submit(final bool) {
	c := s.ch
	s.ch = nil
	c.final = final
	s.tr.work <- c // never blocks: work holds every chunk there is, plus the stop
}

// paceRec records a pace observation r taken at tn, ns on the trace clock (fence held: see
// stream.fence). Its Time is exact to the ns: µs in Time, the rest in H0:H1.
func (s *stream) paceRec(r *tf.Record, tn int64) {
	us := tn / 1000
	if tn < 0 && us*1000 != tn {
		us-- // floor
	}
	r.SetRem(tn)
	s.mu.Lock()
	if rel, ok := s.fastRel(us); ok {
		s.writeRel(r, rel)
	} else {
		s.recLocked(r, us)
	}
	s.mu.Unlock()
}

// event records an event now.
func (s *stream) event(typ byte, a, b uint32) {
	if s == nil {
		return
	}
	s.rec(&tf.Record{Kind: tf.KEvent, Idx: typ, Seq: a, B: b}, s.tr.now())
}

// close ends the stream with a close event (and a gap event for anything dropped at the end).
func (s *stream) close() {
	if s == nil {
		return
	}
	t := s.tr
	s.mu.Lock()
	if !s.closed {
		now := t.now()
		s.recLocked(&tf.Record{Kind: tf.KEvent, Idx: tf.EvClose, Seq: uint32(s.dropped)}, now)
		if s.ch != nil {
			s.submit(true)
		}
		s.closed = true
	}
	s.mu.Unlock()
	t.mu.Lock()
	delete(t.streams, s)
	t.mu.Unlock()
}

// flushAll hands partly filled chunks to the writer, so a quiet stream still reaches the disk.
func (t *tracer) flushAll() {
	for _, s := range t.snapshot() {
		s.mu.Lock()
		if s.ch != nil && s.ch.n > 0 && !s.closed {
			s.submit(false)
		}
		s.mu.Unlock()
	}
}

// stop closes every stream and waits until the writer has written everything.
func (t *tracer) stop() {
	if t == nil {
		return
	}
	t.mu.Lock()
	t.closing = true
	t.mu.Unlock()
	for _, s := range t.snapshot() {
		s.close()
	}
	t.work <- nil
	<-t.done
}

type openFile struct {
	seg *segment
	f   *os.File
}

// run is the writer goroutine.
func (t *tracer) run() {
	files := map[*stream]*openFile{}
	tick := time.NewTicker(traceFlushEvery)
	defer tick.Stop()
	lastSpace := time.Time{}
	checkSpace := func() {
		if time.Since(lastSpace) < traceSpaceEvery {
			return
		}
		lastSpace = time.Now()
		free, err := t.freeSpace(t.dir)
		if err != nil {
			return
		}
		why := t.suspended.Load()
		switch {
		case free < t.minFree && why == 0:
			t.suspended.Store(tf.SuspendLowSpace)
			log.Printf("trace: suspended, %d MB free in %s (floor %d MB)", free>>20, t.dir, t.minFree>>20)
		case free >= t.minFree && why == tf.SuspendLowSpace:
			t.suspended.Store(0)
			log.Printf("trace: resumed, %d MB free", free>>20)
		}
	}
	closeAll := func() {
		for s, of := range files {
			of.f.Close()
			delete(files, s)
		}
	}
	for {
		select {
		case <-tick.C:
			t.rotateIdle()
			t.flushAll()
			t.pruneLast()
			checkSpace()
		case c := <-t.work:
			if c == nil {
				closeAll()
				close(t.done)
				return
			}
			t.writeChunk(files, c)
			checkSpace()
		}
	}
}

// writeChunk writes c to its segment's file, creating it first if need be. If that fails, the
// segment is dead: its file (if any) is closed as it stands, never appended to again, so it ends
// without a part-end or close event; the stream is told to move on to a new segment.
func (t *tracer) writeChunk(files map[*stream]*openFile, c *chunk) {
	of := files[c.st]
	if of != nil && of.seg != c.seg {
		of.f.Close()
		delete(files, c.st)
		of = nil
	}
	var err error
	switch {
	case c.seg.dead:
		err = errDeadSegment
	case of == nil && (c.n > 0 || c.final):
		// Chunks reach the writer in the order the stream submitted them, all of a segment's
		// before any of the next's: if the previous part is the last one handled and none of its
		// chunks failed, every record of it is on disk, and the joiner checks the count.
		h := c.seg.hdr
		if prev := t.last[c.st]; prev != nil && prev.hdr.Part == h.Part-1 && !prev.dead {
			h.PrevRecords = prev.written
		}
		f := c.seg.file
		if c.seg.file = nil; f == nil {
			f, err = t.create(&h)
		}
		if err == nil {
			of = &openFile{seg: c.seg, f: f}
			files[c.st] = of
		}
	}
	if err == nil && c.n > 0 {
		b := c.buf[:c.n]
		if t.failWrite != nil {
			if n, ferr := t.failWrite(&c.seg.hdr); ferr != nil {
				b, err = b[:n], ferr
			}
		}
		if _, werr := of.f.Write(b); err == nil {
			err = werr
		}
	}
	if err == nil {
		c.seg.written += uint64(c.n / tf.RecordLen)
	}
	switch {
	case err != nil:
		if err != errDeadSegment && !t.failing {
			log.Printf("trace: write failed, records lost until it works again: %v", err)
		}
		t.failing = true
		c.seg.dead = true
		c.seg.failed.Store(true)
		if of != nil {
			of.f.Close()
			delete(files, c.st)
		}
		c.st.writeFailed(c.seg, c.n/tf.RecordLen)
	case c.n > 0 && t.failing:
		t.failing = false
		log.Printf("trace: writing again")
	}
	if err == nil && c.final && of != nil {
		of.f.Close()
		delete(files, c.st)
	}
	t.last[c.st] = c.seg
	c.st, c.seg = nil, nil
	t.free <- c
}

var errDeadSegment = errors.New("segment abandoned after a write error")

// create opens a new file for h: trace-<leg>-<peer>-<down|up>-<tx|rx>-<UTC>[.n].bin.
func (t *tracer) create(h *tf.Header) (*os.File, error) {
	peer := h.Remote
	ts := time.Unix(0, h.BaseWallNS).UTC().Format("20060102T150405")
	base := fmt.Sprintf("trace-%s-%s-%s-%s-%s", clean(h.Leg), clean(peer), h.Dir, h.Stream, ts)
	b := tf.EncodeHeader(h)
	for i := 0; i < 1000; i++ {
		name := base + ".bin"
		if i > 0 {
			name = fmt.Sprintf("%s.%d.bin", base, i)
		}
		f, err := os.OpenFile(filepath.Join(t.dir, name), os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o644)
		if errors.Is(err, os.ErrExist) {
			continue
		}
		if err != nil {
			return nil, err
		}
		if _, err := f.Write(b); err != nil {
			f.Close()
			os.Remove(f.Name()) // no torn header left behind
			return nil, err
		}
		return f, nil
	}
	return nil, fmt.Errorf("trace: no free file name for %s", base)
}

func clean(s string) string {
	return strings.Map(func(r rune) rune {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9', r == '.', r == '_':
			return r
		}
		return '_'
	}, s)
}

// ------------------------------------------------------------ helpers for the packet path

// txMeta is what a wire writer keeps per queued packet until the send call returns.
type txMeta struct {
	kind   byte
	seq    uint32
	idx    byte
	h0, h1 byte
	inner  uint16
	pad    byte
}

// set is called by writer.add for a packet queued on a traced wire writer: inner is the
// plain packet, pad its obfs padding (0 without obfs). Its time is the send call's start.
func (m *txMeta) set(inner []byte, pad int) {
	m.kind = tf.KTxData
	if inner[0] == tParity {
		m.kind = tf.KTxParity
	}
	m.seq = binary.BigEndian.Uint32(inner[1:5])
	m.idx, m.h0, m.h1 = inner[5], inner[6], inner[7]
	m.inner = uint16(len(inner))
	m.pad = byte(pad)
}

// errClass maps a send error to a trace errno class.
func errClass(err error) byte {
	var en syscall.Errno
	if !errors.As(err, &en) {
		return tf.ErrOther
	}
	switch en {
	case syscall.ECONNREFUSED:
		return tf.ErrConnRefused
	case syscall.ENETUNREACH, syscall.EHOSTUNREACH:
		return tf.ErrUnreachable
	case syscall.ENOBUFS, syscall.EAGAIN:
		return tf.ErrNoBufs
	case syscall.EPERM, syscall.EACCES:
		return tf.ErrPerm
	}
	return tf.ErrOther
}

// traceSent records a send call's packets (metas[i] for msgs off+i), all at the call's start
// (packets are queued just before it: one clock read per call, not per packet), and the batch.
func (s *stream) traceSent(metas []txMeta, failed []byte, start, end int64) {
	s.mu.Lock()
	nf := 0
	fast := false // the current chunk takes records as they are: no rotation, gap or suspension pending
	var rel uint32
	for i := range metas {
		m := &metas[i]
		r := tf.Record{Kind: m.kind, Seq: m.seq, Idx: m.idx, H0: m.h0, H1: m.h1, Len: m.inner, Pad: m.pad}
		if c := failed[i]; c != 0 {
			r.Outcome, r.Code = tf.OutFailed, c
			nf++
		}
		if fast && s.ch != nil {
			s.writeRel(&r, rel)
			continue
		}
		s.recLocked(&r, start)
		// recLocked has rotated, ended any gap or suspension and taken a chunk if it could;
		// until that chunk is full, the rest of the call goes straight in at the same time.
		fast = s.ch != nil && !s.closed && !s.susp && s.gapN == 0
		if fast {
			rel = uint32(min(max(start-s.seg.baseUS, 0), tf.MaxSpanUS))
		}
	}
	s.recLocked(&tf.Record{Kind: tf.KBatch, Seq: uint32(len(metas)), Idx: byte(min(nf, 255)), B: uint32(end - start)}, start)
	s.mu.Unlock()
}

// rxRecord describes a received wire packet: buf holds the inner packet if inner >= 0 (unwrap
// succeeded), wireLen is the datagram's length. The caller sets Code (validation result) and
// records it; it's taken before the decoder sees the packet.
func rxRecord(buf []byte, inner, wireLen int) tf.Record {
	var r tf.Record
	if inner < 0 {
		r.Kind, r.Len = tf.KRxOther, uint16(min(wireLen, 65535))
	} else {
		r.Len = uint16(inner)
		if ob != nil {
			r.Pad = byte(wireLen - inner - tunWireOverhead() - obfsPre - 1)
		}
		switch {
		case inner >= hdrLen && buf[0] == tData:
			r.Kind = tf.KRxData
		case inner >= hdrLen && buf[0] == tParity:
			r.Kind = tf.KRxParity
		default:
			r.Kind = tf.KRxOther
			if inner > 0 {
				r.H0 = buf[0]
			}
		}
		if r.Kind != tf.KRxOther {
			r.Seq = binary.BigEndian.Uint32(buf[1:5])
			r.Idx, r.H0, r.H1 = buf[5], buf[6], buf[7]
		}
	}
	return r
}

// traceRx records a received wire packet that didn't reach the decoder (code says why).
func (s *stream) traceRx(buf []byte, inner, wireLen int, code byte, at int64) {
	if s == nil {
		return
	}
	r := rxRecord(buf, inner, wireLen)
	r.Code = code
	s.rec(&r, at)
}

// traceReport records a report packet rep (either type: its six counter bytes) sent (tf.KReportTx) or received,
// with steering's data share at a received one (adapt.takeShare).
func (s *stream) traceReport(kind byte, rep []byte, share uint16, at int64) {
	if s == nil {
		return
	}
	r := tf.PutReport(kind, rep, 0)
	r.Len = share
	s.rec(&r, at)
}

// traceClasses records a class report sent (tf.KClassTx) or received (tf.KClassRx, with the mix it
// was read by).
func (s *stream) traceClasses(kind byte, r *fm.ClassReport, x fm.Mix, at int64) {
	if s == nil {
		return
	}
	for _, rec := range tf.PutClasses(kind, r.K, r.Gen, r.Seq, r.C, [4]uint16{x.Full, x.Short, x.NoPar, uint16(x.Up)<<8 | uint16(x.Down)}) {
		s.rec(&rec, at)
	}
}

// rxCode classifies a decoder.packet call by the counters it moved.
func rxCode(bad, dups, stale uint64, d *decoder) byte {
	switch {
	case d.bad != bad:
		return tf.RxBad
	case d.dups != dups:
		return tf.RxDup
	case d.stale != stale:
		return tf.RxStale
	}
	return tf.RxOK
}

// traceNow is the trace clock for the packet path: 0 when tracing is off.
func traceNow() int64 {
	if trc == nil {
		return 0
	}
	return trc.now()
}

func addrString(a net.Addr) string {
	if a == nil {
		return ""
	}
	return a.String()
}

// unwireCode says why unwire rejected a datagram of n bytes.
func unwireCode(n int) byte {
	lim := maxInner + tunWireOverhead()
	if ob != nil {
		lim += obfsOvh
	}
	if n > lim {
		return tf.RxOversize
	}
	return tf.RxUnwrapFailed
}
