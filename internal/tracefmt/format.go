// Package tracefmt is the on-disk format of fecfwd's per-packet traces (trace DIR, issue #14):
// a JSON file header followed by fixed 16-byte little-endian records.
//
// File layout:
//
//	[0:8]   magic "FECTRC01"
//	[8:12]  header length h, little endian
//	[12:12+h] header, JSON (Header)
//	then    16-byte records until the end of the file
//
// Record layout (packet records; other kinds reuse the bytes, see Record):
//
//	[0]     kind
//	[1:5]   block sequence
//	[5]     index in the block
//	[6:8]   inner header bytes [6:8] as sent or received (data: payload length; parity: k, m)
//	[8:10]  inner length (unwrap failed: the wire length)
//	[10]    low 4 bits: obfuscation padding; high 4 bits: TX send outcome
//	[11]    RX validation result; TX errno class
//	[12:16] time: monotonic µs since the file's base (a file never spans more than an hour)
package tracefmt

import (
	"bufio"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"os"
)

const (
	Magic   = "FECTRC01"
	Version = 1
	// VersionPace is the version of a TX stream written with -debug pace-obs (issue #44): the header
	// adds Pace and PaceObs and the file holds the pace records (KEnq .. KPhase). Every other
	// stream is written as Version, byte for byte as before.
	VersionPace = 2
	RecordLen   = 16
	// MaxSpanUS is how long one file may cover: times are u32 µs (wrap at 71.6 min).
	MaxSpanUS = 3600_000_000
)

// Record kinds.
const (
	KTxData     = 0x01 // a data packet handed to the socket (written after the send call returns; Time = the call's start)
	KTxParity   = 0x02 // a parity packet, likewise
	KBatch      = 0x03 // one send call: A = packets, Idx = failed (capped at 255), B = duration µs
	KBlockClose = 0x04 // a block closed: Seq, Idx = data packets k, H0 = parity m (0 included), H1 = the short-target bound mε(k) in force (0: none)
	KAdapt      = 0x05 // the controller's m changed: H0 = old m, H1 = new m
	KReportRx   = 0x06 // a loss report received: Report = its 6 counter bytes; Len = with steering, the data share it was judged at, in 1/65535 (0: unknown)
	KClassRx    = 0x0B // a class report received (issue #82), in ClassParts records: PutClasses
	KRxData     = 0x11 // a received packet whose inner type is data
	KRxParity   = 0x12 // ... parity
	KRxOther    = 0x13 // ... anything else (unwrap failed, unknown type): H0 = the type byte
	KReportTx   = 0x14 // a loss report sent: Report = its 6 counter bytes
	KClassTx    = 0x15 // a class report sent, likewise
	KEvent      = 0x20 // an event: Idx = event type, A, B as per type

	// Pace observations (-debug pace-obs, issue #44), on a paced TX stream only. Their times are
	// exact: Time is µs as usual and H0:H1 (little endian) the ns remainder, 0..999 (PaceNS).
	// A, B as per kind. All are written by the encode loop alone, in the order it measured them,
	// and the writer never puts one before its file's base (see EvPaceClip).
	KEnq     = 0x07 // a packet queued for the pacer: A = enqueue ordinal (1, 2, ... mod 2^32), B = its charge, bytes (pace.Charge)
	KRelease = 0x08 // a Release that let k > 0 packets go: A = released ordinal after it, B = of the k, escaped (not on credit: the last B)
	KSettle  = 0x09 // one send call of a flush (Time = its start): A = settled ordinal after it; B = duration ns (DurUnknown: 4.29 s or more); Idx = Settle* flags | errno class << 4
	KPhase   = 0x0A // the encode loop entered phase A (Ph*): B as per phase (WaitNone, ReadData ...)
)

// KSettle flags (low nibble of Idx). The high nibble is the errno class of a returned error.
const (
	SettlePartial   = 0x1 // fewer sent than asked, without an error
	SettleError     = 0x2 // the call returned an error (or sent nothing)
	SettleAbandoned = 0x4 // the last packet settled by this call was given up on (counted in A, not sent)
	SettleRetry     = 0x8 // the next packet is sent again by the next call (not settled here)
)

// DurUnknown is a KSettle duration of 2^32-1 ns or more: unknown, not exact.
const DurUnknown = math.MaxUint32

// Encode-loop phases (KPhase A). Consecutive KPhase records partition the loop's time.
const (
	PhWait     = 1 // in the read call: B = its deadline - now, ns (0: already past; WaitNone: none; WaitFar: WaitFar ns or more)
	PhProc     = 2 // the read returned (B: Read*): decode, encode, queue
	PhRel      = 3 // the pacer's Release and the queue's housekeeping
	PhFlush    = 4 // the writer's send calls
	PhErrSleep = 5 // sleeping after a read error
)

// WaitNone is a PhWait B: no read deadline. WaitFar: a deadline 4.29 s or more away, which
// neither side splits (its past-deadline time counts as wait, online and offline).
const (
	WaitNone = math.MaxUint32
	WaitFar  = WaitNone - 1
)

// How the read returned (PhProc B).
const (
	ReadData     = 0
	ReadDeadline = 1
	ReadError    = 2
	ReadClosed   = 3
)

// IsPace says whether kind is a pace observation (exact time, written by the encode loop).
func IsPace(kind byte) bool { return kind >= KEnq && kind <= KPhase }

// PaceNS is a pace record's exact time, ns on the process's monotonic trace clock (the base's
// BaseMonoUS, plus Time, plus the ns remainder).
func (h *Header) PaceNS(r *Record) int64 {
	return (h.BaseMonoUS+int64(r.Time))*1000 + int64(r.Rem())
}

// Rem is a pace record's ns remainder (H0:H1).
func (r *Record) Rem() uint16 { return uint16(r.H0) | uint16(r.H1)<<8 }

// SetRem sets a pace record's Rem from a time in ns (Time is set when written).
func (r *Record) SetRem(ns int64) {
	rem := uint16(((ns % 1000) + 1000) % 1000)
	r.H0, r.H1 = byte(rem), byte(rem>>8)
}

// PaceConfig is the pacer's setting, in the header of a -debug pace-obs stream.
type PaceConfig struct {
	RateBps  float64 `json:"rate_Bps"`   // bytes/s
	Burst    float64 `json:"burst"`      // bytes
	MaxAgeNS int64   `json:"max_age_ns"` // pace's delay
	MaxBytes int     `json:"max_bytes"`  // pace's queue limit
}

// Event types (Record.Idx of a KEvent).
const (
	EvOpen    = 1 // stream opened: A = the encoder's initial sequence on TX streams
	EvClose   = 2 // stream closed cleanly: A = records dropped over its life
	EvRestart = 3 // a sender (re)started with a new sequence: A = that sequence
	EvGap     = 4 // records dropped (no buffer free): A = records; a hole (see Hole) ending at Time
	EvSuspend = 5 // tracing suspended from Time: A = reason (SuspendLowSpace)
	EvResume  = 6 // tracing resumed at Time: A = records dropped while suspended; a hole from the suspension
	EvConfig  = 7 // reserved: runtime fec change (phase 2)
	EvPartEnd = 8 // this file ends here, the stream goes on in the next part (rotation)
	// -debug pace-obs streams only (issue #44):
	EvPaceClip = 9  // a pace observation (A = its kind) was taken before this file's base: lost, not clamped; analysis stops here
	EvPaceMark = 10 // the stats line's tick, seen by the encode loop: A = the online late counter (all loops, mod 2^32), B = paced-loop registration generation, H0 = paced loops registered (capped at 255)

	// A reload changed a setting in the header, so the stream's next series goes on (Header.Series):
	EvReload   = 12 // TX streams: blocks from number A on are in series B. This one goes on until its queued packets are sent
	EvPaceStop = 13 // -debug pace-obs: no pace observation follows in this series, because the pacer's setting changed or the next series began

	EvPeerMax = 11 // RX streams (issue #93): long loss runs that begin from here on are left out of the reports sent if they are over twice A (0: none is). B counts these events in the stream, from 1: a step over 1 is a change that wasn't recorded
)

// A file is evidence of recording up to its close or part-end event, or to the next part's base
// if that part's header vouches for it (PrevRecords, and the file still holds exactly that many
// whole records), or else (a crash, a failed write, a truncated copy) up to its last record.
//
// Hole events (gap, resume) say when records are missing as an interval that may begin before
// Time, even before the file's base (a stall spanning an hourly rotation): it starts B µs before
// Time and ends H0:H1 (big endian) ms before Time, rounded so the interval only ever grows. Time
// itself is when the event was recorded.

const (
	SuspendLowSpace = 1
)

// TX send outcomes (high nibble of byte 10).
const (
	OutSent   = 0
	OutFailed = 1
)

// TX errno classes (byte 11 of TX packet records).
const (
	ErrNone        = 0
	ErrConnRefused = 1
	ErrUnreachable = 2 // network or host unreachable, no route
	ErrNoBufs      = 3 // ENOBUFS, EAGAIN
	ErrPerm        = 4 // EPERM, EACCES (firewall)
	ErrOther       = 15
)

// RX validation results (byte 11 of RX packet records).
const (
	RxOK           = 0 // accepted by the decoder
	RxDup          = 1
	RxStale        = 2
	RxBad          = 3 // rejected by the decoder's validation (length, k/m, size)
	RxUnwrapFailed = 4 // obfs unwrap failed: not ours, or corrupt; Len = wire length
	RxOversize     = 5 // longer than any valid wire packet: Len = wire length
)

// Record is one decoded record. Which fields mean what depends on Kind.
type Record struct {
	Kind    byte
	Seq     uint32 // packets, block-close: block sequence. Batch, event: A
	Idx     byte   // packets: index. Block-close: k. Batch: failed. Event: type
	H0, H1  byte   // packets: inner header [6], [7]. Block-close: H0 = m, H1 = short-target bound. Adapt: old, new m
	Len     uint16 // packets: inner length (or wire length, see RxUnwrapFailed, RxOversize). Report-rx: data share (steering)
	Pad     byte   // packets: obfuscation padding (0..15)
	Outcome byte   // TX packets: OutSent / OutFailed
	Code    byte   // TX: errno class; RX: validation result
	B       uint32 // batch, event, pace records: B (bytes 8:12)
	Time    uint32 // µs since the file's base
}

// WrapMaxOvh is the most obfs adds to an inner packet: 2-byte salt, up to 15 bytes of
// padding and the length byte (fecfwd's obfsOvh).
const WrapMaxOvh = 18

// TunWireOverhead is the fixed wire overhead an authenticated TUN mode stream records: fecfwd's
// TUN header and tag (tunOverhead). Without TUN mode it is 0.
const TunWireOverhead = 40

// MaxUDPPayload is the largest IPv4 UDP payload: no packet record's wire length exceeds it.
const MaxUDPPayload = 65507

// Validate checks the header fields the analysis computes with or writes out: the stream,
// direction and fixed wire overhead must be ones fecfwd writes.
func (h *Header) Validate() error {
	if h.Stream != "tx" && h.Stream != "rx" {
		return fmt.Errorf("stream %q: want tx or rx", h.Stream)
	}
	if h.Dir != "up" && h.Dir != "down" {
		return fmt.Errorf("direction %q: want up or down", h.Dir)
	}
	if h.FixedWireOverhead != 0 && h.FixedWireOverhead != TunWireOverhead {
		return fmt.Errorf("fixed_wire_overhead %d: want 0 (UDP) or %d (authenticated TUN)", h.FixedWireOverhead, TunWireOverhead)
	}
	if h.PeerMax < 0 || h.PeerMax > 254 {
		return fmt.Errorf("peer_max %d: want 0..254", h.PeerMax)
	}
	if l := h.Learned; l != nil && (l.Max < 0 || l.Max > 254 || h.Stream != "rx" || h.PeerMax != 0) {
		return fmt.Errorf("learned_peer_max %d: want 0..254, on an rx stream without peer_max", l.Max)
	}
	return nil
}

// checkRecord checks a TX packet record's wire length against the UDP maximum, so wire sizes
// and pacing charges computed from it stay within packet bounds. (Pad is 4 bits on disk.)
func (h *Header) checkRecord(r *Record) error {
	if r.Kind != KTxData && r.Kind != KTxParity {
		return nil
	}
	if n := h.WireLen(r); n > MaxUDPPayload {
		return fmt.Errorf("%s record wire length %d (inner %d): over the UDP maximum %d", KindName(r.Kind), n, r.Len, MaxUDPPayload)
	}
	return nil
}

// WireLen is a TX or RX packet record's UDP payload length: Len, plus with obfs the
// 2-byte salt, Pad bytes of padding and the length byte.
func (h *Header) WireLen(r *Record) int {
	if h.Obfs { // obfs outermost: salt, padding and its length byte around the fixed overhead
		return int(r.Len) + h.FixedWireOverhead + 2 + int(r.Pad) + 1
	}
	return int(r.Len) + h.FixedWireOverhead
}

// A is the generic first value of batch and event records.
func (r *Record) A() uint32 { return r.Seq }

// Report returns the 6 counter bytes of a report record (bytes 1:7).
func (r *Record) Report() [6]byte {
	var b [RecordLen]byte
	r.Put(b[:])
	var o [6]byte
	copy(o[:], b[1:7])
	return o
}

// Put encodes r into b (at least RecordLen bytes).
func (r *Record) Put(b []byte) {
	_ = b[RecordLen-1]
	b[0] = r.Kind
	binary.LittleEndian.PutUint32(b[1:5], r.Seq)
	b[5] = r.Idx
	b[6], b[7] = r.H0, r.H1
	switch r.Kind {
	case KBatch, KEvent, KEnq, KRelease, KSettle, KPhase, KClassRx, KClassTx:
		binary.LittleEndian.PutUint32(b[8:12], r.B)
	default:
		binary.LittleEndian.PutUint16(b[8:10], r.Len)
		b[10] = r.Pad&0x0f | r.Outcome<<4
		b[11] = r.Code
	}
	binary.LittleEndian.PutUint32(b[12:16], r.Time)
}

// Get decodes a record from b.
func Get(b []byte) Record {
	_ = b[RecordLen-1]
	r := Record{
		Kind: b[0],
		Seq:  binary.LittleEndian.Uint32(b[1:5]),
		Idx:  b[5],
		H0:   b[6], H1: b[7],
		Time: binary.LittleEndian.Uint32(b[12:16]),
	}
	switch r.Kind {
	case KBatch, KEvent, KEnq, KRelease, KSettle, KPhase, KClassRx, KClassTx:
		r.B = binary.LittleEndian.Uint32(b[8:12])
	default:
		r.Len = binary.LittleEndian.Uint16(b[8:10])
		r.Pad = b[10] & 0x0f
		r.Outcome = b[10] >> 4
		r.Code = b[11]
	}
	return r
}

// HoleRecord makes a hole event of type typ recorded at µs at, for n records missing over
// [from, to) (µs on the same clock; from <= to <= at).
func HoleRecord(typ byte, n uint64, from, to, at int64) Record {
	back := min(max(at-from, 0), math.MaxUint32)
	end := min(max(at-to, 0)/1000, math.MaxUint16) // floor: the end moves later, never earlier
	return Record{Kind: KEvent, Idx: typ, Seq: uint32(min(n, math.MaxUint32)), B: uint32(back),
		H0: byte(end >> 8), H1: byte(end)}
}

// Hole returns the interval [from, to) a gap or resume event says nothing was recorded, in
// µs relative to the file's base (from may be negative); ok false for other records.
func (r *Record) Hole() (from, to int64, ok bool) {
	if r.Kind != KEvent || (r.Idx != EvGap && r.Idx != EvResume) {
		return 0, 0, false
	}
	t := int64(r.Time)
	return t - int64(r.B), t - 1000*(int64(r.H0)<<8|int64(r.H1)), true
}

// PutReport makes a report record from report packet rep: its counters, rep[1:7], which a
// tReport and fecfwd's longer tReportT (issue #62) share. The target metadata isn't recorded.
func PutReport(kind byte, rep []byte, t uint32) Record {
	var b [RecordLen]byte
	b[0] = kind
	copy(b[1:7], rep[1:7])
	binary.LittleEndian.PutUint32(b[12:16], t)
	return Get(b[:])
}

// ClassParts is how many records a class report takes.
const ClassParts = 5

// PutClasses makes the records of a class report (issue #82), to be written together: Idx = part.
// Parts 0-3 have two counters each (A, B), part 4 the generation (A) and sequence (B). H0:H1 (big
// endian) is the sender's mix in parts 0-3 (KClassRx only) and k in part 4.
func PutClasses(kind byte, k int, gen, seq uint32, c [8]uint32, mix [4]uint16) (r [ClassParts]Record) {
	for i := range r {
		r[i] = Record{Kind: kind, Idx: byte(i)}
		if i < 4 {
			r[i].Seq, r[i].B = c[2*i], c[2*i+1]
			r[i].H0, r[i].H1 = byte(mix[i]>>8), byte(mix[i])
		} else {
			r[i].Seq, r[i].B, r[i].H1 = gen, seq, byte(k)
		}
	}
	return
}

// ClassReader puts class reports back together from their records, in order.
type ClassReader struct {
	n        int
	K        int
	Gen, Seq uint32
	C        [8]uint32
	Mix      [4]uint16
}

// Add takes the next record of one of the two kinds; true: it completed a report. A report with a
// record missing (a trace gap) is left out.
func (c *ClassReader) Add(r *Record) bool {
	i := int(r.Idx)
	if i != 0 && i != c.n || i >= ClassParts {
		c.n = 0
		return false
	}
	c.n = i + 1
	h := uint16(r.H0)<<8 | uint16(r.H1)
	if i < 4 {
		c.C[2*i], c.C[2*i+1] = r.Seq, r.B
		c.Mix[i] = h
		return false
	}
	c.Gen, c.Seq, c.K, c.n = r.Seq, r.B, int(h), 0
	return true
}

// Header is the JSON header at the start of every file.
type Header struct {
	Version           int         `json:"version"`
	Role              string      `json:"role"`      // "client" or "server"
	Leg               string      `json:"leg"`       // stable leg ID (trace's leg)
	Dir               string      `json:"direction"` // "down" (server to client) or "up"
	Stream            string      `json:"stream"`    // "tx" or "rx"
	Host              string      `json:"host"`
	BootID            string      `json:"boot_id,omitempty"`
	PID               int         `json:"pid"`
	Start             string      `json:"process_start"`                 // RFC 3339, ns
	FEC               string      `json:"fec"`                           // fec
	Target            string      `json:"target"`                        // target, %
	ShortEps          string      `json:"short_eps,omitempty"`           // short-target, % (issue #31); empty: off
	Steer             bool        `json:"steer,omitempty"`               // steering (issue #82)
	FixedWireOverhead int         `json:"fixed_wire_overhead,omitempty"` // TUN protection overhead
	Obfs              bool        `json:"obfs"`                          // obfs in use
	PeerMax           int         `json:"peer_max,omitempty"`            // rx: the peer's max (issue #22): the reports sent leave out loss runs over twice this; 0: off, or see Learned
	Learned           *LearnedMax `json:"learned_peer_max,omitempty"`
	Local             string      `json:"local"`             // this end's socket address
	Remote            string      `json:"remote"`            // the other end: the server (client), or the client addr:port as seen (server)
	Session           uint64      `json:"session,omitempty"` // server: session number, unique within the process
	// Series is 0 for the stream a session starts with. A reload that changes a setting in this header
	// ends that and starts the next: a stream of its own, whose file is created before the change. What
	// it records begins with its open event.
	Series int `json:"series,omitempty"`
	Part   int `json:"part"` // 0, 1, ...: files of one stream, in order
	// PrevRecords, if not 0: the writer wrote every record of part Part-1, this many, before
	// creating this file. A copy of that part holding exactly this many whole records proves
	// recording up to this file's base (gaps and suspensions aside) even if its part-end event
	// was dropped; a truncated copy does not.
	PrevRecords uint64 `json:"prev_records,omitempty"`
	// The file's base: record times are µs after it. Both taken together.
	BaseWallNS int64 `json:"base_wall_ns"` // Unix ns
	BaseMonoUS int64 `json:"base_mono_us"` // µs on the process's monotonic trace clock
	// -debug pace-obs (VersionPace only): the pacer's setting, and that the stream holds pace records.
	Pace    *PaceConfig `json:"pace,omitempty"`
	PaceObs bool        `json:"pace_obs,omitempty"`
}

// LearnedMax is in the header of RX streams since issue #93, in place of PeerMax: the receiver goes
// by the peer's reports, so the limit can change. It is the one in force where this file starts, and
// EvPeerMax events change it.
type LearnedMax struct {
	Max     int    `json:"max"`     // as EvPeerMax A
	Changes uint32 `json:"changes"` // EvPeerMax events before this file, those not recorded included
}

// StreamID identifies the stream a file belongs to (all its parts share it).
func (h *Header) StreamID() string {
	id := fmt.Sprintf("%s/%s/%d", h.Host, h.Start, h.PID)
	if h.Session != 0 {
		id += fmt.Sprintf("/s%d", h.Session)
	}
	id += "/" + h.Stream
	if h.Series != 0 {
		id += fmt.Sprintf("/r%d", h.Series)
	}
	return id
}

// EncodeHeader returns the file prefix: magic, length, JSON.
func EncodeHeader(h *Header) []byte {
	j, err := json.Marshal(h)
	if err != nil {
		panic(err)
	}
	b := make([]byte, 0, 12+len(j))
	b = append(b, Magic...)
	b = binary.LittleEndian.AppendUint32(b, uint32(len(j)))
	return append(b, j...)
}

// File is one decoded trace file.
type File struct {
	Path    string
	Header  Header
	Records []Record
	Partial bool // ended in the middle of a record (crash)
}

// ErrNotTrace means the file doesn't start with the magic.
var ErrNotTrace = errors.New("not a fecfwd trace file")

// Reader reads a trace file record by record.
type Reader struct {
	Header Header
	r      *bufio.Reader
	buf    [RecordLen]byte
}

// NewReader reads the header from r.
func NewReader(r io.Reader) (*Reader, error) {
	br := bufio.NewReaderSize(r, 1<<20)
	var pre [12]byte
	if _, err := io.ReadFull(br, pre[:]); err != nil {
		return nil, ErrNotTrace
	}
	if string(pre[:8]) != Magic {
		return nil, ErrNotTrace
	}
	n := binary.LittleEndian.Uint32(pre[8:12])
	if n > 1<<20 {
		return nil, fmt.Errorf("trace header of %d bytes", n)
	}
	j := make([]byte, n)
	if _, err := io.ReadFull(br, j); err != nil {
		return nil, fmt.Errorf("trace header: %w", err)
	}
	rd := &Reader{r: br}
	if err := json.Unmarshal(j, &rd.Header); err != nil {
		return nil, fmt.Errorf("trace header: %w", err)
	}
	if err := rd.Header.Validate(); err != nil {
		return nil, fmt.Errorf("trace header: %w", err)
	}
	return rd, nil
}

// Next returns the next record; io.EOF at the end, io.ErrUnexpectedEOF for a partial last record.
func (rd *Reader) Next() (Record, error) {
	n, err := io.ReadFull(rd.r, rd.buf[:])
	if err != nil {
		if err == io.ErrUnexpectedEOF && n > 0 {
			return Record{}, io.ErrUnexpectedEOF
		}
		return Record{}, io.EOF
	}
	return Get(rd.buf[:]), nil
}

// ReadFile reads a whole trace file.
func ReadFile(path string) (*File, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	rd, err := NewReader(f)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	tf := &File{Path: path, Header: rd.Header}
	for {
		r, err := rd.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			tf.Partial = true
			break
		}
		if err := tf.Header.checkRecord(&r); err != nil {
			return nil, fmt.Errorf("%s: record %d: %w", path, len(tf.Records), err)
		}
		tf.Records = append(tf.Records, r)
	}
	return tf, nil
}

// KindName names a record kind.
func KindName(k byte) string {
	switch k {
	case KTxData:
		return "tx-data"
	case KTxParity:
		return "tx-parity"
	case KBatch:
		return "batch"
	case KBlockClose:
		return "block-close"
	case KAdapt:
		return "adapt"
	case KReportRx:
		return "report-rx"
	case KRxData:
		return "rx-data"
	case KRxParity:
		return "rx-parity"
	case KRxOther:
		return "rx-other"
	case KReportTx:
		return "report-tx"
	case KClassRx:
		return "class-rx"
	case KClassTx:
		return "class-tx"
	case KEvent:
		return "event"
	case KEnq:
		return "enq"
	case KRelease:
		return "release"
	case KSettle:
		return "settle"
	case KPhase:
		return "phase"
	}
	return fmt.Sprintf("kind-%#x", k)
}

// EventName names an event type.
func EventName(e byte) string {
	switch e {
	case EvOpen:
		return "open"
	case EvClose:
		return "close"
	case EvRestart:
		return "restart"
	case EvGap:
		return "gap"
	case EvSuspend:
		return "suspend"
	case EvResume:
		return "resume"
	case EvConfig:
		return "config"
	case EvPartEnd:
		return "part-end"
	case EvPaceClip:
		return "pace-clip"
	case EvPaceMark:
		return "pace-mark"
	case EvPeerMax:
		return "peer-max"
	case EvReload:
		return "reload"
	case EvPaceStop:
		return "pace-stop"
	}
	return fmt.Sprintf("event-%d", e)
}

// PhaseName names an encode-loop phase.
func PhaseName(p uint32) string {
	switch p {
	case PhWait:
		return "wait"
	case PhProc:
		return "proc"
	case PhRel:
		return "rel"
	case PhFlush:
		return "flush"
	case PhErrSleep:
		return "errsleep"
	}
	return fmt.Sprintf("phase-%d", p)
}

// RxName names an RX validation result.
func RxName(c byte) string {
	switch c {
	case RxOK:
		return "ok"
	case RxDup:
		return "dup"
	case RxStale:
		return "stale"
	case RxBad:
		return "bad"
	case RxUnwrapFailed:
		return "unwrap-failed"
	case RxOversize:
		return "oversize"
	}
	return fmt.Sprintf("rx-%d", c)
}
