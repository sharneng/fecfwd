package tracejoin

import (
	"fmt"
	"sort"
	"strconv"
	"strings"
	"time"

	fm "github.com/sharneng/fecfwd/internal/fecmodel"
)

// A replay of fecfwd's adaptive controller (adapt.go) over the loss reports a sender received
// (issue #33): the same estimator (fecmodel.Feedback), pick, burst floor or steering correction
// (fecmodel.Steer), report-gap rule and
// short-target bound, so the m it gives each recorded block can be checked against the trace's
// KAdapt and block-close records before it is run with other settings. fecfwd's own tests check
// it against adapt.go on the same reports.

// The controller's constants (adapt.go).
const (
	ctlFloorDecay    = 10 * time.Second
	ctlFloorWindow   = 10000
	ctlFloorEvidence = 20
)

// CtlConfig is a sender's adaptive setting: fec BK:Min:Max, target (a share), short-min, and
// short-target (a share, 0: off). Rise, if set, is a what-if rule for a faster rise.
type CtlConfig struct {
	BK, Min, Max, MinPar int
	Target, Eps          float64
	Steer                bool // steering (issue #82), from the trace header
	Rise                 Rise
	// Rec, if set, is the recorded setting when this one is a what-if (issue #36). A seeded
	// replay takes the estimate the recorded controller is seeded with (it doesn't depend on the
	// setting) and picks its own m from it. A replay from the session's start doesn't use it.
	Rec *CtlConfig
}

// Variant is c with the loss target, the short-target goal (shares; eps 0: off) and max
// overridden: the target sizes parity from the estimate and sets the burst floor's threshold.
// A seeded replay of it starts from c's seed estimate.
func (c CtlConfig) Variant(target, eps float64, mmax int) CtlConfig {
	v := c
	if c.Rec == nil {
		v.Rec = &c
	}
	v.Target, v.Eps, v.Max = target, eps, mmax
	return v
}

// Rise is a what-if rule (issue #33): a loss sample covering at least MinShards expected shards
// whose loss is above the estimate by at least Above sets the estimate to that loss. Above 0: off.
type Rise struct {
	MinShards int
	Above     float64
}

func (r Rise) String() string {
	if r.Above <= 0 {
		return "-"
	}
	return fmt.Sprintf("+%g pts over %d", 100*r.Above, r.MinShards)
}

// ConfigFrom reads a sender's setting from its trace header values (fec, target and short-target
// in %) and its short-min (not in the header).
func ConfigFrom(fec, target, shortEps string, minpar int) (CtlConfig, error) {
	f := strings.Split(fec, ":")
	if len(f) != 3 {
		return CtlConfig{}, fmt.Errorf("fec %q: not adaptive", fec)
	}
	var c CtlConfig
	var err [5]error
	c.BK, err[0] = strconv.Atoi(f[0])
	c.Min, err[1] = strconv.Atoi(f[1])
	c.Max, err[2] = strconv.Atoi(f[2])
	c.Target, err[3] = strconv.ParseFloat(target, 64)
	if shortEps != "" {
		c.Eps, err[4] = strconv.ParseFloat(shortEps, 64)
	}
	for _, e := range err {
		if e != nil {
			return CtlConfig{}, fmt.Errorf("fec %q target %q short-target %q: %v", fec, target, shortEps, e)
		}
	}
	c.Target /= 100
	c.Eps /= 100
	c.MinPar = minpar
	return c, nil
}

// Ctl is the controller's state. Times are µs (wall, as in the join).
type Ctl struct {
	cfg  CtlConfig
	pmax []float64
	tbl  fm.ShortTable

	Cur        int
	last       int64 // last report; 0: none yet
	fb         *fm.Feedback
	steer      *fm.Steer // nil: the burst floor
	classes    fm.Classes
	shortSteer fm.ShortSteer
	floor      int
	floorAt    int64
	uAcc, dAcc float64
	short      *shortBounds // the short-target bounds; nil: no valid estimate
	shortAt    int64
	shortOwn   int64 // adapt's shortTable.own, in µs
}

// NewCtl is the controller as fecfwd starts it: at the parity halfway between min and max,
// with the loss estimate that parity is sized for.
func NewCtl(c CtlConfig) *Ctl {
	a := &Ctl{cfg: c, pmax: lossTable(c.BK, c.Max, c.Target), floor: c.Min}
	if c.Steer {
		a.steer = &fm.Steer{Goal: c.Target, Min: c.Min, Max: c.Max}
	}
	if c.Eps > 0 {
		a.tbl = fm.NewShortTable(c.BK, c.Max, c.Eps)
		a.shortSteer.Goal = c.Eps
	}
	mid := (c.Min + c.Max + 1) / 2
	a.Cur = mid
	a.fb = fm.NewFeedback(a.pmax[mid])
	return a
}

// Seed starts a controller mid-session, when the trace doesn't begin at the session's start: at
// parity cur, with the estimate halfway into the loss range that parity covers, and the floor at
// min. The rest of the state is unknown; a warm-up has to show it no longer matters.
// With a recorded setting (CtlConfig.Rec), the estimate is the recorded controller's, and m is
// picked from it.
func (a *Ctl) Seed(cur int) {
	if r := a.cfg.Rec; r != nil {
		a.fb.Est = seedEst(*r, lossTable(r.BK, r.Max, r.Target), cur)
		a.Cur = a.pick(a.fb.Est)
		return
	}
	a.Cur = min(max(cur, a.cfg.Min), a.cfg.Max)
	a.fb.Est = seedEst(a.cfg, a.pmax, cur)
}

// seedEst is the estimate a controller with setting c and loss table pmax is seeded with at
// parity cur: halfway into the loss range cur covers, or above max's by as much again.
func seedEst(c CtlConfig, pmax []float64, cur int) float64 {
	cur = min(max(cur, c.Min), c.Max)
	lo := 0.0
	if cur > c.Min {
		lo = pmax[cur-1]
	}
	hi := pmax[cur]
	if cur == c.Max {
		hi = min(1, 2*pmax[cur]-lo)
	}
	return (lo + hi) / 2
}

// lossTable is, per m, the largest loss at which a full block keeps residual loss within target.
func lossTable(bk, mmax int, target float64) []float64 {
	p := make([]float64, mmax+1)
	for m := range p {
		p[m] = fm.MaxLoss(func(x float64) float64 { return fm.Residual(bk, m, x) }, target)
	}
	return p
}

// Est is the loss estimate.
func (a *Ctl) Est() float64 { return a.fb.Est }

func (a *Ctl) pick(p float64) int {
	for m := a.cfg.Min; m < a.cfg.Max; m++ {
		if a.pmax[m] >= p {
			return m
		}
	}
	return a.cfg.Max
}

// Sample is what one report did to the controller: the loss sample it carried (if any), the
// estimate before and after, and whether the Rise rule fired.
type Sample struct {
	At                  int64
	Sample              bool
	De                  int
	P                   float64
	EstBefore, EstAfter float64
	Old, New            int // m
	Rose                bool
}

// Report takes a report received at t (µs).
func (a *Ctl) Report(rp ReportRx) Sample {
	t := rp.At
	now := time.UnixMicro(t)
	a.last = t
	for _, c := range rp.Classes {
		a.classes.Report(c.R, a.cfg.BK, c.Mix, time.UnixMicro(c.At))
	}
	s := Sample{At: t, EstBefore: a.fb.Est, Old: a.Cur, New: a.Cur}
	de, du, sample := a.fb.Report(rp.E, rp.L, rp.U, now)
	if a.cfg.Eps > 0 && !a.fb.Valid() {
		a.short = nil
	}
	if !sample {
		if a.cfg.Eps > 0 && a.short != nil {
			switch {
			case a.shortOwn != 0 && !a.classes.Fresh(now):
				a.publish(a.fb.Est, false, t)
			case a.shortOwn != 0:
				a.shortOwn = a.classes.Last().UnixMicro()
			}
			a.shortAt = t
		}
		s.EstAfter = a.fb.Est
		return s
	}
	s.Sample, s.De, s.P = true, de, a.fb.P
	if r := a.cfg.Rise; r.Above > 0 && de >= r.MinShards && s.P >= s.EstBefore+r.Above && s.P > a.fb.Est {
		a.fb.Est = s.P
		s.Rose = true
	}
	cur := a.Cur
	p := a.fb.Est
	c, own := a.classes.Take(now)
	own = own && a.steer != nil && a.cfg.Eps > 0
	if own {
		a.Cur = a.steer.Next(a.pick(p), c.FullData, c.FullLost, now)
		a.shortSteer.Next(c)
		p = a.shortSteer.Loss(p)
	} else if a.steer != nil {
		a.Cur = a.steer.Next(a.pick(a.fb.Est), fm.Data(de, rp.Share, a.cfg.BK, cur), float64(du), now)
	} else {
		a.judgeFloor(cur, float64(de)*float64(a.cfg.BK)/float64(a.cfg.BK+cur), float64(du), t)
		a.Cur = max(a.pick(a.fb.Est), a.floor)
	}
	if a.cfg.Eps > 0 {
		a.publish(p, own, t)
	}
	s.New, s.EstAfter = a.Cur, a.fb.Est
	return s
}

// shortBounds is the short-target bound per short block size, and without the short blocks' own
// correction, for when that has gone stale (adapt's shortTable.m and plain).
type shortBounds struct{ m, plain [256]uint8 }

// at is the bound at t for k data packets; own is when the class report it rests on came, 0: none.
func (b *shortBounds) at(k int, own, t int64) int {
	if own != 0 && t-own > fm.ReportsLost.Microseconds() {
		return int(b.plain[k])
	}
	return int(b.m[k])
}

// publish is adapt.publishShort.
func (a *Ctl) publish(p float64, own bool, t int64) {
	var m shortBounds
	for k := 1; k < a.cfg.BK; k++ {
		m.m[k], m.plain[k] = uint8(a.tbl.Min(k, p)), uint8(a.tbl.Min(k, a.fb.Est))
	}
	a.short, a.shortAt, a.shortOwn = &m, t, 0
	if own {
		a.shortOwn = a.classes.Last().UnixMicro()
	}
}

// ShortAlone is adapt.shortAlone: whether a short block gets parity at t although the target is 0.
func (a *Ctl) ShortAlone(t int64) bool {
	return a.shortOwn != 0 && t-a.shortOwn <= fm.ReportsLost.Microseconds() && a.ShortBound(a.cfg.BK-1, t) > 0
}

// judgeFloor is adapt.judgeFloor.
func (a *Ctl) judgeFloor(cur int, data, unrec float64, t int64) {
	a.dAcc += data
	a.uAcc += unrec
	if a.uAcc > a.cfg.Target*a.dAcc && (a.dAcc >= ctlFloorWindow || a.uAcc >= ctlFloorEvidence) {
		a.floor = min(max(a.floor, cur+1), a.cfg.Max)
		a.floorAt = t
		a.uAcc, a.dAcc = 0, 0
	} else if a.dAcc >= ctlFloorWindow {
		a.uAcc, a.dAcc = 0, 0
		if a.floor > a.cfg.Min && t-a.floorAt >= ctlFloorDecay.Microseconds() {
			a.floor--
			a.floorAt = t
		}
	}
}

// Target is the m for a block opened at open, read now: max if no report came within
// ReportsLost of open (adapt.target).
func (a *Ctl) Target(open int64) int {
	if a.last == 0 || open-a.last > fm.ReportsLost.Microseconds() {
		return a.cfg.Max
	}
	return a.Cur
}

// ShortBound is the short-target bound for a short block of k data packets closed at t.
func (a *Ctl) ShortBound(k int, t int64) int {
	if a.short == nil || k < 1 || k >= a.cfg.BK || t-a.shortAt > fm.ReportsLost.Microseconds() {
		return 0
	}
	return a.short.at(k, a.shortOwn, t)
}

// ParityCount is fecfwd's parityCount: ⌈t·k/bk⌉ for target t, and for a short block at least
// min(n, mmax).
func ParityCount(t, k, bk, n, mmax int) int {
	if t <= 0 {
		return 0
	}
	m := (t*k + bk - 1) / bk
	if k < bk {
		m = max(m, min(n, mmax))
	}
	return m
}

// CtlRun is a controller replayed over a trace's reports: its state after each report.
type CtlRun struct {
	Cfg     CtlConfig
	Samples []Sample // one per report, in order
	cur     []uint8
	bound   []shortBounds // published tables
	bIdx    []int32       // per report: index into bound, -1: none
	bAt     []int64       // per report: when the table in force was last published or confirmed
	bOwn    []int64       // per report: when the class report it rests on came, 0: none (adapt.shortAlone)
}

// RunCtl replays the controller with setting c over r's reports. With seed < 0 it starts as
// fecfwd starts a session; else mid-session at parity seed (Ctl.Seed).
func RunCtl(r *Result, c CtlConfig, seed int) *CtlRun {
	a := NewCtl(c)
	if seed >= 0 {
		a.Seed(seed)
	}
	run := &CtlRun{Cfg: c}
	var lastTab *shortBounds
	for _, rp := range r.ReportLog {
		s := a.Report(rp)
		run.Samples = append(run.Samples, s)
		run.cur = append(run.cur, uint8(a.Cur))
		switch {
		case a.short == nil:
			run.bIdx = append(run.bIdx, -1)
		default:
			if a.short != lastTab {
				run.bound = append(run.bound, *a.short)
				lastTab = a.short
			}
			run.bIdx = append(run.bIdx, int32(len(run.bound)-1))
		}
		run.bAt = append(run.bAt, a.shortAt)
		run.bOwn = append(run.bOwn, a.shortOwn)
	}
	return run
}

// at is the index of the last report at or before t, -1 if none.
func (c *CtlRun) at(t int64) int {
	return sort.Search(len(c.Samples), func(i int) bool { return c.Samples[i].At > t }) - 1
}

// CurAt is the controller's m after the reports up to t (-1 before the first).
func (c *CtlRun) CurAt(t int64) int {
	i := c.at(t)
	if i < 0 {
		return -1
	}
	return int(c.cur[i])
}

// TargetAt is the controller's target for a block opened at open and closed at close (as Block
// reads it): max if no report came within ReportsLost of open; -1 before the first report.
func (c *CtlRun) TargetAt(open, close int64) int {
	i := c.at(close)
	switch {
	case i < 0:
		return -1
	case open-c.Samples[i].At > fm.ReportsLost.Microseconds():
		return c.Cfg.Max
	}
	return int(c.cur[i])
}

// Block is the m the controller gives a block of k data packets opened at open and closed at
// close, as fecfwd's encoder does it: no parity if the target was 0 when it opened (for a
// short block: and class reports don't give it its own); else
// parityCount at the target read at close (stale by the open time), and for a short block at
// least the short-target bound fresh at close. ok is false before the first report.
func (c *CtlRun) Block(k int, open, close int64) (m, bound int, noPar, ok bool) {
	io, ic := c.at(open), c.at(close)
	if io < 0 || ic < 0 {
		return 0, 0, false, false
	}
	lost := fm.ReportsLost.Microseconds()
	tAt := func(i int, from int64) int {
		if from-c.Samples[i].At > lost {
			return c.Cfg.Max
		}
		return int(c.cur[i])
	}
	boundAt := func(i, k int, t int64) int {
		if b := c.bIdx[i]; b >= 0 && t-c.bAt[i] <= lost && k >= 1 {
			return c.bound[b].at(k, c.bOwn[i], t)
		}
		return 0
	}
	alone := func(i int, t int64) bool {
		return c.bOwn[i] != 0 && t-c.bOwn[i] <= lost && boundAt(i, c.Cfg.BK-1, t) > 0
	}
	zero := tAt(io, open) == 0
	if zero && !alone(io, open) {
		return 0, 0, true, true
	}
	t := tAt(ic, open)
	m = ParityCount(t, k, c.Cfg.BK, c.Cfg.MinPar, c.Cfg.Max)
	if t > 0 && k < c.Cfg.BK && c.Cfg.Eps > 0 {
		bound = boundAt(ic, k, close)
		m = max(m, bound)
	} else if k < c.Cfg.BK && (zero || alone(ic, close)) {
		bound = boundAt(ic, k, close)
		m = max(1, min(c.Cfg.MinPar, c.Cfg.Max), bound)
	}
	return m, bound, false, true
}

// CtlCheck compares a replayed controller with the recorded one from Sync: its m after every
// report against the m the KAdapt records give, and the m and bound of every block closed against
// the block-close records. A replay that starts mid-session (seeded) is synced from the first
// report, at least Warm µs in, after which its m matched the recording for Quiet µs; from the
// session's start it is synced from its first report.
type CtlCheck struct {
	Warm, Quiet, Sync           int64
	Reports, ReportsMatch       int
	Changes, ChangesMatch       int // recorded m changes, and those the replay made at the same report
	Closes, CloseM, CloseBound  int // blocks checked; m right; bound right
	BoundN, BoundMatch          int // closes where either bound is above 0, and those that agree
	FirstMismatch, LastMismatch int64
}

// Validated says whether the replay reproduces the recording well enough to run what-ifs:
// from Sync, at least share of reports' m, of recorded m changes, of block closes' m, and of
// the closes where a short-target bound applies (either side above 0) agree. A run with no recorded
// changes or no bounds passes those parts.
func (c CtlCheck) Validated(share float64) bool {
	ok := func(n, of int) bool { return float64(n) >= share*float64(of) }
	return c.Sync != 0 && c.Reports > 0 && c.Closes > 0 &&
		ok(c.ReportsMatch, c.Reports) && ok(c.ChangesMatch, c.Changes) &&
		ok(c.CloseM, c.Closes) && ok(c.BoundMatch, c.BoundN)
}

// Check compares run with the recording in r. With warm < 0 the replay started at the session's
// start and is checked from its first report; else it is checked from its sync point.
func Check(r *Result, run *CtlRun, opens map[uint32]int64, warm, quiet int64) CtlCheck {
	ck := CtlCheck{Warm: warm, Quiet: quiet}
	if len(run.Samples) == 0 {
		return ck
	}
	// Recorded m at time t: the last KAdapt at or before t (records are written right after the
	// report that caused them), else the first one's old m.
	al := r.AdaptLog
	recAt := func(t int64) int {
		i := sort.Search(len(al), func(i int) bool { return al[i].At > t }) - 1
		if i < 0 {
			if len(al) == 0 {
				return -1
			}
			return int(al[0].Old)
		}
		return int(al[i].New)
	}
	// A KAdapt record lands a few µs after its report's record: compare each report with the
	// state just before the next one.
	match := make([]bool, len(run.Samples))
	for i, s := range run.Samples {
		next := s.At + 1000
		if i+1 < len(run.Samples) {
			next = min(next, run.Samples[i+1].At-1)
		}
		match[i] = recAt(next) == int(run.cur[i])
	}
	if warm < 0 {
		ck.Sync = run.Samples[0].At
	} else {
		// The first report from warm on with no mismatch in the quiet span after it.
		bad := len(run.Samples) // index of the next mismatch at or after i
		for i := len(run.Samples) - 1; i >= 0; i-- {
			if !match[i] {
				bad = i
			}
			s := run.Samples[i]
			if s.At < run.Samples[0].At+warm {
				break
			}
			if bad == len(run.Samples) || run.Samples[bad].At > s.At+quiet {
				ck.Sync = s.At
			}
		}
	}
	if ck.Sync == 0 {
		return ck
	}
	mis := func(t int64) {
		if ck.FirstMismatch == 0 {
			ck.FirstMismatch = t
		}
		ck.LastMismatch = t
	}
	for i, s := range run.Samples {
		if s.At < ck.Sync {
			continue
		}
		ck.Reports++
		if match[i] {
			ck.ReportsMatch++
		} else {
			mis(s.At)
		}
	}
	for _, a := range al {
		if a.At < ck.Sync {
			continue
		}
		ck.Changes++
		i := run.at(a.At)
		if i >= 0 && run.Samples[i].Old == int(a.Old) && run.Samples[i].New == int(a.New) {
			ck.ChangesMatch++
		}
	}
	for _, c := range r.CloseLog {
		open, ok := opens[c.Seq]
		if !ok || open < ck.Sync {
			continue
		}
		m, b, _, ok := run.Block(int(c.K), open, c.At)
		if !ok {
			continue
		}
		ck.Closes++
		if m == int(c.M) {
			ck.CloseM++
		} else {
			mis(c.At)
		}
		if b == int(c.Bound) {
			ck.CloseBound++
		}
		if b > 0 || c.Bound > 0 {
			ck.BoundN++
			if b == int(c.Bound) {
				ck.BoundMatch++
			}
		}
	}
	return ck
}

// Opens gives each block's open time: its first data packet's send time.
func Opens(r *Result) map[uint32]int64 {
	o := make(map[uint32]int64, len(r.CloseLog))
	for i := range r.Packets {
		p := &r.Packets[i]
		if p.Parity {
			continue
		}
		if t, ok := o[p.Seq]; !ok || p.TX < t {
			o[p.Seq] = p.TX
		}
	}
	return o
}

// SeedFrom is the parity to seed a mid-session replay with: the old m of the first KAdapt record
// if one comes before any full block closes, else the m of the first full block.
func SeedFrom(r *Result, bk int) int {
	first := int64(-1)
	if len(r.AdaptLog) > 0 {
		first = r.AdaptLog[0].At
	}
	for _, c := range r.CloseLog {
		if first >= 0 && c.At >= first {
			break
		}
		if int(c.K) == bk {
			return int(c.M)
		}
	}
	if first >= 0 {
		return int(r.AdaptLog[0].Old)
	}
	return -1
}
