// fectrace reads fecfwd's per-packet traces (its key trace, issue #14).
//
//	fectrace ls FILE...                 the streams in the files, with their spans and gaps
//	fectrace dump FILE                  one file's header and records, as text
//	fectrace join [flags] FILE...       pair the two ends of each direction and classify every packet
//	fectrace stats [flags] FILE...      join, plus a table per time window
//	fectrace floor [flags] FILE...      join, then replay it with a parity floor for short blocks
//
// join and stats take -pair TX=RX (repeatable; set IDs as printed by ls, or unique substrings),
// -grace (how long the receiver must still have been recording after a packet's expected arrival
// for its absence to count as lost) and -csv FILE (one row per packet sent). floor takes -n, the
// floors to try (issue #16: m = max(m, min(N, mmax)) for blocks shorter than k that have parity),
// -min, adaptive minimum targets to try with each (k:min:max; 0: as recorded), and -timeout, the
// sender's block-timeout, which -min needs to re-form zero-target blocks. -eps adds short-target goals to try with
// each (issue #31; %, 0: off): short blocks get at least the parity for that failed-block rate at
// the loss estimate the sender had at their close, from the reports it recorded. Those reports
// come from the recorded run: the replay can't show how extra parity would have changed them.
// With any -eps above 0, the per-leg totals add a table by block size.
//
//	fectrace ctl [flags] FILE...        join, then replay the adaptive controller over the recorded reports and check it
//	fectrace rise [flags] FILE...       per -episode: onset, first eligible loss sample, first full block at max (#33)
//	fectrace cap [flags] FILE...        forced parity in the episodes, the controller with other maxima, and the wire load (#33)
//	fectrace target [flags] FILE...     the controller with other loss targets: residual loss, wire, by block size, windows, runs (#36)
//	fectrace pacelat FILE...            traces with -debug pace-obs: each paced packet's wait split into ideal, service and writer parts (#44)
//
// ctl, rise and cap take -minpar (the sender's short-min; not in the header), -warm and -quiet (when a
// mid-session replay counts as in step). rise and cap take -episode FROM/TO (repeatable) and
// -min-shards; rise the -onset-* rule; cap -forced, -caps and -rise. target takes -targets,
// -maxes, -tie-shorteps, and -episode for per-episode totals. See the README.
package main

import (
	"bufio"
	"flag"
	"fmt"
	"os"
	"sort"
	"strconv"
	"strings"
	"time"

	tf "github.com/sharneng/fecfwd/internal/tracefmt"
	"github.com/sharneng/fecfwd/internal/tracejoin"
)

type multi []string

func (m *multi) String() string     { return strings.Join(*m, ",") }
func (m *multi) Set(s string) error { *m = append(*m, s); return nil }

func usage() {
	fmt.Fprintln(os.Stderr, "usage: fectrace ls|dump|join|stats|floor|pace|pacelat|ctl|rise|cap|target [flags] FILE...")
	os.Exit(2)
}

func main() {
	if len(os.Args) < 2 {
		usage()
	}
	cmd, args := os.Args[1], os.Args[2:]
	fs := flag.NewFlagSet(cmd, flag.ExitOnError)
	var pairs multi
	fs.Var(&pairs, "pair", "TX=RX: pair these sets (IDs from ls, or unique substrings); repeatable")
	grace := fs.Duration("grace", 2*time.Second, "receiver must have been recording this long after a packet's expected arrival to call it lost")
	csv := fs.String("csv", "", "write one row per packet sent to this file")
	window := fs.Duration("window", 10*time.Minute, "stats: window length")
	floors := fs.String("n", "0,1,2,3", "floor: parity floors to replay, comma-separated")
	timeout := fs.Duration("timeout", 4*time.Millisecond, "floor: the sender's block-timeout, for re-forming blocks under -min")
	mins := fs.String("min", "0", "floor: adaptive minimum targets to replay with each floor, comma-separated (0: as recorded)")
	epss := fs.String("eps", "0", "floor: short-target goals to replay with each, in %, comma-separated (0: off)")
	paceRate := &rateFlag{v: 500e6, set: true}
	fs.Var(paceRate, "pace", "pace: rate ceiling, bit/s, as fecfwd's key pace takes it (500M, 1.5G, 500000000)")
	paceDelay := fs.Duration("pace-delay", 100*time.Millisecond, "pace: queue-age bound")
	paceBurst := fs.Int("pace-burst", 16<<10, "pace: burst credit, bytes")
	paceMax := fs.Int("pace-max", 8<<20, "pace: queue-size bound, bytes")
	limit, spoke := &rateFlag{}, &rateFlag{}
	fs.Var(limit, "limit", "pace: count 10 ms bins above this rate, bit/s (default: the ceiling)")
	fs.Var(spoke, "spoke", "pace: with several legs, the rate of the link they share, bit/s: report time above it")
	minpar := fs.Int("minpar", 2, "ctl, rise, cap: the sender's short-min (not in the trace header)")
	quiet := fs.Duration("quiet", 10*time.Minute, "ctl, rise, cap: a mid-session replay is in step once its m matched the recording for this long")
	warm := fs.Duration("warm", 2*time.Minute, "ctl, rise, cap: a trace that starts mid-session is checked and replayed from this long after its first report")
	var episodes multi
	fs.Var(&episodes, "episode", "rise, cap: a loss episode, FROM/TO (RFC 3339, or TO as 15:04:05 on FROM's date); repeatable")
	onsetRise := fs.Float64("onset-rise", 10, "rise: an onset's 1 s loss is at least this many points above the span before")
	onsetRatio := fs.Float64("onset-ratio", 1.5, "rise: ... and at least this many times it")
	onsetBase := fs.Duration("onset-base", time.Minute, "rise: the span before an onset it is compared with")
	onsetPkts := fs.Int("onset-pkts", 10, "rise: an onset's 1 s has at least this many judged packets")
	onsetLead := fs.Duration("onset-lead", 30*time.Second, "rise: search for the onset from this long before an episode")
	minShards := fs.Int("min-shards", 100, "rise, cap: an eligible loss sample covers at least this many expected shards (and the -rise rule's samples)")
	caps := fs.String("caps", "20,25,30,40", "cap: controller maxima to replay, comma-separated (the recorded one, the control, is always replayed; each leg skips any below its min or with bk+m above 255)")
	forced := fs.String("forced", "20,25,30,40", "cap: parity counts to force on full blocks in the episodes' minutes")
	targets := fs.String("targets", "0.1,0.3,0.5,1,2", "target: loss targets to replay, % (the recorded one, the control, is always replayed)")
	maxes := fs.String("maxes", "", "target: maxima to replay each target with, comma-separated (empty: the recorded max)")
	tie := fs.Bool("tie-shorteps", false, "target: set each setting's short-target to its target (default: keep the recorded one)")
	riseAbove := fs.Float64("rise", 0, "cap: also replay each max with a faster rise: a sample of at least -min-shards shards this many points above the estimate sets it (0: off)")
	fs.Parse(args)
	files := fs.Args()
	if len(files) == 0 {
		usage()
	}
	var err error
	switch cmd {
	case "ls":
		err = ls(files)
	case "dump":
		err = dump(files)
	case "join", "stats":
		if *window <= 0 {
			err = fmt.Errorf("-window %v: want a positive duration", *window)
			break
		}
		err = join(files, pairs, *grace, *csv, cmd == "stats", *window, nil)
	case "floor":
		list := func(name, v string) []int {
			var out []int
			for _, f := range strings.Split(v, ",") {
				n, e := strconv.Atoi(strings.TrimSpace(f))
				if e != nil || n < 0 || n > 255 {
					fmt.Fprintf(os.Stderr, "fectrace: -%s %q\n", name, v)
					os.Exit(2)
				}
				out = append(out, n)
			}
			return out
		}
		var eps []float64
		for _, f := range strings.Split(*epss, ",") {
			v, e := strconv.ParseFloat(strings.TrimSpace(f), 64)
			if e != nil || v < 0 || v >= 100 {
				fmt.Fprintf(os.Stderr, "fectrace: -eps %q\n", *epss)
				os.Exit(2)
			}
			eps = append(eps, v/100)
		}
		err = join(files, pairs, *grace, *csv, false, *window, &replay{mins: list("min", *mins), ns: list("n", *floors), eps: eps, timeout: timeout.Microseconds()})
	case "ctl":
		var ls []*legRun
		ls, err = joinCtl(files, pairs, *grace, *minpar, *warm, *quiet)
		for _, l := range ls {
			fmt.Printf("== %s\n", l.name())
			printCheck(l)
		}
	case "rise", "cap", "target":
		o := burstOpts{lead: onsetLead.Microseconds(), minShards: *minShards, rise: *riseAbove / 100,
			onset: tracejoin.OnsetRule{Rise: *onsetRise / 100, Ratio: *onsetRatio, Base: onsetBase.Microseconds(), Pkts: *onsetPkts}}
		for _, e := range episodes {
			ep, e2 := tracejoin.ParseEpisode(e)
			if e2 != nil {
				fmt.Fprintln(os.Stderr, "fectrace:", e2)
				os.Exit(2)
			}
			o.episodes = append(o.episodes, ep)
		}
		ints := func(name, v string) []int {
			var out []int
			for _, f := range strings.Split(v, ",") {
				n, e := strconv.Atoi(strings.TrimSpace(f))
				if e != nil || n < 1 || n > 254 { // each leg checks its own bk+m ≤ 255
					fmt.Fprintf(os.Stderr, "fectrace: -%s %q\n", name, v)
					os.Exit(2)
				}
				out = append(out, n)
			}
			return out
		}
		o.caps, o.forced = ints("caps", *caps), ints("forced", *forced)
		switch cmd {
		case "rise":
			err = rise(files, pairs, *grace, *minpar, *warm, *quiet, o)
		case "target":
			var tg []float64
			for _, f := range strings.Split(*targets, ",") {
				v, e := strconv.ParseFloat(strings.TrimSpace(f), 64)
				if e != nil || v <= 0 || v >= 100 {
					fmt.Fprintf(os.Stderr, "fectrace: -targets %q\n", *targets)
					os.Exit(2)
				}
				tg = append(tg, v/100)
			}
			var mx []int
			if *maxes != "" {
				mx = ints("maxes", *maxes)
			}
			err = targetReplay(files, pairs, *grace, *minpar, *warm, *quiet, o, tg, mx, *tie)
		default:
			err = capReplay(files, pairs, *grace, *minpar, *warm, *quiet, o)
		}
	case "pacelat":
		err = paceLat(files)
	case "pace":
		if !limit.set {
			limit.v = paceRate.v
		}
		c, e := paceConfig(paceRate.v, *paceDelay, *paceBurst, *paceMax)
		if e != nil {
			fmt.Fprintln(os.Stderr, "fectrace:", e)
			os.Exit(2)
		}
		err = paceReplay(files, c, limit.v, spoke.v)
	default:
		usage()
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "fectrace:", err)
		os.Exit(1)
	}
}

func ts(us int64) string { return time.UnixMicro(us).UTC().Format("2006-01-02 15:04:05.000000") }

func ls(files []string) error {
	sets, err := tracejoin.Load(files)
	if err != nil {
		return err
	}
	for _, s := range sets {
		h := s.Header
		from, to := s.Span()
		n, gaps, partial := 0, 0, false
		for _, f := range s.Parts {
			n += len(f.Records)
			partial = partial || f.Partial
			for _, r := range f.Records {
				if _, _, ok := r.Hole(); ok || (r.Kind == tf.KEvent && r.Idx == tf.EvSuspend) {
					gaps++
				}
			}
		}
		fmt.Printf("%s\n  %s leg %s %s %s  local %s remote %s  fec %s\n  %s .. %s  %d part(s), %d records, %d gap/suspend",
			s.ID, h.Role, h.Leg, h.Dir, h.Stream, h.Local, h.Remote, h.FEC, ts(from), ts(to), len(s.Parts), n, gaps)
		if partial {
			fmt.Print(", partial last record")
		}
		fmt.Println()
	}
	return nil
}

func dump(files []string) error {
	w := bufio.NewWriter(os.Stdout)
	defer w.Flush()
	for _, p := range files {
		f, err := tf.ReadFile(p)
		if err != nil {
			return err
		}
		h := f.Header
		fmt.Fprintf(w, "# %s\n# %+v\n", p, h)
		base := h.BaseWallNS / 1000
		for _, r := range f.Records {
			fmt.Fprintf(w, "%s %-11s ", ts(base+int64(r.Time)), tf.KindName(r.Kind))
			switch r.Kind {
			case tf.KTxData, tf.KTxParity:
				out := "sent"
				if r.Outcome == tf.OutFailed {
					out = fmt.Sprintf("failed(%d)", r.Code)
				}
				fmt.Fprintf(w, "seq %d idx %d hdr %02x%02x len %d pad %d %s\n", r.Seq, r.Idx, r.H0, r.H1, r.Len, r.Pad, out)
			case tf.KRxData, tf.KRxParity, tf.KRxOther:
				fmt.Fprintf(w, "seq %d idx %d hdr %02x%02x len %d pad %d %s\n", r.Seq, r.Idx, r.H0, r.H1, r.Len, r.Pad, tf.RxName(r.Code))
			case tf.KBatch:
				fmt.Fprintf(w, "packets %d failed %d took %dµs\n", r.A(), r.Idx, r.B)
			case tf.KBlockClose:
				if r.H1 > 0 {
					fmt.Fprintf(w, "seq %d k %d m %d bound %d\n", r.Seq, r.Idx, r.H0, r.H1)
					break
				}
				fmt.Fprintf(w, "seq %d k %d m %d\n", r.Seq, r.Idx, r.H0)
			case tf.KAdapt:
				fmt.Fprintf(w, "m %d -> %d\n", r.H0, r.H1)
			case tf.KReportRx, tf.KReportTx:
				b := r.Report()
				fmt.Fprintf(w, "expected %d lost %d unrecovered %d (mod 2^16)\n",
					uint16(b[0])<<8|uint16(b[1]), uint16(b[2])<<8|uint16(b[3]), uint16(b[4])<<8|uint16(b[5]))
			case tf.KEnq:
				fmt.Fprintf(w, "+%03dns ordinal %d charge %d\n", r.Rem(), r.A(), r.B)
			case tf.KRelease:
				fmt.Fprintf(w, "+%03dns released to %d, escaped %d\n", r.Rem(), r.A(), r.B)
			case tf.KSettle:
				fmt.Fprintf(w, "+%03dns settled to %d took %dns flags %#x class %d\n", r.Rem(), r.A(), r.B, r.Idx&0x0f, r.Idx>>4)
			case tf.KPhase:
				fmt.Fprintf(w, "+%03dns %s b %d\n", r.Rem(), tf.PhaseName(r.A()), r.B)
			case tf.KEvent:
				if hf, ht, ok := r.Hole(); ok {
					fmt.Fprintf(w, "%s records %d missing %s .. %s\n", tf.EventName(r.Idx), r.A(), ts(base+hf), ts(base+ht))
					break
				}
				fmt.Fprintf(w, "%s a %d b %d\n", tf.EventName(r.Idx), r.A(), r.B)
			default:
				fmt.Fprintf(w, "%+v\n", r)
			}
		}
		if f.Partial {
			fmt.Fprintln(w, "# partial last record")
		}
	}
	return nil
}

// peerMaxNote says which loss the recorded reports leave out (issues #22 and #93): the loss
// fectrace shows comes from the packets and is complete. Empty if they leave none out.
func peerMaxNote(l tracejoin.PeerMaxLog) string {
	const whole = "; loss from packets is complete\n"
	if !l.Any() {
		return ""
	}
	if pm, ok := l.One(); ok {
		how := "ran with -peer-max"
		if l.Learned {
			how = "knew the sender's max,"
		}
		return fmt.Sprintf("   the receiver %s %d: its reports, and so the controller, leave out loss runs over %d packets", how, pm, 2*pm) + whole
	}
	var s []string
	for i, p := range l.Spans {
		if i == 6 && len(l.Spans) > 7 {
			s = append(s, fmt.Sprintf("and %d more changes", len(l.Spans)-i))
			break
		}
		what := "none"
		if p.Max > 0 {
			what = fmt.Sprintf("over %d packets", 2*p.Max)
		}
		s = append(s, fmt.Sprintf("%s from %s", what, clock(p.From)))
	}
	if l.Missed {
		s = append(s, "and changes that weren't recorded")
	}
	return "   what the receiver's reports, and so the controller, leave out CHANGED with what it knew of the sender: loss runs " + strings.Join(s, ", ") + whole
}

// peerMaxOther says which of the maxima to replay the recorded reports don't fit: a receiver that
// knew them would have left out other runs. Empty if none.
func peerMaxOther(l tracejoin.PeerMaxLog, maxes []int) string {
	pm, ok := l.One()
	if !ok {
		return "   NOTE: what the receiver left out of its reports changed during the capture, so no setting is replayed with one limit throughout: all but the control are APPROXIMATE\n"
	}
	var o []string
	for _, m := range maxes {
		if pm != 0 && m != pm {
			o = append(o, strconv.Itoa(m))
		}
	}
	if o == nil {
		return ""
	}
	return fmt.Sprintf("   NOTE: reports recorded with the sender's max taken as %d; for max %s the receiver would leave out other loss runs, so those replays are approximate\n", pm, strings.Join(o, ", "))
}

func pct(a, b int) string {
	if b == 0 {
		return "-"
	}
	return fmt.Sprintf("%.3f%%", 100*float64(a)/float64(b))
}

func pctf(a float64, b int) string {
	if b == 0 {
		return "-"
	}
	return fmt.Sprintf("%.3f%%", 100*a/float64(b))
}

// legTotal sums one leg's replays over its sessions, row by row: by setting (block size and
// max included) and model, not by position, since sessions of one leg can differ in fec and so
// in which settings they replay.
type legTotal struct {
	sessions int
	keys     []rowKey // in first-seen order
	rows     map[rowKey]tracejoin.FloorResult
	seen     map[rowKey]int // sessions that replayed the row
}

type rowKey struct {
	tracejoin.Setting
	Model tracejoin.Model
}

func (t *legTotal) add(fs []tracejoin.FloorResult) {
	if t.rows == nil {
		t.rows, t.seen = map[rowKey]tracejoin.FloorResult{}, map[rowKey]int{}
	}
	t.sessions++
	for _, f := range fs {
		s := f.Setting
		s.Est0 = 0 // where the estimator starts depends on fec and target, not on the setting
		k := rowKey{s, f.Model}
		if _, ok := t.rows[k]; !ok {
			t.keys = append(t.keys, k)
		}
		t.rows[k] = t.rows[k].Add(f)
		t.seen[k]++
	}
}

// mixedFEC says whether the leg's sessions replayed more than one block size or max.
func (t *legTotal) mixedFEC() bool {
	for _, k := range t.keys {
		if k.BK != t.keys[0].BK || k.Max != t.keys[0].Max {
			return true
		}
	}
	return false
}

// replay lists the settings fectrace floor tries: every minimum target with every floor.
type replay struct {
	mins, ns []int
	eps      []float64 // shares, not %
	timeout  int64     // µs
}

func (rp *replay) anyEps() bool {
	for _, e := range rp.eps {
		if e > 0 {
			return true
		}
	}
	return false
}

func join(files []string, explicit []string, grace time.Duration, csvPath string, stats bool, window time.Duration, floors *replay) (err error) {
	sets, err := tracejoin.Load(files)
	if err != nil {
		return err
	}
	pairs, probs, err := tracejoin.MakePairs(sets, explicit)
	if err != nil {
		return err
	}
	for _, p := range probs {
		fmt.Printf("PAIRING PROBLEM rx %s: %s\n", p.RX.ID, p.Reason)
		for _, c := range p.Candidates {
			fmt.Printf("  candidate tx %s\n", c)
		}
	}
	var cw *packetCSV
	if csvPath != "" {
		f, err := os.Create(csvPath)
		if err != nil {
			return err
		}
		defer f.Close()
		bw := bufio.NewWriter(f)
		if cw, err = newPacketCSV(bw); err != nil {
			return err
		}
		defer func() {
			ferr := cw.flush()
			if ferr == nil {
				ferr = bw.Flush()
			}
			if ferr != nil && err == nil {
				err = fmt.Errorf("-csv %s: %w", csvPath, ferr)
			}
		}()
	}
	totals := map[string]*legTotal{}
	var legs []string
	for _, p := range pairs {
		r := tracejoin.Join(p, grace.Microseconds())
		h := p.TX.Header
		how := "auto"
		if p.Explicit {
			how = "explicit"
		}
		fmt.Printf("\n== %s %s: tx %s\n   rx %s\n   paired %s, %.2f%% of RX IDs verified\n", h.Leg, h.Dir, p.TX.ID, p.RX.ID, how, 100*p.Coverage)
		sent := len(r.Packets)
		judged := r.Count[tracejoin.Delivered] + r.Count[tracejoin.Late] + r.Count[tracejoin.Lost]
		fmt.Printf("   packets sent %d: delivered %d, late %d (data forwarded %d), lost %d, send-failed %d, unknown %d\n",
			sent, r.Count[0], r.Count[1], r.LateData, r.Count[2], r.Count[3], r.Count[4])
		fmt.Printf("   line loss %s of %d judged (data %s); dups %d, rx unmatched %d, rx bad %d\n",
			pct(r.Count[tracejoin.Lost], judged), judged,
			pct(r.Data[tracejoin.Lost], r.Data[0]+r.Data[1]+r.Data[2]), r.Dups, r.Unmatch, r.Bad)
		fmt.Printf("   after FEC: %d of %d data unrecovered (%s) in %d of %d judged blocks\n",
			r.DataUnrecovered, r.DataJudged, pct(r.DataUnrecovered, r.DataJudged), r.BlocksLost, r.Blocks)
		var lens []int
		for l := range r.Runs {
			lens = append(lens, l)
		}
		sort.Ints(lens)
		buckets := []struct {
			name   string
			lo, hi int
		}{{"1", 1, 1}, {"2", 2, 2}, {"3", 3, 3}, {"4-7", 4, 7}, {"8-15", 8, 15}, {"16-63", 16, 63}, {"64+", 64, 1 << 30}}
		fmt.Print("   loss runs:")
		for _, b := range buckets {
			n := 0
			for _, l := range lens {
				if l >= b.lo && l <= b.hi {
					n += r.Runs[l]
				}
			}
			fmt.Printf(" %s:%d", b.name, n)
		}
		fmt.Printf(" (longest %d)\n", r.MaxRun)
		v := r.DelayVariation()
		q := func(f float64) string {
			if len(v) == 0 {
				return "-"
			}
			return fmt.Sprintf("%.1fms", float64(v[min(int(f*float64(len(v))), len(v)-1)])/1000)
		}
		fmt.Printf("   delay floor %.1fms (clock offset + path), drift %.1f ppm; variation p50 %s p99 %s p99.9 %s max %s (grace %s)\n",
			float64(r.MinDelay)/1000, r.DriftPPM, q(0.5), q(0.99), q(0.999), q(1), grace)
		fmt.Printf("   reports sent %d, received by sender %d, m changes %d; gaps tx %d rx %d\n",
			r.Reports, r.ReportsRx, r.Adapts, r.TXGaps, r.RXGaps)
		fmt.Print(peerMaxNote(r.PeerMax()))
		if stats {
			fmt.Printf("   %-26s %9s %9s %9s %9s %10s %10s %6s\n", "window (UTC)", "sent", "lost", "unknown", "late", "loss", "unrecov", "run")
			ws, err := r.Windows(window.Microseconds())
			if err != nil {
				return fmt.Errorf("%s: %v", h.Leg, err)
			}
			for _, w := range ws {
				s := 0
				for _, c := range w.Count {
					s += c
				}
				jd := w.Count[0] + w.Count[1] + w.Count[2]
				fmt.Printf("   %-26s %9d %9d %9d %9d %10s %10s %6d\n", ts(w.From), s, w.Count[2], w.Count[4], w.Count[1],
					pct(w.Count[2], jd), pct(w.DataUnrecov, w.DataJudged), w.MaxRun)
			}
		}
		if floors != nil {
			fs, err := floor(r, h.FEC, h.Target, floors)
			if err != nil {
				return err
			}
			lk := h.Leg + " " + h.Dir
			if totals[lk] == nil {
				legs = append(legs, lk)
				totals[lk] = &legTotal{}
			}
			totals[lk].add(fs)
		}
		if cw != nil {
			if err := cw.write(h.Leg, h.Dir, r); err != nil {
				return err
			}
		}
	}
	for _, lk := range legs {
		lt := totals[lk]
		fmt.Printf("\n== %s: parity floor replay, total of %d session(s)\n", lk, lt.sessions)
		floorHeader()
		mixed := lt.mixedFEC()
		for _, key := range lt.keys {
			floorRow(lt.rows[key])
			if n := lt.seen[key]; mixed || n < lt.sessions {
				fmt.Printf("         ^ fec %d:..:%d, %d of %d sessions\n", key.BK, key.Max, n, lt.sessions)
			}
		}
		if floors.anyEps() {
			var rows []tracejoin.FloorResult
			for _, key := range lt.keys {
				rows = append(rows, lt.rows[key])
			}
			byK(rows)
		}
	}
	if len(probs) > 0 {
		return fmt.Errorf("%d pairing problem(s)", len(probs))
	}
	return nil
}

// floor prints the replay of r for each setting in rp, under each model, and returns the rows.
func floor(r *tracejoin.Result, fec, target string, rp *replay) ([]tracejoin.FloorResult, error) {
	bk, mmax, err := tracejoin.ParseFEC(fec)
	if err != nil {
		return nil, err
	}
	est0, err := tracejoin.StartEstimate(fec, target)
	if err != nil {
		return nil, err
	}
	fmt.Printf("   parity floor replay, fec %s. Added packets are MODELED, not observed: both-lost and either-lost\n", fec)
	fmt.Printf("   judge them by their two neighbours; chain continues a loss chain measured per minute over\n")
	fmt.Printf("   back-to-back recorded packets (expected values; fallback: blocks with too few transitions to estimate it,\n")
	fmt.Printf("   whose added packets count as lost). Under -min, zero-target blocks are re-formed as the encoder would.\n")
	if fit := tracejoin.Floor(r, tracejoin.Setting{BK: bk, Max: mmax}, tracejoin.Chain).Fit; true {
		fmt.Printf("   chain fit over the session: P(lost after lost) %.3f (%d transitions), P(lost after delivered) %.4f (%d)\n",
			fit.AfterLost, fit.LostN, fit.AfterOK, fit.OKN)
	}
	floorHeader()
	var out []tracejoin.FloorResult
	adaptive := strings.Count(fec, ":") == 2
	for _, lo := range rp.mins {
		if lo > 0 && !adaptive {
			fmt.Printf("   -min %d: skipped, fec %s isn't adaptive\n", lo, fec)
			continue
		}
		for _, n := range rp.ns {
			for _, eps := range rp.eps {
				if eps > 0 && !adaptive {
					fmt.Printf("   -eps %g: skipped, fec %s isn't adaptive\n", 100*eps, fec)
					continue
				}
				s := tracejoin.Setting{BK: bk, Max: mmax, Min: lo, N: n, Timeout: rp.timeout, Eps: eps, Est0: est0}
				none := lo == 0 && n == 0 && eps == 0
				for _, m := range []tracejoin.Model{tracejoin.BothLost, tracejoin.Chain, tracejoin.EitherLost} {
					f := tracejoin.Floor(r, s, m)
					if none && (f.Unrecovered != float64(r.DataUnrecovered) || f.BlocksLost != float64(r.BlocksLost)) {
						return nil, fmt.Errorf("replay with min 0, N 0 disagrees with the join: %+v", f)
					}
					floorRow(f)
					out = append(out, f)
					if none {
						break // nothing is added: every model agrees
					}
				}
			}
		}
	}
	return out, nil
}

func floorHeader() {
	fmt.Printf("   %3s %3s %6s %-11s %9s %9s %9s %12s %12s %14s %11s %7s %8s\n", "min", "N", "eps", "model", "blocks", "short", "raised",
		"parity/data", "added/data", "unrecovered", "failed blk", "saved", "fallback")
}

func floorRow(f tracejoin.FloorResult) {
	share := func(a int64) string {
		if f.DataBytes == 0 {
			return "-"
		}
		return fmt.Sprintf("%.3f%%", 100*float64(a)/float64(f.DataBytes))
	}
	fb := "-"
	if f.Model == tracejoin.Chain {
		fb = fmt.Sprint(f.Fallback)
	}
	fmt.Printf("   %3d %3d %6s %-11s %9d %9d %9d %12s %12s %7.0f %6s %11.0f %7.0f %8s\n", f.Min, f.N, epsStr(f.Eps), f.Model, f.Blocks, f.Short, f.Raised,
		share(f.ParityBytes), share(f.AddedBytes), f.Unrecovered, pctf(f.Unrecovered, f.DataJudged), f.BlocksLost, f.Saved, fb)
}

func epsStr(e float64) string {
	if e == 0 {
		return "-"
	}
	return fmt.Sprintf("%g%%", 100*e)
}

// byK prints the replays by block size, chain model only: blocks, raised, failed blocks and
// unrecovered data as replayed, added bytes; then the same for the blocks that closed with a
// live estimate (est), next to what the loss model expects for them at that estimate.
func byK(fs []tracejoin.FloorResult) {
	fmt.Println("   by block size, chain model. est: blocks with the sender's live estimate at close; exp: the loss model's expectation for them.")
	for _, f := range fs {
		if f.Model != tracejoin.Chain && !(f.Min == 0 && f.N == 0 && f.Eps == 0) {
			continue
		}
		fmt.Printf("   min %d N %d eps %s\n", f.Min, f.N, epsStr(f.Eps))
		fmt.Printf("   %4s %9s %9s %9s %9s %11s | %9s %9s %10s %9s %10s\n", "k", "blocks", "raised", "failed", "unrecov", "added/data",
			"est", "failed", "exp failed", "unrecov", "exp unrec")
		for k, s := range f.ByK {
			if s.Blocks == 0 {
				continue
			}
			added := "-"
			if f.DataBytes > 0 {
				added = fmt.Sprintf("%.3f%%", 100*float64(s.AddedBytes)/float64(f.DataBytes))
			}
			fmt.Printf("   %4d %9d %9d %9s %9s %11s | %9d %9s %10s %9s %10s\n", k, s.Blocks, s.Raised,
				pctf(s.BlocksLost, s.Blocks), pctf(s.Unrecovered, s.Data), added,
				s.Estimated, pctf(s.EstBlocksLost, s.Estimated), pctf(s.ExpFailed, s.Estimated),
				pctf(s.EstUnrec, s.EstData), pctf(s.ExpUnrec, s.EstData))
		}
	}
}
