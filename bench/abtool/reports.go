package main

// reports compares, run by run, the two labels of ab.sh's reports-<profile> scenarios (issue #93):
// "leave", where each end leaves the long loss runs out of its loss reports, and "all", where it
// reports them (-peer-max 0, in the builds between v0.4.1 and the new command line). Both runs of a
// pair have the same netem seed.
//
// Everything it shows is counted in full, whatever the reports left out: what the flow's receiver
// missed, the receiving decoder's wire counters, and the parity the sender counted.

import (
	"bufio"
	"flag"
	"fmt"
	"math"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
)

// oneWay is one direction of one run.
type oneWay struct {
	appLoss    float64 // % of the flow's packets that never arrived
	unrec      float64 // % of the data packets not delivered, by the decoder
	wireLoss   float64 // % of the wire packets lost
	parity     float64 // parity packets per 100 data packets sent
	outRuns    float64 // runs and packets left out of the reports
	outPkts    float64
	learnedMax string // the sender's max as the receiver last knew it; "-" if it didn't
}

var peersRE = regexp.MustCompile(`peers known (\d+)(?: k (\S+) max (\S+))?`)
var longRE = regexp.MustCompile(`long-runs unreported (\d+) packets (\d+)`)

// readOneWay: the receiver's log and the sender's status file of run directory rd.
func readOneWay(rd, traffic, rxLog, txStatus string) (oneWay, error) {
	var w oneWay
	t := readTraffic(filepath.Join(rd, traffic))
	if t.err != "" {
		return w, fmt.Errorf("%s: %s", traffic, t.err)
	}
	w.appLoss = t.loss
	b, err := os.ReadFile(filepath.Join(rd, rxLog))
	if err != nil {
		return w, err
	}
	var last string
	w.learnedMax = "-"
	for _, l := range strings.Split(string(b), "\n") {
		if !strings.Contains(l, " delivered ") || !strings.Contains(l, "wire expected") {
			continue
		}
		last = l
		if m := peersRE.FindStringSubmatch(l); m != nil && m[3] != "" {
			w.learnedMax = m[3]
		}
	}
	m := longRE.FindStringSubmatch(last)
	if m == nil {
		return w, fmt.Errorf("%s: no stats line with long-runs", rxLog)
	}
	w.outRuns, _ = strconv.ParseFloat(m[1], 64)
	w.outPkts, _ = strconv.ParseFloat(m[2], 64)
	c := parseStats(last)
	w.unrec = 100 * c["unrecovered"] / (c["delivered"] + c["rebuilt"] + c["unrecovered"])
	w.wireLoss = 100 * (c["lost"] - c["late"]) / c["expected"]
	b, err = os.ReadFile(filepath.Join(rd, txStatus))
	if err != nil {
		return w, err
	}
	st := map[string]float64{}
	for _, f := range strings.Fields(string(b)) {
		k, v, _ := strings.Cut(f, "=")
		st[k], _ = strconv.ParseFloat(v, 64)
	}
	if !(st["data_pkts"] > 0) || math.IsNaN(w.unrec) || math.IsNaN(w.wireLoss) {
		return w, fmt.Errorf("%s: no data counted", rd)
	}
	w.parity = 100 * st["parity_pkts"] / st["data_pkts"]
	return w, nil
}

// diff is the mean of the differences leave − all over the pairs, and the half width of its 95 %
// confidence interval (Student's t).
func diff(leave, all []float64) (mean, half float64) {
	n := float64(len(leave))
	var s, q float64
	for i := range leave {
		s += leave[i] - all[i]
	}
	mean = s / n
	if len(leave) < 2 {
		return mean, math.Inf(1)
	}
	for i := range leave {
		d := leave[i] - all[i] - mean
		q += d * d
	}
	t95 := []float64{12.71, 4.30, 3.18, 2.78, 2.57, 2.45, 2.36, 2.31, 2.26, 2.23, 2.20, 2.18, 2.16, 2.14, 2.13}
	t := 2.0
	if i := len(leave) - 2; i < len(t95) {
		t = t95[i]
	}
	return mean, t * math.Sqrt(q/(n-1)/n)
}

func reports(args []string) {
	fs := flag.NewFlagSet("reports", flag.ExitOnError)
	check(fs.Parse(args))
	if fs.NArg() != 1 {
		fmt.Fprintln(os.Stderr, "usage: abtool reports DIR")
		os.Exit(2)
	}
	dir := fs.Arg(0)
	w := bufio.NewWriter(os.Stdout)
	defer w.Flush()
	fmt.Fprintln(w, "leave: long loss runs left out of the reports; all: every loss reported. Medians over the pairs [min–max]; Δ is the mean of leave − all over the pairs, ± its 95 % confidence interval. The decoder's unrecovered includes data that arrived after its block was given up, which was still delivered: the flow's loss is what counts.")
	fmt.Fprintln(w)
	fmt.Fprintln(w, "| profile | case | way | pairs | sender's max as learned | runs left out | packets left out | lost on the wire % (leave / all) | flow lost after repair % (leave / all) | Δ | decoder unrecovered % (leave / all) | Δ | parity per 100 data (leave / all) | Δ |")
	fmt.Fprintln(w, "|---|---|---|---|---|---|---|---|---|---|---|---|---|---|")
	cases, err := filepath.Glob(filepath.Join(dir, "reports-*", "*"))
	check(err)
	sort.Strings(cases)
	var skipped []string
	for _, c := range cases {
		cs := filepath.Base(c)
		runs, _ := filepath.Glob(filepath.Join(c, "leave", "run*"))
		sort.Strings(runs)
		ways := []struct{ name, traffic, rx, tx string }{{"down", "traffic.json", "spoke.0.log", "hub.status"}}
		if strings.HasSuffix(cs, "bidi") {
			ways = append(ways, struct{ name, traffic, rx, tx string }{"up", "traffic-up.json", "hub.0.log", "spoke.status"})
		}
		for _, way := range ways {
			var l, a []oneWay
			for _, rd := range runs {
				x, err := readOneWay(rd, way.traffic, way.rx, way.tx)
				var y oneWay
				if err == nil {
					y, err = readOneWay(filepath.Join(c, "all", filepath.Base(rd)), way.traffic, way.rx, way.tx)
				}
				if err != nil {
					skipped = append(skipped, fmt.Sprintf("%s %s: %v", rd, way.name, err))
					continue
				}
				l, a = append(l, x), append(a, y)
			}
			if len(l) == 0 {
				continue
			}
			maxes := map[string]bool{}
			for _, x := range append(append([]oneWay(nil), l...), a...) {
				maxes[x.learnedMax] = true
			}
			pick := func(s []oneWay, f func(oneWay) float64) []float64 {
				v := make([]float64, len(s))
				for i := range s {
					v[i] = f(s[i])
				}
				return v
			}
			med := func(v []float64, format string) string {
				v = append([]float64(nil), v...)
				sort.Float64s(v)
				n := len(v)
				return fmt.Sprintf(format+" ["+format+"–"+format+"]", (v[(n-1)/2]+v[n/2])/2, v[0], v[n-1])
			}
			both := func(f func(oneWay) float64, format string) (string, string) {
				x, y := pick(l, f), pick(a, f)
				m, h := diff(x, y)
				return med(x, format) + " / " + med(y, format), fmt.Sprintf("%+.3f ± %.3f", m, h)
			}
			wire, _ := both(func(o oneWay) float64 { return o.wireLoss }, "%.2f")
			app, dApp := both(func(o oneWay) float64 { return o.appLoss }, "%.3f")
			un, dUn := both(func(o oneWay) float64 { return o.unrec }, "%.3f")
			par, dPar := both(func(o oneWay) float64 { return o.parity }, "%.1f")
			fmt.Fprintf(w, "| %s | %s | %s | %d | %s | %s | %s | %s | %s | %s | %s | %s | %s | %s |\n",
				strings.TrimPrefix(filepath.Base(filepath.Dir(c)), "reports-"), cs, way.name, len(l), strings.Join(sortedKeys(maxes), ", "),
				med(pick(l, func(o oneWay) float64 { return o.outRuns }), "%.0f"), med(pick(l, func(o oneWay) float64 { return o.outPkts }), "%.0f"),
				wire, app, dApp, un, dUn, par, dPar)
		}
	}
	for _, s := range skipped {
		fmt.Fprintf(w, "\nnot counted: %s\n", s)
	}
}
