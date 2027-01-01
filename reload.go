package main

import (
	"fmt"
	"log"
	"os"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	fm "github.com/sharneng/fecfwd/internal/fecmodel"
	tf "github.com/sharneng/fecfwd/internal/tracefmt"
)

// SIGHUP makes the process read its config file and key files again (issue #95) and take what
// changed while it runs, all of it or nothing.
//
// A generation is all settings and what is calculated from them. It never changes: a reload
// prepares a new one, does everything there that can fail, and publishes it in one step. Nothing
// waits for that. Each part of the process takes the current generation once for a complete piece
// of work: an encoder for a block, a sender's pacer for a send, the session table for a new client.

type generation struct {
	n uint64 // 1, 2, ...
	*settings
	pmax  []float64          // adaptive: newAdapt's table
	short fm.ShortTable      // short-target's; nil: off
	trace map[*track]*stream // the trace series that began with the last change of its settings
	done  chan struct{}      // closed when the next generation is published
}

// newGeneration makes a generation of s. Tables that prev has already are shared.
// NewShortTable takes up to about a second for the largest blocks.
func newGeneration(s *settings, prev *generation) *generation {
	g := &generation{n: 1, settings: s, done: make(chan struct{})}
	same := func(eq bool) bool { return prev != nil && prev.k == s.k && prev.max == s.max && eq }
	if prev != nil {
		g.n, g.trace = prev.n+1, prev.trace
	}
	if s.adaptive {
		if same(prev != nil && prev.adaptive && prev.target == s.target) {
			g.pmax = prev.pmax
		} else {
			g.pmax = lossTable(s.k, s.max, s.target/100)
		}
	}
	if s.shortEps > 0 {
		if same(prev != nil && prev.shortEps == s.shortEps) {
			g.short = prev.short
		} else {
			g.short = fm.NewShortTable(s.k, s.max, s.shortEps/100)
		}
	}
	return g
}

var current atomic.Pointer[generation]

// live is the current generation. Its settings can differ from those a sender uses for the block
// it has open.
func live() *generation { return current.Load() }

// commitMu is held to publish a generation, and guards what must see it whole: a UDP server's
// session table, and which trace streams there are.
var commitMu sync.Mutex

// publish makes g the current generation. Call it with commitMu held, but for the first one.
func publish(g *generation) {
	if old := current.Swap(g); old != nil {
		close(old.done)
	}
}

// setting is how a reload treats a key: it compares get's results, which must be comparable.
type setting struct {
	key  string
	live bool
	get  func(*config) any
}

var reloadSettings = []setting{
	{"fec", true, func(c *config) any { return [3]int{c.k, c.min, c.max} }},
	{"target", true, func(c *config) any { return [2]any{c.target, c.steer} }},
	{"short-target", true, func(c *config) any { return c.shortEps }},
	{"short-min", true, func(c *config) any { return c.minPar }},
	{"block-timeout", true, func(c *config) any { return c.timeout }},
	{"log-interval", true, func(c *config) any { return c.stats }},
	{"tun-allow", true, func(c *config) any { return fmt.Sprint(c.tunAllow) }},
	{"pace", true, func(c *config) any {
		if c.pace == nil {
			return nil
		}
		return *c.pace
	}},
	{"max-sessions", true, func(c *config) any { return [2]int{c.maxSessions, c.maxSessionsIP} }},

	{"private-key", false, func(c *config) any {
		return c.written("private-key", c.tunSecret(func(k *tunKeys) []byte { return k.own.Private }))
	}},
	{"peer-key", false, func(c *config) any {
		return c.written("peer-key", c.tunSecret(func(k *tunKeys) []byte { return k.peer }))
	}},
	{"psk", false, func(c *config) any {
		return c.written("psk", c.tunSecret(func(k *tunKeys) []byte { return k.psk }))
	}},
	{"cipher", false, func(c *config) any { return c.tunSecret(func(k *tunKeys) []byte { return []byte{k.mode} }) }},
	{"mtu", false, func(c *config) any { return strings.TrimLeft(c.keys["mtu"].text, "0") }},
	{"obfs", false, func(c *config) any { return c.written("obfs", c.key) }},
	{"gso", false, func(c *config) any { return [2]int{c.gsoTx, c.gsoRx} }},
	{"pipeline", false, func(c *config) any { return [2]int{c.pipelineTx, c.pipeline} }},
	{"sockbuf", false, func(c *config) any { return c.sockBuf }},
	{"local-endpoint", false, func(c *config) any { return c.localPeer.text }},
	{"status-file", false, func(c *config) any { return c.status }},
	{"trace", false, func(c *config) any { return [2]string{c.traceLeg, c.trace} }},
	{"trace-buf", false, func(c *config) any { return c.traceBuf }},
	{"trace-min-free", false, func(c *config) any { return c.traceMinFree }},
}

// written is a key's value as it is in the configuration, and the secret that it gives: another
// file needs a restart, even with the same bytes (issue #88).
func (c *config) written(key, secret string) [2]string {
	return [2]string{c.keys[key].text, secret}
}

func (c *config) tunSecret(get func(*tunKeys) []byte) string {
	if c.tunKeys == nil {
		return ""
	}
	return string(get(c.tunKeys))
}

// changes compares c with the configuration before it: the live changes, for the log, and the keys
// that need a restart. No secret is in either.
func (c *config) changes(old *config) (live, restart []string) {
	if c.k != old.k {
		restart = append(restart, "K in fec")
	}
	for _, s := range reloadSettings {
		switch {
		case s.get(c) == s.get(old):
		case !s.live:
			restart = append(restart, s.key)
		default:
			live = append(live, fmt.Sprintf("%s %s -> %s", s.key, old.shown(s.key), c.shown(s.key)))
		}
	}
	return
}

// overridden is the keys with another value in the config file than before, which the command line
// sets too, so that nothing changes.
func (c *config) overridden(old *config) (keys []string) {
	for i := range configKeys {
		k := configKeys[i].name
		if _, set := c.cmd.keys[k]; set && c.file[k].text != old.file[k].text {
			keys = append(keys, k)
		}
	}
	return
}

// reloads reloads the configuration at every signal in sig. Signals that come during a reload give
// one more after it.
func reloads(c *config, sig <-chan os.Signal) {
	for range sig {
		c = c.reload()
	}
}

// reload reads the configuration again and returns the one in force after it.
func (c *config) reload() *config {
	refuse := func(why string) *config {
		log.Printf("reload refused, nothing changed: %s", why)
		return c
	}
	next, err := c.cmd.reload(c)
	if err != nil {
		return refuse(err.Error())
	}
	changed, restart := next.changes(c)
	if restart != nil {
		return refuse("only a restart can change " + strings.Join(restart, ", "))
	}
	said := append(slices.Clone(c.warnings), c.secretWarnings()...)
	for _, w := range append(slices.Clone(next.warnings), next.secretWarnings()...) {
		if !slices.Contains(said, w) {
			log.Print("warning: ", w)
		}
	}
	line := "reload: nothing changed"
	if changed != nil {
		series, err := commit(next.settings)
		if err != nil {
			return refuse(err.Error())
		}
		line = "reload: " + strings.Join(changed, ", ")
		if series {
			line += "; the trace goes on in new files"
		}
	}
	if o := next.overridden(c); o != nil {
		line += "; warning: no effect, because the command line sets it: " + strings.Join(o, ", ")
	}
	log.Print(line)
	return next
}

// commit makes s the current settings. It says whether a new trace series began. After an error,
// everything is as before.
func commit(s *settings) (series bool, err error) {
	old := live() // only this goroutine publishes
	g := newGeneration(s, old)
	if trc != nil && !sameTrace(s, old.settings) {
		g.trace, series = map[*track]*stream{}, true
		for {
			// The files can take a while, so without the lock. New clients can come meanwhile.
			if err := trc.openSeries(g); err != nil {
				return false, err
			}
			commitMu.Lock()
			if trc.hasSeries(g) {
				break
			}
			commitMu.Unlock()
		}
	} else {
		commitMu.Lock()
	}
	defer commitMu.Unlock()
	publish(g)
	if series {
		trc.startSeries(g)
	}
	return series, nil
}

// control is a sender's side of the loss reports: the controller of its parity, and the trace that
// both go to. The decoding side brings the reports; only the encoding side changes the generation,
// and only between two blocks, so a block opens and closes with the same controller.
type control struct {
	mu sync.Mutex
	g  *generation
	a  *adapt  // nil: fixed parity
	tx *stream // nil: off
}

func newControl(g *generation, tx *stream) *control {
	c := &control{g: g, a: g.newAdapt(), tx: tx}
	if c.a != nil {
		c.a.tr = tx
	}
	return c
}

// advance changes to generation g, whose first block has number seq. A report counts either
// before or after it.
func (c *control) advance(g *generation, seq uint32) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.a = c.a.renew(g)
	c.g = g
	if tx := c.tx.in(g); tx != c.tx {
		c.tx.reloaded(seq, tx)
		tx.event(tf.EvOpen, seq, 0)
		c.tx = tx
	}
	if c.a != nil {
		c.a.tr = c.tx
	}
}

// report takes a loss report (either type) from the peer, received at now (at: on the trace clock).
func (c *control) report(b []byte, now time.Time, at int64) {
	if c == nil {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	c.tx.traceReport(tf.KReportRx, b, c.a.takeShare(now), at)
	if c.a != nil {
		c.a.report(b, now)
	}
}

func (c *control) classReport(b []byte, now time.Time, at int64) {
	if c == nil {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	c.a.classReport(b, now, c.tx, at)
}

func (c *control) restartPeer() {
	if c == nil {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.a != nil {
		c.a.restartPeer()
	}
}

// target is the parity target at now, within g's limits: the sender may not have taken g yet.
func (c *control) target(g *generation, now time.Time) int {
	c.mu.Lock()
	defer c.mu.Unlock()
	t := c.g.max
	if c.a != nil {
		t = c.a.target(now)
	}
	return max(g.min, min(g.max, t))
}
