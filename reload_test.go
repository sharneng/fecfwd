package main

import (
	"bytes"
	"crypto/ecdh"
	"encoding/base64"
	"encoding/binary"
	"fmt"
	"math/rand/v2"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"regexp"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"golang.org/x/net/ipv4"

	"github.com/sharneng/fecfwd/internal/pace"
	"github.com/sharneng/fecfwd/internal/pacelat"
	tf "github.com/sharneng/fecfwd/internal/tracefmt"
	"github.com/sharneng/fecfwd/internal/tracejoin"
)

// Live reload with SIGHUP (issue #95).

// reloadRig is a loaded configuration in a file, published as the current one.
type reloadRig struct {
	t    *testing.T
	dir  string
	path string
	c    *config
}

// newReloadRig loads args (@: the directory) with text as the config file.
func newReloadRig(t *testing.T, args, text string) *reloadRig {
	t.Helper()
	return (&reloadRig{t: t, dir: configDir(t)}).start(args, text)
}

func (r *reloadRig) write(text string) {
	r.t.Helper()
	if err := replaceFile(r.path, strings.ReplaceAll(text, "@", r.dir)); err != nil {
		r.t.Fatal(err)
	}
}

// replaceFile is how the README says to change a config file.
func replaceFile(path, text string) error {
	if err := os.WriteFile(path+".new", []byte(text), 0o600); err != nil {
		return err
	}
	return os.Rename(path+".new", path)
}

// reload does what SIGHUP does and returns what it logs.
func (r *reloadRig) reload() string {
	return captureLog(func() { r.c = r.c.reload() })
}

// refused checks that a reload changes nothing and says why.
func (r *reloadRig) refused(what, why string) {
	r.t.Helper()
	g, c := live(), r.c
	out := r.reload()
	if live() != g || r.c != c {
		r.t.Errorf("%s: something changed", what)
	}
	if !strings.HasPrefix(out, "reload refused, nothing changed: ") || !strings.Contains(out, why) || strings.Count(out, "\n") != 1 {
		r.t.Errorf("%s: logged %q, want a refusal with %q", what, out, why)
	}
	if strings.Contains(out, marker) {
		r.t.Errorf("%s: the log has the secret: %q", what, out)
	}
}

const reloadBase = "fec = 20:0:10\ntarget = 2\npace = 50M:8ms\nmax-sessions = 64:16\n"
const reloadTun = "tun-allow = 10.0.0.0/8\n"

func TestReloadLiveKeys(t *testing.T) {
	r := newReloadRig(t, tunServer[:strings.Index(tunServer, "-o tun-allow")]+"tun:t0 :51840", reloadBase[:strings.Index(reloadBase, "max-")]+reloadTun)
	for _, c := range []struct{ text, log string }{
		{"fec = 20:2:12", "fec 20:0:10 -> 20:2:12"},
		{"fec = 20:4", "fec 20:2:12 -> 20:4"},
		{"fec = 20:0", "fec 20:4 -> 20:0"},
		{"fec = 20:0:10", "fec 20:0 -> 20:0:10"},
		{"fec = 20:0:10\ntarget = 1", "target 0.1! -> 1"},
		{"fec = 20:0:10\ntarget = 1\nshort-target = off", "-> off"},
		{"fec = 20:0:10\ntarget = 1\nshort-target = 0.5", "short-target off -> 0.5"},
		{"fec = 20:0:10\ntarget = 1\nshort-target = 0.5\nshort-min = 1", "-> 1"},
		{"fec = 20:0:10\ntarget = 1\nshort-target = 0.5\nshort-min = 1\nblock-timeout = 5ms", "-> 5ms"},
		{"fec = 20:0:10\ntarget = 1\nshort-target = 0.5\nshort-min = 1\nblock-timeout = 5ms\nlog-interval = 2s", "log-interval off -> 2s"},
		{"fec = 20:0:10\ntarget = 1\nshort-target = 0.5\nshort-min = 1\nblock-timeout = 5ms\nlog-interval = off", "log-interval 2s -> off"},
		{"fec = 20:0:10\ntarget = 1\nshort-target = 0.5\nshort-min = 1\nblock-timeout = 5ms\nlog-interval = 3s", "log-interval off -> 3s"},
		{"fec = 20:0:10\ntarget = 1\nshort-target = 0.5\nshort-min = 1\nblock-timeout = 5ms\nlog-interval = 3s\ntun-allow = 10.1.0.0/16", "tun-allow 10.0.0.0/8 -> 10.1.0.0/16"},
		{"fec = 20:0:10\ntarget = 1\nshort-target = 0.5\nshort-min = 1\nblock-timeout = 5ms\nlog-interval = 3s\ntun-allow = 10.1.0.0/16\npace = 20M:9ms", "pace"},
	} {
		n := live().n
		if !strings.Contains(c.text, "tun-allow") {
			c.text += "\n" + reloadTun
		}
		r.write(c.text)
		out := r.reload()
		if !strings.HasPrefix(out, "reload: ") || !strings.Contains(out, c.log) || strings.Count(out, "\n") != 1 {
			t.Errorf("%q: logged %q, want %q", c.text, out, c.log)
		}
		if live().n != n+1 || live().settings != r.c.settings {
			t.Errorf("%q: not published", c.text)
		}
	}
	g := live()
	if out := r.reload(); out != "reload: nothing changed\n" || live() != g {
		t.Errorf("no change: %q", out)
	}
}

func TestReloadMaxSessionsKey(t *testing.T) {
	r := newReloadRig(t, udpServer, reloadBase)
	r.write(strings.Replace(reloadBase, "64:16", "8:2", 1))
	if out := r.reload(); out != "reload: max-sessions 64:16 -> 8:2\n" {
		t.Errorf("logged %q", out)
	}
	if g := live(); g.maxSessions != 8 || g.maxSessionsIP != 2 || g.serverRXBytes != 32<<20 {
		t.Errorf("limits %d/%d, %d bytes", g.maxSessions, g.maxSessionsIP, g.serverRXBytes)
	}
}

// Every key is in the table once, and no source uses a live setting of the start.
func TestReloadCoversSettings(t *testing.T) {
	var have, want []string
	for _, s := range reloadSettings {
		have = append(have, s.key)
	}
	for i := range configKeys {
		want = append(want, configKeys[i].name)
	}
	count := map[string]int{}
	for _, k := range have {
		count[k]++
	}
	for _, k := range want {
		if count[k] != 1 {
			t.Errorf("key %s is %d times in reloadSettings", k, count[k])
		}
	}
	if len(have) != len(want) {
		t.Errorf("%d entries, %d keys", len(have), len(want))
	}
	var names []string
	for f := range reflect.TypeFor[liveSettings]().Fields() {
		names = append(names, f.Name)
	}
	re := regexp.MustCompile(`\bconf\.(` + strings.Join(names, "|") + `)\b`)
	paths, _ := filepath.Glob("*.go")
	for _, p := range paths {
		if strings.HasSuffix(p, "_test.go") {
			continue
		}
		b, err := os.ReadFile(p)
		if err != nil {
			t.Fatal(err)
		}
		for i, l := range strings.Split(string(b), "\n") {
			if re.MatchString(l) {
				t.Errorf("%s:%d uses the start's value of a live setting: %s", p, i+1, strings.TrimSpace(l))
			}
		}
	}
}

func TestReloadRestartOnly(t *testing.T) {
	const live = "\nshort-min = 1\n" // a live change in the same file
	t.Run("udp", func(t *testing.T) {
		base := "fec = 20:0:10\nobfs = " + marker + "\nstatus-file = @/st\ntrace = a:@/tr\ntrace-buf = 16MiB\n"
		r := newReloadRig(t, udpClient, base)
		for _, c := range []struct{ key, old, new string }{
			{"K in fec", "fec = 20:0:10", "fec = 10:0:10"},
			{"mtu", "", "mtu = 1300"},
			{"obfs", "obfs = " + marker, "obfs = " + marker + "2"},
			{"gso", "", "gso = 8/8"},
			{"pipeline", "", "pipeline = /2"},
			{"sockbuf", "", "sockbuf = 2MiB"},
			{"local-endpoint", "", "local-endpoint = 127.0.0.1:5"},
			{"status-file", "/st\n", "/st2\n"},
			{"trace", "a:@/tr", "b:@/tr"},
			{"trace-buf", "trace-buf = 16MiB", "trace-buf = 32MiB"},
			{"trace-min-free", "", "trace-min-free = 2GiB"},
		} {
			text := base + "\n" + c.new
			if c.old != "" {
				text = strings.Replace(base, c.old, c.new, 1)
			}
			r.write(text + live)
			r.refused(c.key, "only a restart can change "+c.key+"\n")
		}
	})
	t.Run("tun", func(t *testing.T) {
		const keys = "private-key = file:@/k1\npeer-key = file:@/s.public\npsk = file:@/k2\n"
		r := func() *reloadRig {
			r := &reloadRig{t: t, dir: configDir(t)}
			r.copy("c.private", "k1")
			r.copy("psk", "k2")
			other(r)
			return r.start("tun:t0 hub.invalid:51840", keys)
		}()
		for _, c := range []struct{ key, old, new string }{
			{"peer-key", "s.public", "o.public"},
			{"cipher", "", "cipher = gcm"},
		} {
			text := keys + c.new
			if c.old != "" {
				text = strings.Replace(keys, c.old, c.new, 1)
			}
			r.write(text + live)
			r.refused(c.key, "only a restart can change "+c.key+"\n")
		}
		// The same names with another content.
		r.write(keys + live)
		r.copy("o.private", "k1")
		r.refused("private-key", "only a restart can change private-key\n")
		r.copy("c.private", "k1")
		r.copy("c.public", "k2")
		r.refused("psk", "only a restart can change psk, obfs\n") // obfs = derived
		r.copy("psk", "k2")
		if out := r.reload(); !strings.HasPrefix(out, "reload: short-min ") {
			t.Errorf("with the old keys back: %q", out)
		}
	})
}

// For a key that can be file:PATH, the same bytes from another place need a restart (issue #88).
func TestReloadKeySource(t *testing.T) {
	values := map[string]string{"private-key": "c.private", "peer-key": "s.public", "psk": "psk", "obfs": "obfs-key"}
	order := []string{"private-key", "peer-key", "psk", "obfs"}
	for _, key := range order {
		rig := &reloadRig{t: t, dir: configDir(t)}
		if err := os.WriteFile(filepath.Join(rig.dir, "obfs-key"), []byte(marker), 0o600); err != nil {
			t.Fatal(err)
		}
		rig.copy(values[key], "same")
		inline := marker
		if key != "obfs" {
			b, err := os.ReadFile(filepath.Join(rig.dir, "same"))
			if err != nil {
				t.Fatal(err)
			}
			inline = base64.StdEncoding.EncodeToString(b)
		}
		with := func(value string) string {
			text := ""
			for _, k := range order {
				v := "file:@/" + values[k]
				if k == key {
					v = value
				}
				text += k + " = " + v + "\n"
			}
			return text
		}
		file, same := "file:@/"+values[key], "file:@/same"
		for _, c := range [][2]string{{file, same}, {file, inline}, {inline, same}} {
			rig.start("tun:t0 hub.invalid:51840", with(c[0]))
			rig.write(with(c[1]) + "short-min = 1\n")
			rig.refused(key, "only a restart can change "+key+"\n")
			rig.write(with(c[0]) + "short-min = 1\n")
			if out := rig.reload(); !strings.HasPrefix(out, "reload: short-min ") {
				t.Errorf("%s: another setting: %q", key, out)
			}
		}
	}
}

// other writes a third key pair, o.private and o.public.
func other(r *reloadRig) {
	r.t.Helper()
	k, err := ecdh.X25519().NewPrivateKey(bytes.Repeat([]byte{7}, 32))
	if err != nil {
		r.t.Fatal(err)
	}
	for n, b := range map[string][]byte{"o.private": k.Bytes(), "o.public": k.PublicKey().Bytes()} {
		if err := os.WriteFile(filepath.Join(r.dir, n), b, 0o600); err != nil {
			r.t.Fatal(err)
		}
	}
}

func (r *reloadRig) copy(from, to string) {
	r.t.Helper()
	b, err := os.ReadFile(filepath.Join(r.dir, from))
	if err == nil {
		err = os.WriteFile(filepath.Join(r.dir, to), b, 0o600)
	}
	if err != nil {
		r.t.Fatal(err)
	}
}

func (r *reloadRig) start(args, text string) *reloadRig {
	r.t.Helper()
	r.path = filepath.Join(r.dir, "live.conf")
	r.write(text)
	cmd, err := parseCommand(strings.Fields("-config " + r.path + " " + strings.ReplaceAll(args, "@", r.dir)))
	if err != nil {
		r.t.Fatal(err)
	}
	if r.c, err = cmd.load(); err != nil {
		r.t.Fatal(err)
	}
	old := conf
	useConf(r.c.settings)
	r.t.Cleanup(func() { useConf(old) })
	return r
}

func TestReloadBadFiles(t *testing.T) {
	r := newReloadRig(t, udpClient, "fec = 20:0:10\nobfs = file:@/obfs\n")
	r.write("fec = 20:0:12\ntarget = " + marker + "\n")
	r.refused("bad value", "target")
	r.write("fec = 20:0:12\n" + marker + " = 1\n")
	r.refused("unknown key", "line 2")
	r.write("fec = 20:0:12\nobfs = file:@/" + "none\n")
	r.refused("missing key file", "obfs")
	r.write("fec = 20:0:12\npace = 50M:8ms\npipeline = 2/2\n")
	r.refused("pace with pipeline tx", "")
	if err := os.Remove(r.path); err != nil {
		t.Fatal(err)
	}
	r.refused("missing file", "")
	if os.Geteuid() != 0 && runtime.GOOS != "windows" {
		r.write("fec = 20:0:12\nobfs = file:@/obfs\n")
		if err := os.Chmod(filepath.Join(r.dir, "obfs"), 0); err != nil {
			t.Fatal(err)
		}
		r.refused("unreadable key file", "obfs")
		os.Chmod(filepath.Join(r.dir, "obfs"), 0o600)
	}
	if out := r.reload(); !strings.Contains(out, "fec 20:0:10 -> 20:0:12") && os.Geteuid() != 0 {
		t.Errorf("after the refusals: %q", out)
	}
}

func TestReloadCommandLineWins(t *testing.T) {
	r := newReloadRig(t, "-f 20:0:10 "+udpClient, "target = 2\n")
	r.write("target = 1\nfec = 20:0:15\n")
	if out := r.reload(); out != "reload: target 2 -> 1, short-target 2 -> 1; warning: no effect, because the command line sets it: fec\n" {
		t.Errorf("logged %q", out)
	}
	if g := live(); g.max != 10 || g.target != 1 {
		t.Errorf("fec max %d, target %v", g.max, g.target)
	}
	if out := r.reload(); out != "reload: nothing changed\n" {
		t.Errorf("again: %q", out)
	}
}

// The address in WIRE's file stays, whatever is in the file now.
func TestReloadKeepsWire(t *testing.T) {
	r := newReloadRig(t, "udp:127.0.0.1:5400 file:@/wire", "log-interval = 2s\n")
	was := r.c.wireAddr
	if err := os.Remove(filepath.Join(r.dir, "wire")); err != nil {
		t.Fatal(err)
	}
	r.write("log-interval = 1s\n")
	if out := r.reload(); out != "reload: log-interval 2s -> 1s\n" || r.c.wireAddr != was {
		t.Errorf("logged %q, WIRE %q was %q", out, r.c.wireAddr, was)
	}
}

// While the file is replaced again and again, each reload has one whole version of it.
func TestReloadRename(t *testing.T) {
	version := func(i int) string {
		return fmt.Sprintf("fec = 20:0:%d\n%starget = %d\n", 1+i%9, strings.Repeat("# filler\n", 300), 1+i%9)
	}
	r := newReloadRig(t, udpClient, version(0))
	stop, done := make(chan struct{}), make(chan error)
	go func() {
		for i := 1; ; i++ {
			select {
			case <-stop:
				done <- nil
				return
			default:
			}
			if err := replaceFile(r.path, version(i)); err != nil {
				done <- err
				return
			}
		}
	}()
	seen := map[int]bool{}
	for range 200 {
		if out := r.reload(); !strings.HasPrefix(out, "reload: ") {
			t.Fatalf("logged %q", out)
		}
		g := live()
		if float64(g.max) != g.target {
			t.Fatalf("a mix: max %d, target %v", g.max, g.target)
		}
		seen[g.max] = true
	}
	close(stop)
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if len(seen) < 2 {
		t.Error("the file never changed between reloads")
	}
}

// Signals during a reload give one more reload after it.
func TestReloadSignals(t *testing.T) {
	r := newReloadRig(t, udpClient, "log-interval = 2s\n")
	sig := make(chan os.Signal, 1)
	r.write("log-interval = 1s\n")
	sig <- syscall.SIGHUP
	select {
	case sig <- syscall.SIGHUP:
		t.Fatal("more than one waits")
	default:
	}
	close(sig)
	if out := captureLog(func() { reloads(r.c, sig) }); out != "reload: log-interval 2s -> 1s\n" {
		t.Errorf("logged %q", out)
	}
}

// change publishes the current settings with a change.
func change(f func(*settings)) *generation {
	s := *live().settings
	f(&s)
	if _, err := commit(&s); err != nil {
		panic(err)
	}
	return live()
}

// blockRig is an encode path without a socket: what is sent stays in got.
type blockRig struct {
	x   *encPath
	c   *control
	got [][]byte
	p   *pool
	clk time.Time
}

func newBlockRig(tx *stream) *blockRig {
	r := &blockRig{p: &pool{}, clk: time.Now()}
	r.c = newControl(live(), tx)
	w := newWriter(sock{}, nil)
	w.bw, w.mmsg = &recordSend{f: &fakeSend{}, got: &r.got}, true
	w.trace(tx)
	snd := newSenderWith(w, r.p, r.c.g)
	snd.c = r.c
	e := newEncoder(r.c.g.k, r.c.g.max, 100, r.p, r.c.a)
	e.use(r.c.g, r.c.a)
	e.tr = tx
	e.now = func() time.Time { return r.clk }
	r.x = &encPath{e: e, snd: snd, to: func() net.Addr { return &net.UDPAddr{} }}
	r.x.emit = func(b []byte) { snd.push(b, &net.UDPAddr{}) }
	e.emitEps = func(b []byte) { snd.pushEps(b, &net.UDPAddr{}) }
	e.renew = r.x.renew
	tx.event(tf.EvOpen, 100, 0)
	return r
}

func (r *blockRig) add(n int) {
	for range n {
		b := r.p.get()
		r.x.e.add(b, 100, r.x.emit)
	}
}

// count is the data and parity packets sent, by block.
func (r *blockRig) count() map[uint32][2]int {
	m := map[uint32][2]int{}
	for _, b := range r.got {
		v := m[binary.BigEndian.Uint32(b[1:5])]
		if b[0] == tParity {
			v[1]++
		} else {
			v[0]++
		}
		m[binary.BigEndian.Uint32(b[1:5])] = v
	}
	return m
}

// A block that is open at the commit ends with the old settings, also when a report comes first,
// and the report counts once.
func TestReloadOpenBlock(t *testing.T) {
	t.Cleanup(setConf(func(s *settings) {
		s.k, s.min, s.max, s.adaptive, s.target, s.steer, s.shortEps, s.pace, s.minPar = 20, 6, 10, true, 2, false, 0, nil, 0
	}))
	r := newBlockRig(nil)
	r.add(3)
	old := r.c.a
	change(func(s *settings) { s.min, s.max, s.shortEps = 0, 2, 1 })
	r.c.report(reportOf(1000, 10, 0), time.Now(), 0)
	if r.c.a != old || old.sentData == 0 && old.last.Load() == 0 {
		t.Fatal("the report didn't go to the old controller")
	}
	est := old.fb.Est
	r.x.e.flush(r.x.emit)
	r.add(20)
	r.x.snd.send()
	if r.c.a == old || r.c.g != live() {
		t.Fatal("the next block didn't take the new generation")
	}
	if r.c.a.fb.Est != est || r.c.a.last.Load() != old.last.Load() {
		t.Errorf("loss %v, was %v", r.c.a.fb.Est, est)
	}
	last := old.last.Load()
	r.c.report(reportOf(2000, 10, 0), time.Now(), 0)
	if old.last.Load() != last || r.c.a.last.Load() == last {
		t.Error("a report went to the old controller")
	}
	m := r.count()
	want := parityCount(int(old.cur.Load()), 3, 20, 0, 10)
	if m[100] != [2]int{3, want} || want < 1 {
		t.Errorf("open block sent %v, want 3+%d", m[100], want)
	}
	if v := m[101]; v[0] != 20 || v[1] > 2 {
		t.Errorf("next block sent %v, want 20 and at most 2", v)
	}
	if len(m) != 2 {
		t.Errorf("blocks %v", m)
	}
}

// Fixed parity and none, adaptive and back: every packet leaves once, the numbers go on, and
// adaptive parity starts halfway.
func TestReloadFixedAdaptive(t *testing.T) {
	t.Cleanup(setConf(func(s *settings) {
		s.k, s.min, s.max, s.adaptive, s.target, s.shortEps, s.pace = 20, 0, 0, false, 2, 0, nil
	}))
	r := newBlockRig(nil)
	r.add(20)
	change(func(s *settings) { s.min, s.max, s.adaptive = 2, 8, true })
	r.add(1)
	if a := r.c.a; a == nil || a.fb.Est != newAdapt(20, 2, 8, 0.02).fb.Est {
		t.Fatal("adaptive parity doesn't start as at the process's start")
	}
	r.x.e.flush(r.x.emit)
	change(func(s *settings) { s.min, s.max, s.adaptive = 0, 0, false })
	r.add(40)
	r.x.e.flush(r.x.emit)
	r.x.snd.send()
	m, data := r.count(), 0
	for seq, v := range m {
		data += v[0]
		if seq != 120 && v[1] != 0 { // 120: the adaptive one (without parity a block is one packet)
			t.Errorf("block %d without parity sent %v", seq, v)
		}
	}
	if len(m) != 61 || m[120][1] == 0 || data != 61 {
		t.Errorf("%d data packets sent, want 61 (%v)", data, m)
	}
}

// What the controller keeps: the loss and, within the new limits, the corrections; a new target
// restarts those.
func TestReloadControllerCarry(t *testing.T) {
	a := adaptiveGen(func(s *settings) { s.target, s.steer, s.shortEps = 2, true, 1 })
	x := a.newAdapt()
	now := time.Now()
	for i := 1; i <= 50; i++ {
		x.report(reportOf(1000*i, 100*i, 40*i), now.Add(time.Duration(i)*reportEvery))
	}
	x.steer.Z = 9
	low := adaptiveGen(func(s *settings) { s.max, s.target, s.steer, s.shortEps = 5, 2, true, 1 })
	y := x.renew(low)
	if y.fb.Est != x.fb.Est || y.last.Load() != x.last.Load() {
		t.Error("the loss is not kept")
	}
	if m := int(y.cur.Load()); m > 5 || y.pick(y.fb.Est)+int(y.steer.Z) > 5 {
		t.Errorf("parity %d with correction %v is above the new max", m, y.steer.Z)
	}
	z := x.renew(adaptiveGen(func(s *settings) { s.target, s.steer, s.shortEps = 1, true, 1 }))
	if z.steer.Z != 0 || z.fb.Est != x.fb.Est {
		t.Errorf("new target: correction %v, loss %v was %v", z.steer.Z, z.fb.Est, x.fb.Est)
	}
	if x.renew(fixedGen(20, 3, 3)) != nil {
		t.Error("fixed parity has a controller")
	}
}

// pace changes between two sends: order and waiting time stay, and what is over goes out at once.
func TestReloadPace(t *testing.T) {
	cfg := pace.Config{Rate: 1e6, Burst: 4 * 1500, MaxAge: 50e6, MaxBytes: 1 << 20}
	for _, c := range []struct {
		name string
		to   *pace.Config
		all  bool // the whole queue goes at once
	}{
		{"off", nil, true},
		{"less age", &pace.Config{Rate: 1e6, Burst: 1500, MaxAge: 1e6, MaxBytes: 1 << 20}, true},
		{"less queue", &pace.Config{Rate: 1e6, Burst: 1500, MaxAge: 50e6, MaxBytes: 10 * 1500}, false},
		{"slower", &pace.Config{Rate: 5e5, Burst: 1500, MaxAge: 50e6, MaxBytes: 1 << 20}, false},
		{"faster", &pace.Config{Rate: 1e7, Burst: 1e5, MaxAge: 50e6, MaxBytes: 1 << 20}, false},
	} {
		restore := setConf(func(s *settings) { s.pace = &cfg })
		var got [][]byte
		var clk int64 = 1e9
		var during func()
		w, p := newWriter(sock{}, nil), &pool{}
		w.bw, w.mmsg = &hookSend{recordSend{f: &fakeSend{}, got: &got}, func() {
			if during != nil {
				during()
			}
		}}, true
		s := newSender(w, p)
		s.now = func() int64 { return clk }
		push := func(n int) {
			for range n {
				b := p.get()
				binary.BigEndian.PutUint32(b, uint32(s.enq))
				s.push(b[:1000], &net.UDPAddr{})
				p.put(b)
			}
		}
		push(40)
		during = func() { // a send under way ends with the old settings
			during = nil
			change(func(s *settings) { s.pace = c.to })
			if s.g == live() {
				t.Errorf("%s: changed during a send", c.name)
			}
		}
		s.send()
		first := len(got)
		if first == 0 || first == 40 || during != nil {
			t.Fatalf("%s: first send took %d of 40", c.name, first)
		}
		clk += 5e6
		s.send()
		if s.g != live() {
			t.Errorf("%s: not taken at the next send", c.name)
		}
		if c.all && len(got) != 40 {
			t.Errorf("%s: %d of 40 sent at once", c.name, len(got))
		}
		if c.to != nil {
			if q := s.pc.Bytes(); int64(q) > int64(c.to.MaxBytes) {
				t.Errorf("%s: %d bytes stay queued, limit %v", c.name, q, c.to.MaxBytes)
			}
			if !c.all && c.name == "slower" && len(got)-first > 6 {
				t.Errorf("slower: %d packets sent at once", len(got)-first)
			}
		}
		for i := 0; i < 1000 && len(got) < 40; i++ {
			clk += 1e6
			s.send()
		}
		if c.to == nil {
			change(func(s *settings) { s.pace = &cfg })
			push(1)
			s.send()
			if s.pc == nil {
				t.Error("pace isn't on again")
			}
			for i := 0; i < 100 && s.pc.Len() > 0; i++ {
				clk += 1e6
				s.send()
			}
		}
		for i, b := range got {
			if binary.BigEndian.Uint32(b) != uint32(i) && i < 40 {
				t.Fatalf("%s: packet %d is number %d", c.name, i, binary.BigEndian.Uint32(b))
			}
		}
		if len(got) < 40 || len(p.pending) != 0 {
			t.Errorf("%s: %d sent, %d buffers pending", c.name, len(got), len(p.pending))
		}
		restore()
	}
	if n := sctr.escapes.Load(); n > 1000 {
		t.Errorf("%d size escapes counted: a new pacer's counters went backwards", n)
	}
	resetSctr()
}

// hookSend calls hook during each send call.
type hookSend struct {
	recordSend
	hook func()
}

func (h *hookSend) WriteBatch(ms []ipv4.Message, fl int) (int, error) {
	h.hook()
	return h.recordSend.WriteBatch(ms, fl)
}

// max-sessions below the count closes nothing and lets nobody in until enough are gone, also not
// for a session that is closing.
func TestReloadMaxSessions(t *testing.T) {
	const t0 = 1_000_000_000
	fakeNow.Store(t0)
	defer fakeNow.Store(0)
	t.Cleanup(setConf(func(s *settings) {
		s.maxSessions, s.maxSessionsIP, s.sessionRate, s.sessionBurst, s.serverRXBytes = 50, 50, 1000, 1000, repairBytes(50)
	}))
	limit := func(n, ip int) {
		change(func(s *settings) { s.maxSessions, s.maxSessionsIP, s.serverRXBytes = n, ip, repairBytes(n) })
	}
	budget := &receiveBudget{limit: live().serverRXBytes / bufSize}
	tb := newSessionTable(50, 50, 1000, 1000)
	tb.receive = budget
	valid := dataOf(1, 0, []byte("hello"))
	try := func(ip string, port int) bool {
		ap := netip.AddrPortFrom(netip.MustParseAddr(ip), uint16(port))
		s, err := tb.admit(ap, valid, len(valid), time.Unix(t0, 0), func() (*session, error) { return &session{done: make(chan struct{})}, nil })
		if err != nil {
			t.Fatal(err)
		}
		return s != nil
	}
	end := func(ip string, port int) chan struct{} {
		ap := netip.AddrPortFrom(netip.MustParseAddr(ip), uint16(port))
		s := tb.live[ap]
		delete(tb.live, ap)
		tb.closing[ap] = s.done
		return s.done
	}
	mem := func(mib int) {
		t.Helper()
		if want := mib << 20 / bufSize; budget.limit != want {
			t.Errorf("repair memory %d packets, want %d (%d MiB)", budget.limit, want, mib)
		}
	}
	for i := range 40 {
		if !try("192.0.2.1", 1000+i) {
			t.Fatal("not admitted")
		}
	}
	mem(50)
	limit(39, 39)
	if try("192.0.2.2", 1) || len(tb.live) != 40 {
		t.Error("admitted above the total")
	}
	mem(40)
	done := end("192.0.2.1", 1000)
	if try("192.0.2.2", 1) {
		t.Error("admitted while a closing session counts")
	}
	mem(40)
	close(done)
	if try("192.0.2.2", 1) {
		t.Error("admitted at the total")
	}
	mem(39)
	close(end("192.0.2.1", 1001))
	if !try("192.0.2.2", 1) {
		t.Error("not admitted below the total")
	}
	limit(100, 10)
	if try("192.0.2.1", 5000) || !try("192.0.2.2", 2) {
		t.Error("the limit per address is wrong")
	}
	mem(100)
	limit(1, 1)
	if try("192.0.2.3", 1) || !try("192.0.2.1", 1005) {
		t.Error("open sessions must stay, new ones wait")
	}
	for ap := range tb.live {
		close(end(ap.Addr().String(), int(ap.Port())))
	}
	if !try("192.0.2.3", 1) || try("192.0.2.4", 1) {
		t.Error("limit 1 is wrong once all are gone")
	}
	mem(32)
}

// traceRig records with a tracer that is the process's.
func traceRig(t *testing.T) *tracer {
	old := trc
	trc = startTracer(t, 64)
	t.Cleanup(func() { trc = old })
	return trc
}

// A changed header setting starts new series: each record in the series of its block, with nothing
// missing or double, the numbers going on, and both joined right.
func TestReloadTraceSeries(t *testing.T) {
	t.Cleanup(setConf(func(s *settings) {
		s.fec, s.k, s.min, s.max, s.adaptive, s.target, s.shortEps = "20:0:10", 20, 0, 10, true, 2, 0
		s.pace = &pace.Config{Rate: 3e6, Burst: 3000, MaxAge: 5e6, MaxBytes: 1 << 20}
	}))
	tr := traceRig(t)
	tx := tr.newStream("client", "tx", "0.0.0.0:1", "192.0.2.1:2", 0)
	rx := tr.newStream("server", "rx", "192.0.2.1:2", "198.51.100.1:3", 1)
	rx.event(tf.EvOpen, 0, 0)
	r := newBlockRig(tx)
	d := newDecoder(&pool{})
	d.peer.tr = rx
	rng := rand.New(rand.NewPCG(1, 2))
	lost, sent := map[[2]uint32]bool{}, 0
	at := 0
	deliver := func() { // what was sent arrives, in one batch, a tenth of it lost
		rx = d.follow(live(), rx)
		for ; at < len(r.got); at++ {
			b := r.got[at]
			sent++
			if rng.IntN(10) == 0 {
				lost[[2]uint32{binary.BigEndian.Uint32(b[1:5]), uint32(b[5])}] = true
				continue
			}
			rec := rxRecord(b, len(b), len(b))
			rx.rec(&rec, tr.now())
		}
	}
	step := func(n int) {
		for range n {
			r.add(7)
			r.x.snd.send()
			deliver()
			time.Sleep(200 * time.Microsecond)
		}
	}
	step(200)
	r.add(100) // more than the burst: blocks of the old series wait in the pacer
	r.x.snd.send()
	deliver()
	if r.x.snd.pc.Len() == 0 {
		t.Fatal("nothing waits in the pacer")
	}
	s := *live().settings
	s.fec, s.max = "20:0:4", 4
	if series, err := commit(&s); !series || err != nil {
		t.Fatalf("series %v, %v", series, err)
	}
	step(200)
	// No header has the timeout: no new series.
	s.timeout++
	if series, err := commit(&s); series || err != nil {
		t.Fatalf("series %v, %v", series, err)
	}
	step(20)
	r.x.e.flush(r.x.emit)
	for r.x.snd.pc.Len() > 0 {
		time.Sleep(time.Millisecond)
		r.x.snd.send()
		deliver()
	}
	end := tr.now() + 5e6
	rx.rec(&tf.Record{Kind: tf.KReportTx}, end)
	r.c.tx.rec(&tf.Record{Kind: tf.KReportRx}, end)
	tx.track.close()
	rx.track.close()
	if len(tr.streams)+len(tr.tracks) != 0 {
		t.Errorf("%d streams and %d tracks stay open", len(tr.streams), len(tr.tracks))
	}
	tr.stop()

	sets, err := tracejoin.Load(files(t, tr.dir))
	if err != nil {
		t.Fatal(err)
	}
	if len(sets) != 4 {
		t.Fatalf("%d sets, want 4", len(sets))
	}
	seen := map[[2]uint32]int{}
	var cut uint32
	for _, set := range sets {
		want := []string{"20:0:10", "20:0:4"}[set.Header.Series]
		if set.Header.FEC != want {
			t.Errorf("series %d has fec %s", set.Header.Series, set.Header.FEC)
		}
		for _, f := range set.Parts {
			for _, x := range f.Records {
				if x.Kind == tf.KEvent && x.Idx == tf.EvReload {
					cut = x.A()
				}
			}
		}
	}
	if cut == 0 {
		t.Fatal("no reload event")
	}
	for _, set := range sets {
		if set.Kind() != "tx" {
			continue
		}
		for _, f := range set.Parts {
			for _, x := range f.Records {
				if x.Kind == tf.KTxData || x.Kind == tf.KTxParity {
					seen[[2]uint32{x.Seq, uint32(x.Idx)}]++
					if later := int32(x.Seq-cut) >= 0; later != (set.Header.Series == 1) {
						t.Fatalf("block %d is in series %d, the reload was at %d", x.Seq, set.Header.Series, cut)
					}
				}
			}
		}
	}
	for k, n := range seen {
		if n != 1 {
			t.Fatalf("packet %v is recorded %d times", k, n)
		}
	}
	if len(seen) != sent {
		t.Errorf("%d packets recorded, %d sent", len(seen), sent)
	}
	pairs, probs, err := tracejoin.MakePairs(sets, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("%d pairs, problems %+v, %d packets, %d lost", len(pairs), probs, sent, len(lost))
	got, judged := 0, 0
	for _, p := range pairs {
		res := tracejoin.Join(p, 1e6)
		for _, x := range res.Packets {
			switch x.Outcome {
			case tracejoin.Lost:
				got++
				if !lost[[2]uint32{x.Seq, uint32(x.Idx)}] {
					t.Fatalf("packet %d/%d wasn't lost", x.Seq, x.Idx)
				}
				judged++
			case tracejoin.Delivered:
				judged++
				if lost[[2]uint32{x.Seq, uint32(x.Idx)}] {
					t.Fatalf("packet %d/%d was lost", x.Seq, x.Idx)
				}
			}
		}
	}
	if judged < sent*8/10 {
		t.Errorf("only %d of %d packets judged", judged, sent)
	}
}

// Files that can't be opened refuse the reload, and none is left.
func TestReloadTraceRefused(t *testing.T) {
	if runtime.GOOS == "windows" || os.Geteuid() == 0 {
		t.Skip("needs a directory that can't be written")
	}
	r := newReloadRig(t, udpClient, "fec = 20:0:10\n")
	tr := traceRig(t)
	defer tr.stop()
	tx := tr.newStream("client", "tx", "a", "b", 0)
	tr.newStream("client", "rx", "a", "b", 0)
	os.Chmod(tr.dir, 0o500)
	defer os.Chmod(tr.dir, 0o700)
	r.write("fec = 20:0:12\n")
	r.refused("no new files", "trace")
	os.Chmod(tr.dir, 0o700)
	if n := len(files(t, tr.dir)); n != 0 {
		t.Errorf("%d files left", n)
	}
	if tx.track.newest != tx {
		t.Error("a new series was started")
	}
	if out := r.reload(); out != "reload: fec 20:0:10 -> 20:0:12; the trace goes on in new files\n" {
		t.Errorf("logged %q", out)
	}
	if tx.track.newest == tx || len(files(t, tr.dir)) != 2 {
		t.Error("no new series")
	}
}

// A new series that can't be written after the commit costs records only.
func TestReloadTraceUnwritable(t *testing.T) {
	t.Cleanup(setConf(func(s *settings) { s.fec, s.k, s.min, s.max, s.adaptive, s.pace = "20:4", 20, 4, 4, false, nil }))
	tr := traceRig(t)
	r := newBlockRig(tr.newStream("client", "tx", "a", "b", 0))
	r.add(20)
	s := *live().settings
	s.fec, s.min, s.max = "20:2", 2, 2
	out := captureLog(func() {
		if series, err := commit(&s); !series || err != nil {
			t.Fatalf("series %v, %v", series, err)
		}
		r.c.tx.track.newest.seg.file.Close()
		r.add(40)
		r.x.snd.send()
		r.c.tx.track.close()
		tr.stop()
	})
	if !strings.Contains(out, "trace: write failed") {
		t.Errorf("logged %q", out)
	}
	if live().max != 2 || len(r.got) != 24+44 {
		t.Errorf("max %d, %d packets sent, want 68", live().max, len(r.got))
	}
}

// Pace observations go on in the new series, once the pacer is idle, and both can be replayed.
func TestReloadPaceObs(t *testing.T) {
	cfg := pace.Config{Rate: 20e6 / 8, Burst: 16 << 10, MaxAge: 8e6, MaxBytes: 300 << 10}
	tr := withPaceObs(t, cfg)
	resetSctr()
	tx := tr.newStream("server", "tx", "l", "r", 1)
	tx.event(tf.EvOpen, 1, 0)
	clk := int64(tr.t0.Sub(monoStart)) + int64(10*time.Second)
	l := newLoopSim(t, tx, &clk, 0, cfg)
	register(l.s)
	play := func(seed uint64) {
		arr, size := arrivals(seed, 2000)
		base := clk + int64(time.Second) // the credit is full again
		for i := range arr {
			arr[i] += base
		}
		i := len(arr) / 2 // with an idle time in the middle
		for j := i; j < len(arr); j++ {
			arr[j] += int64(time.Second)
		}
		l.run(arr, size, func() int64 { return 0 }, 50)
	}
	play(1)
	faster := cfg
	faster.Rate *= 2
	change(func(s *settings) { s.pace = &faster })
	next := tx.in(live())
	if next == tx {
		t.Fatal("no new series")
	}
	tx.reloaded(2, next)
	next.event(tf.EvOpen, 2, 0)
	l.s.follow(next)
	play(2)
	play(3)
	unregister(l.s)
	next.track.close()
	tr.stop()
	sets := paceSets(t, tr.dir)
	if len(sets) != 2 {
		t.Fatalf("%d sets", len(sets))
	}
	for _, set := range sets {
		o, err := pacelat.Collect(set)
		if err != nil {
			t.Fatal(err)
		}
		rp := o.Analyze()
		want := []float64{cfg.Rate, faster.Rate}[set.Header.Series]
		if set.Header.Pace.RateBps != want || rp.Classified < 1000 || rp.L.Max != 0 || rp.L.Min != 0 {
			t.Errorf("series %d: rate %v, %d packets, clean %v (%s), L %d to %d", set.Header.Series, set.Header.Pace.RateBps, rp.Classified, o.Clean, o.Cut, rp.L.Min, rp.L.Max)
		}
	}
}

// Reloads one after another, some refused, while sessions open and close, senders are busy or idle,
// and status and reports are made: each of those has the values of one generation.
func TestReloadConcurrent(t *testing.T) {
	r := newReloadRig(t, udpServer, "fec = 20:0:1\n")
	tr := traceRig(t)
	stop := make(chan struct{})
	var wg sync.WaitGroup
	loop := func(f func()) {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for {
				select {
				case <-stop:
					return
				default:
					f()
				}
			}
		}()
	}
	var opened atomic.Int64
	target, pubc := udp(t), udp(t)
	for range 3 {
		loop(func() { // a session: some traffic, an idle time, reports, its end
			lc, err := net.DialUDP("udp4", nil, target.LocalAddr().(*net.UDPAddr))
			if err != nil {
				return
			}
			// A port of its own: trace files are named after it, at most 1000 in a second.
			peer := &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 20000 + int(opened.Add(1)%20000)}
			commitMu.Lock()
			s := newSession(lc, newSock(pubc), &pool{}, peer, live())
			commitMu.Unlock()
			for i := 1; i < 30; i++ {
				target.WriteTo(make([]byte, 200), lc.LocalAddr())
				s.c.report(reportOf(100*i, i, 0), time.Now(), 0)
				commitMu.Lock()
				s.rx = s.d.follow(live(), s.rx)
				commitMu.Unlock()
				if i%10 == 0 {
					time.Sleep(time.Millisecond)
				}
			}
			commitMu.Lock()
			close(s.stop)
			lc.Close()
			for _, k := range s.tracks {
				k.close()
			}
			commitMu.Unlock()
			<-s.done
		})
	}
	loop(func() {
		m := parseStatus(t, func() []byte { st := snapshotAt(monoNow(), time.Now()); return st.line() }())
		if m["par_target"] > m["par_max"] {
			t.Errorf("status: target %d above max %d", m["par_target"], m["par_max"])
		}
		time.Sleep(100 * time.Microsecond)
	})
	pcs := []string{"", "pace = 50M:8ms\n"}
	n, refused := 0, 0
	for end := time.Now().Add(3 * time.Second); time.Now().Before(end) && !t.Failed(); n++ {
		max := 1 + n%19
		text := fmt.Sprintf("fec = 20:0:%d\n%s", max, pcs[n%2])
		if n%5 == 4 {
			text += "k = 1\n"
		}
		r.write(text)
		g := live()
		out := r.reload()
		if n%5 == 4 {
			refused++
			if live() != g {
				t.Error("a refused reload changed something")
			}
		} else if !strings.HasPrefix(out, "reload: ") || live().max != max {
			t.Errorf("logged %q", out)
		}
	}
	close(stop)
	wg.Wait()
	if len(tr.tracks) != 0 || len(tr.streams) != 0 {
		t.Errorf("%d tracks and %d streams stay open", len(tr.tracks), len(tr.streams))
	}
	tr.stop()
	if _, err := tracejoin.Load(files(t, tr.dir)); err != nil {
		t.Error(err)
	}
	t.Logf("%d reloads (%d refused), %d sessions", n, refused, opened.Load())
}

// A client and a server process, reloaded again and again under traffic: on this clean link every
// packet comes back once, whatever changes.
func TestReloadRunning(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("no signals")
	}
	for _, pipe := range []string{"", "2/2"} {
		t.Run("pipeline "+pipe, func(t *testing.T) { reloadRunning(t, pipe) })
	}
}

func reloadRunning(t *testing.T, pipe string) {
	dir := t.TempDir()
	echo := udp(t)
	go func() {
		b := make([]byte, 2000)
		for {
			n, from, err := echo.ReadFromUDP(b)
			if err != nil {
				return
			}
			echo.WriteToUDP(b[:n], from)
		}
	}()
	free := func() string {
		c, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
		return c.LocalAddr().String()
	}
	pub, app := free(), free()
	fixed := "obfs = " + marker + "\nlog-interval = 200ms\n"
	live := []string{
		"fec = 20:0:10\ntarget = 2\n",
		"fec = 20:0\n",
		"fec = 20:0:4\ntarget = 1\nshort-target = off\n",
		"fec = 20:4\nblock-timeout = 2ms\n",
		"fec = 20:1:20\nshort-target = 1\nshort-min = 1\nlog-interval = off\n",
	}
	if pipe == "" {
		live[1] += "pace = 100M:8ms\n"
		live[2] += "pace = 40M:4ms\n"
	}
	type proc struct {
		cmd  *exec.Cmd
		conf string
		out  *syncBuf
		role string
	}
	text := func(i int) string {
		s := fixed
		if strings.Contains(live[i], "log-interval") {
			s = strings.Replace(s, "log-interval = 200ms\n", "", 1)
		}
		return s + live[i]
	}
	start := func(role string, args ...string) *proc {
		p := &proc{conf: filepath.Join(dir, role+".conf"), out: &syncBuf{}, role: role}
		tr := filepath.Join(dir, "tr-"+role)
		if err := os.Mkdir(tr, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := replaceFile(p.conf, text(0)); err != nil {
			t.Fatal(err)
		}
		switch {
		case pipe == "": // not together with pipeline tx
			args = append([]string{"-o", "trace=" + role + ":" + tr}, args...)
		case role == "server": // rx above 1 is for a client
			args = append([]string{"-o", "pipeline=2/"}, args...)
		default:
			args = append([]string{"-o", "pipeline=" + pipe}, args...)
		}
		p.cmd = exec.Command(os.Args[0], append([]string{"-config", p.conf, "-o", "status-file=" + filepath.Join(dir, "st-"+role)}, args...)...)
		p.cmd.Env = append(os.Environ(), "FECFWD_TEST_MAIN=1")
		p.cmd.Stdout, p.cmd.Stderr = p.out, p.out
		if err := p.cmd.Start(); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() {
			p.cmd.Process.Kill()
			p.cmd.Wait()
			if t.Failed() {
				o := p.out.String()
				t.Logf("%s:\n%s", role, o[max(0, len(o)-4000):])
			}
		})
		return p
	}
	srv := start("server", "-s", "udp:"+echo.LocalAddr().String(), pub)
	cli := start("client", "udp:"+app, pub)

	c, err := net.Dial("udp4", app)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	b := make([]byte, 2000)
	for end := time.Now().Add(20 * time.Second); ; time.Sleep(20 * time.Millisecond) { // until both are up
		c.Write([]byte("up?"))
		c.SetReadDeadline(time.Now().Add(100 * time.Millisecond))
		if _, err := c.Read(b); err == nil {
			break
		}
		if time.Now().After(end) {
			t.Fatal("no traffic")
		}
	}
	time.Sleep(200 * time.Millisecond)

	const packets = 12000
	var back [packets]atomic.Int32
	var sent, got atomic.Int64
	go func() {
		b := make([]byte, 2000)
		for {
			c.SetReadDeadline(time.Now().Add(30 * time.Second))
			n, err := c.Read(b)
			if err != nil {
				return
			}
			if n >= 100 {
				back[binary.BigEndian.Uint32(b)].Add(1)
				got.Add(1)
			}
		}
	}()
	trafficDone := make(chan struct{})
	go func() {
		defer close(trafficDone)
		for i := range packets {
			p := make([]byte, 100+i*37%1100)
			binary.BigEndian.PutUint32(p, uint32(i))
			for w := 0; sent.Load()-got.Load() >= 48 && w < 5000; w++ {
				time.Sleep(100 * time.Microsecond)
			}
			c.Write(p)
			sent.Add(1)
			if i%50 == 0 {
				time.Sleep(3 * time.Millisecond)
			}
		}
	}()
	n := 0
	for busy := true; busy; {
		select {
		case <-trafficDone:
			busy = false
		case <-time.After(40 * time.Millisecond):
			n++
			for j, p := range []*proc{srv, cli} {
				if err := replaceFile(p.conf, text((n+2*j)%len(live))); err != nil {
					t.Fatal(err)
				}
				p.cmd.Process.Signal(syscall.SIGHUP)
			}
		}
	}
	waitFor(t, "all packets back", func() bool { return got.Load() >= packets })
	time.Sleep(100 * time.Millisecond)
	for i := range back {
		if v := back[i].Load(); v != 1 {
			t.Fatalf("packet %d came back %d times", i, v)
		}
	}
	for _, p := range []*proc{srv, cli} {
		p.cmd.Process.Signal(syscall.SIGTERM)
		p.cmd.Wait()
		o := p.out.String()
		if strings.Contains(o, "DATA RACE") || strings.Contains(o, "panic") {
			t.Errorf("%s: a race or a panic", p.role)
		}
		if strings.Contains(o, marker) {
			t.Errorf("%s: the log has the secret", p.role)
		}
		if k := strings.Count(o, "reload: fec"); k < 5 || strings.Contains(o, "refused") {
			t.Errorf("%s: %d reloads, or one refused", p.role, k)
		}
		if fs := files(t, filepath.Join(dir, "tr-"+p.role)); pipe != "" {
		} else if _, err := tracejoin.Load(fs); err != nil || len(fs) < 10 {
			t.Errorf("%s: trace: %d files, %v", p.role, len(fs), err)
		}
	}
	t.Logf("%d reloads", n)
}
