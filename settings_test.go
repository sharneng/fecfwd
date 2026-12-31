package main

import (
	"io"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

// The tests run with the settings of a plain UDP client.
func init() { conf = mustSettings("-c -l 127.0.0.1:0 -r 127.0.0.1:9") }

// parseArgs parses and validates a command line, split at spaces.
func parseArgs(line string) (*settings, error) {
	o, err := parseOptions("fecfwd", strings.Fields(line), io.Discard)
	if err != nil {
		return nil, err
	}
	return o.validate()
}

func mustSettings(line string) *settings {
	s, err := parseArgs(line)
	if err != nil {
		panic(line + ": " + err.Error())
	}
	return s
}

// setConf makes a changed copy of the settings current. The function it returns puts the ones
// before it back: a test passes it to t.Cleanup, a helper that changes settings only while it runs
// defers it.
func setConf(change func(*settings)) (restore func()) {
	old := conf
	c := *old
	change(&c)
	conf = &c
	return func() { conf = old }
}

// Validating the settings of all four setups opens nothing, starts nothing and sets no globals,
// also with every option that makes start do so.
func TestValidateHasNoEffect(t *testing.T) {
	dir := t.TempDir()
	tunTestKeys(t, dir)
	const both = " -trace @/tr -trace-leg x -status @/st -pace 50M -pace-obs -wire-gso -k - -pipe-prof -f 20:0:20 -shorteps 1 -steer"
	files := func() (n int) {
		fds, err := os.ReadDir("/dev/fd")
		if err != nil {
			t.Skip(err)
		}
		return len(fds)
	}
	globals := func() []any {
		return []any{conf, tunAuth, ob, trc, pm, gsoOn, shortTbl == nil, maxPayload, maxInner, maxRecv, bufSize}
	}
	fds, gs, gl := files(), runtime.NumGoroutine(), globals()
	for _, c := range []struct {
		name, args string
		check      func(s *settings) bool
	}{
		{"UDP client", "-c -l 127.0.0.1:1234 -r wg.invalid:domain -local-peer wg.invalid:5 -pipeline 3" + strings.Replace(both, "-k -", "-k x -gso", 1),
			func(s *settings) bool {
				return s.client && s.remote.addr == nil && s.localPeer.addr == nil && s.pipeline == 3 && s.key == "x" && s.size == sizesFor(defaultMaxPayload)
			}},
		{"UDP server", "-s -l :1234 -r 127.0.0.1:9" + strings.Replace(both, "-k -", "-kfile @/c.private", 1),
			func(s *settings) bool { return s.server && s.listen.addr.Port == 1234 && len(s.key) > 0 }},
		{"TUN client", "-c -l :0 -r 127.0.0.1:9 -tun t0 -tun-private-key @/c.private -tun-peer-key @/s.public -tun-auth-keyfile @/psk -tun-auth-alg gcm -tun-wire-trace @/w" + both,
			func(s *settings) bool {
				return s.tunKeys.mode == tunGCM && s.key == pskObfsKey(s.tunKeys.psk) && s.size.payload == 1500-28-hdrLen-2-tunOverhead-obfsOvh
			}},
		{"TUN server", "-s -l :1234 -tun t0 -tun-private-key @/s.private -tun-peer-key @/c.public -tun-auth-keyfile @/psk -tun-allow-src 10.0.0.1/8 -tun-wire-trace @/w -pipeline 2" + both,
			func(s *settings) bool {
				return s.server && s.remote.addr != nil && s.tunAllow[0].String() == "10.0.0.0/8" && s.pipeline == 2
			}},
	} {
		s, err := parseArgs(strings.ReplaceAll(c.args, "@", dir))
		if err != nil {
			t.Errorf("%s: %v", c.name, err)
			continue
		}
		if s.k != 20 || s.min != 0 || s.max != 20 || !s.adaptive || s.minPar != 2 || s.pace == nil || s.pace.Rate != 50e6/8 || !c.check(s) {
			t.Errorf("%s: %+v", c.name, s)
		}
	}
	if n := files(); n != fds {
		t.Errorf("%d files open, %d before", n, fds)
	}
	if n := runtime.NumGoroutine(); n > gs {
		t.Errorf("%d goroutines, %d before", n, gs)
	}
	for i, v := range globals() {
		if v != gl[i] {
			t.Errorf("global %d is %v, was %v", i, v, gl[i])
		}
	}
	if left, _ := filepath.Glob(filepath.Join(dir, "*")); len(left) != 5 { // the keys
		t.Errorf("files: %v", left)
	}
}

// An address without names is resolved once, by the validation, to what start would get; names
// are left for start.
func TestParseEndpoint(t *testing.T) {
	for _, c := range []struct {
		v     string
		known bool
	}{
		{"", true}, {":", true}, {":5", true}, {"1.2.3.4:", true}, {"1.2.3.4:+5", true}, {"0.0.0.0:0", true}, {"[::ffff:1.2.3.4]:5", true},
		{"localhost:5", false}, {"localhost:", false}, {"1.2.3.4:domain", false}, {":domain", false},
	} {
		e, err := parseEndpoint(c.v)
		if err != nil || (e.addr != nil) != c.known {
			t.Errorf("%q: %v, %v; want known %v", c.v, e.addr, err, c.known)
			continue
		}
		want, err := net.ResolveUDPAddr("udp4", c.v)
		if err != nil {
			t.Logf("%q: %v", c.v, err) // no such name on this machine
			continue
		}
		if got, err := e.resolve(); err != nil || got.String() != want.String() {
			t.Errorf("%q: %v, %v; want %v", c.v, got, err, want)
		}
	}
	for _, v := range []string{"x", "localhost:65536", "localhost:-1", "1.2.3.4:65536", "[::1]:5", "a:b:c"} {
		_, want := net.ResolveUDPAddr("udp4", v)
		if _, err := parseEndpoint(v); err == nil || want == nil || err.Error() != want.Error() {
			t.Errorf("%q: %v, want %v", v, err, want)
		}
	}
}

// The options are reported before the machine's errors, whatever their order was (issue #92),
// and an option error leaves no trace file behind.
func TestOptionErrorsFirst(t *testing.T) {
	dir := t.TempDir()
	tunTestKeys(t, dir)
	tun := "-c -l :0 -r 127.0.0.1:9 -tun t0 -tun-private-key @/c.private -tun-peer-key @/s.public -tun-auth-keyfile @/psk -tun-wire-trace @/"
	for _, c := range []struct{ args, want string }{
		{tun + "psk", "open @/psk: file exists\n"},
		{tun + "psk -peer-max 999", "-peer-max 999: want 0..254\n"},
		{tun + "new -r localhost:0", "-tun hub/unsafe mode needs a local UDP port; initiator/unsafe mode needs a remote IP and port\n"},
		{tun + "new -peer-max 999", "-peer-max 999: want 0..254\n"},
	} {
		at := func(s string) string { return strings.ReplaceAll(s, "@", dir) }
		if code, out, errs := runMain(t, strings.Fields(at(c.args))...); code != 1 || out != "" || errs != at(c.want) {
			t.Errorf("%s: exit %d, %q, %q; want %q", c.args, code, out, errs, at(c.want))
		}
	}
	if _, err := os.Stat(filepath.Join(dir, "new")); !os.IsNotExist(err) {
		t.Errorf("the wire trace is there: %v", err)
	}
}
