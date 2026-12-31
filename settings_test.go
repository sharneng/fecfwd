package main

import (
	"net"
	"strings"
	"testing"
)

// The tests run with the settings of a plain UDP client.
func init() {
	c, err := loadLine("", "udp:127.0.0.1:0 127.0.0.1:9", "")
	if err != nil {
		panic(err)
	}
	conf = c.settings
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

// An address without a name is resolved once, by the validation, to what start would get; names
// are left for start.
func TestParseEndpoint(t *testing.T) {
	for _, c := range []struct {
		v     string
		known bool
	}{
		{"", true}, {":", true}, {":5", true}, {"1.2.3.4:", true}, {"1.2.3.4:+5", true}, {"0.0.0.0:0", true}, {"[::ffff:1.2.3.4]:5", true},
		{"localhost:5", false}, {"localhost:", false},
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
		if got, err := e.resolve("WIRE"); err != nil || got.String() != want.String() {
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

// A name that can't be looked up isn't in the error: it could be a key.
func TestResolveErrors(t *testing.T) {
	e, _, ok := hostPort("no-such-host.invalid:5")
	if !ok {
		t.Fatal("not accepted")
	}
	if _, err := e.resolve("WIRE"); err == nil || !strings.HasPrefix(err.Error(), "WIRE: ") || strings.Contains(err.Error(), "invalid") {
		t.Errorf("%v", err)
	}
	if _, err := resolveLocalPeer(e); err == nil || !strings.HasPrefix(err.Error(), "local-endpoint: ") || strings.Contains(err.Error(), "invalid") {
		t.Errorf("%v", err)
	}
	if a, err := resolveLocalPeer(endpoint{}); a != nil || err != nil {
		t.Errorf("unset: %v, %v", a, err)
	}
}
