package main

import (
	"math"
	"strings"
	"testing"
)

const checkedTUN = `role: server
LOCAL           = tun:fec0  (argument 25)
WIRE            = :41000  (argument 26)
fec             = 20:0:10  (argument 4)
target          = 1!  (argument 8)
private-key     = set  (argument 16)
cipher          = gcm  (argument 22)
mtu             = 1480  (argument 14)
obfs            = derived  (default)
gso             = 64/  (argument 12)
pipeline        = 1/1  (default)
short-target    = 1  (argument 10)
short-min       = 2  (argument 6)
block-timeout   = 4ms  (default)
pace            = off  (default)
sockbuf         = 4MiB  (default)
largest MTU for fec0: 1384
warning: LOCAL: the device doesn't exist here (yet), so its MTU isn't checked
`

const checkedUDP = `role: client
fec             = 20:0  (argument 2)
target          = 0.1! (no effect: fec is fixed)  (default)
private-key     = not set  (default)
cipher          = not set  (default)
obfs            = set  (argument 5)
gso             = 1/1  (default)
pipeline        = /2  (argument 7)
short-target    = 0.1 (no effect: fec is fixed)  (default)
short-min       = 0  (default)
block-timeout   = 4ms  (default)
pace            = off  (default)
sockbuf         = 4MiB  (default)
largest UDP payload from the local program: 1500 bytes; if it is WireGuard, its MTU can be at most 1468
`

// The harness's own options come to the same settings in both forms, and a difference shows.
func TestSettings(t *testing.T) {
	const tun = "-s -f 20:0:10 -minpar 2 -target 1 -shorteps 1 -wire-gso -stats 1s -tun fec0 -maxpkt 1384 -l :41000 -tun-private-key a -tun-peer-key b -tun-auth-keyfile c -tun-auth-alg gcm -tun-allow-src 10.91.0.2/32 -k -"
	const udp = "-c -f 20:0 -pipeline 2 -stats 1s -l 127.0.0.1:5301 -r 10.73.0.10:41000 -k x"
	for _, c := range []struct {
		old, checked string
		same         bool
	}{
		{tun, checkedTUN, true},
		{udp, checkedUDP, true},
		{tun + " -report-target -status /x", checkedTUN, true},
		{tun + " -steer", checkedTUN, false},
		{tun + " -maxpkt 1300", checkedTUN, false},
		{tun + " -k x", checkedTUN, false},
		{tun + " -shorteps 0", checkedTUN, false},
		{tun + " -gso", checkedTUN, false},
		{udp + " -pipeline-tx 2", checkedUDP, false},
		{udp + " -minpar 1", checkedUDP, false},
	} {
		old, err := oldSettings(strings.Fields(c.old))
		if err != nil {
			t.Fatal(err)
		}
		now, err := newSettings(c.checked)
		if err != nil {
			t.Fatal(err)
		}
		if (old == now) != c.same {
			t.Errorf("%s:\n%s\nnew:\n%s", c.old, old, now)
		}
	}
	for _, bad := range []string{"-nosuch 1", "-f", "x", "-maxpkt"} {
		if s, err := oldSettings(strings.Fields(bad)); err == nil {
			t.Errorf("%s: accepted as %s", bad, s)
		}
	}
	for _, bad := range []string{"", "role: client\n", strings.Replace(checkedUDP, "gso ", "gsx ", 1)} {
		if s, err := newSettings(bad); err == nil {
			t.Errorf("%.30q: accepted as %s", bad, s)
		}
	}
}

func TestOptionTable(t *testing.T) {
	mk := func(m map[string]string) map[string]map[string]map[string][]run {
		return map[string]map[string]map[string][]run{"s": {"c": {"A": {{meta: m, mbps: math.NaN()}}}}}
	}
	if s := optionTable(mk(map[string]string{"hub": "A"})); s != "" {
		t.Errorf("without the forms: %q", s)
	}
	s := optionTable(mk(map[string]string{"leg": "udp", "hub": "A", "hub_form": "old", "hub_flags": "-s  -f 20:0 ", "hub_settings": "fec=20:0"}))
	if !strings.Contains(s, "| udp | hub | A (old) | `-s -f 20:0` | fec=20:0 | A |") {
		t.Errorf("%s", s)
	}
}
