package main

import (
	"bytes"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

// psk = derived (issue #96).

func unhex(t *testing.T, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// The expected value was calculated with OpenSSL's X25519 and HMAC-SHA256 as RFC 5869 describes
// HKDF, not with this code. The private keys are 32 times 1 (client) and 32 times 2 (server).
func TestDerivePSKVector(t *testing.T) {
	cl, srv := bytes.Repeat([]byte{1}, 32), bytes.Repeat([]byte{2}, 32)
	clPub := unhex(t, "a4e09292b651c278b9772c569f5fa9bb13d906b46ab68c9df9dc2b4409f8a209")
	srvPub := unhex(t, "ce8d3ad1ccb633ec7b70c17814a5c76ecd029685050d344745ba05870e587d59")
	want := unhex(t, "00fb48b3cbc73bbc021fb2f651b563d60593a8f7e26fdcc87241ecf3bcaa87b5")
	a, err := derivePSK(cl, srvPub, false)
	if err != nil || !bytes.Equal(a, want) {
		t.Errorf("client: %x, %v", a, err)
	}
	b, err := derivePSK(srv, clPub, true)
	if err != nil || !bytes.Equal(b, want) {
		t.Errorf("server: %x, %v", b, err)
	}
	// The roles are part of it.
	if c, err := derivePSK(cl, srvPub, true); err != nil || bytes.Equal(c, want) {
		t.Errorf("the other role: %x, %v", c, err)
	}
}

// Peer keys that give an all-zero result are refused, by the settings and by the derivation.
var lowOrder = []string{
	"0000000000000000000000000000000000000000000000000000000000000000",
	"0100000000000000000000000000000000000000000000000000000000000000",
	"e0eb7a7c3b41b8ae1656e3faf19fc46ada098deb9c32b1fd866205165f49b800",
	"5f9c95bca3508c24b1d0b1559c83ef5b04445cc4581c8e86d8224eddd09f1157",
	"ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
	"edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
	"eeffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
	"0000000000000000000000000000000000000000000000000000000000000080",
}

func TestPSKLowOrderPeer(t *testing.T) {
	dir := configDir(t)
	for _, h := range lowOrder {
		peer := unhex(t, h)
		if p, err := derivePSK(bytes.Repeat([]byte{1}, 32), peer, false); err == nil || p != nil {
			t.Errorf("%s: derived %x", h, p)
		}
		for _, psk := range []string{"derived", "file:@/psk"} {
			_, err := loadLine(dir, "tun:t0 a:1", "private-key = file:@/c.private\npsk = "+psk+"\npeer-key = "+base64.StdEncoding.EncodeToString(peer))
			if err == nil || !strings.Contains(err.Error(), "peer-key: not a valid X25519 public key") {
				t.Errorf("%s with psk %s: %v", h, psk, err)
			}
		}
	}
	_, err := loadLine(dir, "tun:t0 a:1", "private-key = file:@/c.private\npsk = derived\npeer-key = file:@/c.public")
	if err == nil || !strings.Contains(err.Error(), "it belongs to private-key") {
		t.Errorf("equal keys: %v", err)
	}
}

// pskEnd is one end of a link as start makes it from its settings.
func pskEnd(t *testing.T, dir string, server bool, psk, rest string) *tunTransport {
	t.Helper()
	args, keys := "tun:t0 a:1", "private-key = file:@/c.private\npeer-key = file:@/s.public\n"
	if server {
		args, keys = "-s tun:t0 :1", "private-key = file:@/s.private\npeer-key = file:@/c.public\ntun-allow = 10.0.0.0/8\n"
	}
	c, err := loadLine(dir, args, keys+"psk = "+psk+"\n"+rest)
	if err != nil {
		t.Fatal(err)
	}
	if err := c.startKeys(); err != nil {
		t.Fatal(err)
	}
	k := c.tunKeys
	tr := newTunTransport(c.client, k.mode, k.own, k.peer, k.psk)
	if c.key != "" {
		tr.ob = newObfs(c.key)
	}
	return tr
}

func pskPeers(c, s *tunTransport) *tunObfsPeers {
	p := &tunObfsPeers{c: c, s: s, now: time.Now(),
		cAddr: &net.UDPAddr{IP: net.IPv4(192, 0, 2, 1), Port: 1234}, sAddr: &net.UDPAddr{IP: net.IPv4(192, 0, 2, 2), Port: 5678}}
	c.remote = p.sAddr
	c.send = func(b []byte, _ *net.UDPAddr) { p.cSent = append(p.cSent, bytes.Clone(b)) }
	s.send = func(b []byte, _ *net.UDPAddr) { p.sSent = append(p.sSent, bytes.Clone(b)) }
	return p
}

// receive gives t a datagram as the socket does.
func pskReceive(t *tunTransport, b []byte, from *net.UDPAddr, now time.Time) int {
	b = append(bytes.Clone(b), make([]byte, 64)...)
	n := len(b) - 64
	if t.ob != nil {
		return t.openWire(b, n, from, now)
	}
	return t.open(b, n, from, now)
}

// exchange runs a handshake and says whether both ends have a session.
func (p *tunObfsPeers) exchange() bool {
	p.c.tick(p.now)
	for range 3 {
		c, s := p.cSent, p.sSent
		p.cSent, p.sSent = nil, nil
		for _, b := range c {
			pskReceive(p.s, b, p.cAddr, p.now)
		}
		for _, b := range s {
			pskReceive(p.c, b, p.sAddr, p.now)
		}
	}
	return p.c.active != nil && p.s.active != nil && p.c.active.id == p.s.active.id
}

func TestPSKLinks(t *testing.T) {
	dir := configDir(t)
	for _, m := range tunModes {
		for _, obfs := range []string{"", "obfs = off\n"} {
			for _, psk := range [][2]string{{"derived", "derived"}, {"file:@/psk", "file:@/psk.b64"}, {"derived", "file:@/psk"}, {"file:@/psk", "derived"}} {
				name := fmt.Sprintf("%s %q %v", m.name, obfs, psk)
				rest := "cipher = " + m.name + "\n" + obfs
				p := pskPeers(pskEnd(t, dir, false, psk[0], rest), pskEnd(t, dir, true, psk[1], rest))
				if (p.c.ob == nil) != (obfs != "") {
					t.Fatalf("%s: obfs is wrong", name)
				}
				same := (psk[0] == "derived") == (psk[1] == "derived")
				if up := p.exchange(); up != same {
					t.Errorf("%s: session %v, want %v", name, up, same)
					continue
				}
				if !same {
					if p.c.active != nil || p.s.active != nil || p.s.pending != nil || p.s.c.initReads.Load() != 0 {
						t.Errorf("%s: a mismatch got past the first check", name)
					}
					continue
				}
				inner := []byte("hello from the client")
				for _, x := range []struct {
					from, to *tunTransport
					addr     *net.UDPAddr
				}{{p.c, p.s, p.cAddr}, {p.s, p.c, p.sAddr}} {
					s := x.from.active
					seq, _ := s.reserve(1)
					b := tunSeal(s.tx, m.mode, s.id, seq, make([]byte, len(inner)+tunOverhead), inner)
					if x.from.ob != nil {
						b = x.from.ob.wrap(make([]byte, len(b)+obfsOvh+1), b)
					}
					if n := pskReceive(x.to, b, x.addr, p.now); n != len(inner) {
						t.Errorf("%s: %d bytes arrived", name, n)
					}
				}
			}
		}
	}
}

// A first packet with a wrong tag is dropped before any public-key work.
func TestPSKWrongTag(t *testing.T) {
	dir := configDir(t)
	for _, psk := range []string{"derived", "file:@/psk"} {
		c, s := pskEnd(t, dir, false, psk, "obfs = off"), pskEnd(t, dir, true, psk, "obfs = off")
		s.send = func([]byte, *net.UDPAddr) { t.Error("an answer to a wrong tag") }
		now := time.Now()
		if err := c.startInit(now); err != nil {
			t.Fatal(err)
		}
		from := &net.UDPAddr{IP: net.IPv4(192, 0, 2, 1), Port: 1234}
		for i := range c.initPacket {
			b := bytes.Clone(c.initPacket)
			b[i] ^= 1
			s.open(b, len(b), from, now)
		}
		if n := s.c.initReads.Load(); n != 0 || s.pending != nil || !s.lastAttempt.IsZero() || s.c.badHandshakeMAC.Load() == 0 {
			t.Errorf("psk %s: %d Noise reads", psk, n)
		}
	}
}

// Loading, which is all that -check does, never derives, but knows the sizes.
func TestPSKCheckDoesNotDerive(t *testing.T) {
	dir := configDir(t)
	c, err := loadLine(dir, "tun:t0 a:1", "private-key = file:@/c.private\npeer-key = file:@/s.public\npsk = derived\n")
	if err != nil {
		t.Fatal(err)
	}
	if c.tunKeys.psk != nil || c.key != "" {
		t.Error("derived without a start")
	}
	if c.size.payload != 1404 {
		t.Errorf("largest packet %d, want 1404 with obfs", c.size.payload)
	}
	var out bytes.Buffer
	c.print(&out)
	if s := out.String(); !strings.Contains(s, "psk             = derived  (test.conf line 3)") || !strings.Contains(s, "obfs            = derived  (default)") {
		t.Errorf("-check prints %s", s)
	}
}

// A psk that is left out or wrong stops both -check and a start with the same error, in the file
// and with -o.
func TestPSKErrors(t *testing.T) {
	dir := configDir(t)
	at := func(s string) string { return strings.ReplaceAll(s, "@", dir) }
	keys := at("private-key = file:@/c.private\npeer-key = file:@/s.public\n")
	conf := filepath.Join(dir, "x.conf")
	secrets := []string{marker}
	for _, n := range []string{"c.private.b64", "psk.b64"} {
		b, err := os.ReadFile(filepath.Join(dir, n))
		if err != nil {
			t.Fatal(err)
		}
		secrets = append(secrets, strings.TrimSpace(string(b)))
	}
	if err := os.WriteFile(filepath.Join(dir, "malformed"), []byte(marker), 0o600); err != nil {
		t.Fatal(err)
	}
	type test struct{ file, arg, want string }
	tests := []test{
		{"", "", "psk is not set: "},
		{"psk =", "", "line 3: psk: the value is empty"},
		{"psk = " + marker, "", "line 3: psk: want 44 characters of base64"},
		{"psk = Derived", "", "line 3: psk: want 44 characters of base64"},
		{"", "psk=", "argument 2: psk"},
		{"psk = derived", "psk=file:@/none", "argument 2: psk: file not found"}, // the command line wins, also when it is wrong
	}
	bad := []test{{"file:", "", "psk: "}, {"file:@/none", "", "psk: file not found"}, {"file:@/blank", "", "psk: its file has no key"}, {"file:@/short", "", "psk: its file has no key"}, {"file:@/malformed", "", "psk: its file has no key"}}
	if os.Geteuid() != 0 && runtime.GOOS != "windows" {
		if err := os.WriteFile(filepath.Join(dir, "locked"), nil, 0); err != nil {
			t.Fatal(err)
		}
		bad = append(bad, test{"file:@/locked", "", "psk: "})
	}
	for _, b := range bad {
		tests = append(tests, test{"psk = " + b.file, "", "line 3: " + b.want}, test{"", "psk=" + b.file, "argument 2: " + b.want})
	}
	for _, c := range tests {
		if err := os.WriteFile(conf, []byte(keys+at(c.file)+"\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		var args []string
		if c.arg != "" {
			args = []string{"-o", at(c.arg)}
		}
		args = append(args, "-config", conf, "tun:t0", "127.0.0.1:1")
		code, out, start := runMain(t, args...)
		if code != 1 || out != "" || !strings.Contains(start, c.want) {
			t.Errorf("%q %q: exit %d, %q; want %q", c.file, c.arg, code, start, c.want)
		}
		code, _, check := runMain(t, append(args, "-check")...)
		if code != 1 || check != start {
			t.Errorf("%q %q: -check says %q, a start %q", c.file, c.arg, check, start)
		}
		for _, s := range secrets {
			if strings.Contains(start+check, s) {
				t.Errorf("%q %q: shows a secret", c.file, c.arg)
			}
		}
	}
}

// Every reload that changes the psk or where it comes from is refused. Another one keeps the
// derived secret from the start.
func TestPSKReload(t *testing.T) {
	const keys = "private-key = file:@/k1\npeer-key = file:@/s.public\n"
	start := func(psk string) *reloadRig {
		r := &reloadRig{t: t, dir: configDir(t)}
		r.copy("c.private", "k1")
		r.copy("psk", "k2")
		other(r)
		r.start("tun:t0 hub.invalid:51840", keys+psk)
		if err := r.c.startKeys(); err != nil {
			t.Fatal(err)
		}
		return r
	}
	const live = "\nshort-min = 1\n"

	r := start("psk = derived")
	secret := r.c.tunKeys.psk
	r.write(keys + "psk = derived" + live)
	if out := r.reload(); !strings.HasPrefix(out, "reload: short-min ") {
		t.Errorf("another setting: %q", out)
	}
	if &r.c.tunKeys.psk[0] != &secret[0] || r.c.key != pskObfsKey(secret) {
		t.Error("the secret from the start isn't kept")
	}
	if out := r.reload(); out != "reload: nothing changed\n" {
		t.Errorf("no change: %q", out)
	}
	r.write(keys + "psk = file:@/k2")
	r.refused("derived to a key", "only a restart can change psk, obfs\n")
	// Even a file with the very same secret is another source.
	if err := os.WriteFile(filepath.Join(r.dir, "same"), secret, 0o600); err != nil {
		t.Fatal(err)
	}
	r.write(keys + "psk = file:@/same")
	r.refused("derived to the same key", "only a restart can change psk\n")
	r.write(keys)
	r.refused("derived removed", "psk is not set")
	r.write(keys + "psk = derived" + live)
	r.copy("o.private", "k1")
	r.refused("another private key", "only a restart can change private-key, psk, obfs\n")

	r = start("psk = file:@/k2")
	r.write(keys + "psk = derived" + live)
	r.refused("a key to derived", "only a restart can change psk, obfs\n")
	r.write(keys + live)
	r.refused("key removed", "psk is not set")
	r.write(keys + "psk = file:@/k2" + live)
	r.copy("o.public", "k2")
	r.refused("another content", "only a restart can change psk, obfs\n")
}
