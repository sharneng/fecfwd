package main

import (
	"bytes"
	"crypto/ecdh"
	"crypto/hmac"
	crand "crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	tf "github.com/sharneng/fecfwd/internal/tracefmt"
	"golang.org/x/net/ipv4"
)

// tunObfsPeers is a client and hub with -k - (the key derived from their PSK), and the
// datagrams each sends on its control path.
type tunObfsPeers struct {
	c, s         *tunTransport
	cAddr, sAddr *net.UDPAddr
	now          time.Time
	cSent, sSent [][]byte
	// the last handshake's datagrams, as sent
	init, resp, conf []byte
}

func newTunObfsPeers(t *testing.T, mode byte) *tunObfsPeers {
	t.Helper()
	c, s := tunTestPeers(t, mode)
	if c.obfsKey() != s.obfsKey() {
		t.Fatal("the two ends derive different keys from one PSK")
	}
	c.ob, s.ob = newObfs(c.obfsKey()), newObfs(s.obfsKey())
	p := &tunObfsPeers{c: c, s: s, now: time.Now(),
		cAddr: &net.UDPAddr{IP: net.IPv4(192, 0, 2, 1), Port: 1234}, sAddr: &net.UDPAddr{IP: net.IPv4(192, 0, 2, 2), Port: 5678}}
	c.remote = p.sAddr
	c.send = func(b []byte, _ *net.UDPAddr) { p.cSent = append(p.cSent, bytes.Clone(b)) }
	s.send = func(b []byte, _ *net.UDPAddr) { p.sSent = append(p.sSent, bytes.Clone(b)) }
	return p
}

// handshake runs initiation, response and confirmation as wire datagrams (openWire).
func (p *tunObfsPeers) handshake(t *testing.T) {
	t.Helper()
	p.cSent, p.sSent = nil, nil
	p.c.tick(p.now)
	if len(p.cSent) != 1 {
		t.Fatalf("client sent %d initiations", len(p.cSent))
	}
	init := p.cSent[0]
	if n := len(init); n < tunInitLen+obfsPre+1 || n > tunInitLen+obfsOvh {
		t.Fatalf("wrapped initiation of %d bytes", n)
	}
	p.s.openWire(bytes.Clone(init), len(init), p.cAddr, p.now)
	if len(p.sSent) != 1 || p.s.pending == nil {
		t.Fatalf("hub: %d responses, pending %v", len(p.sSent), p.s.pending != nil)
	}
	resp := p.sSent[0]
	if n := len(resp); n < tunResponseLen+obfsPre+1 || n > tunResponseLen+obfsOvh {
		t.Fatalf("wrapped response of %d bytes", n)
	}
	p.c.openWire(bytes.Clone(resp), len(resp), p.sAddr, p.now)
	if p.c.active == nil || len(p.cSent) != 2 {
		t.Fatal("client: no session or no confirmation")
	}
	conf := p.cSent[1]
	p.s.openWire(bytes.Clone(conf), len(conf), p.cAddr, p.now)
	if p.s.active == nil || p.s.active.id != p.c.active.id {
		t.Fatal("hub: session not confirmed")
	}
	p.init, p.resp, p.conf = init, resp, conf
}

func tunObfsData(i, n int) []byte {
	b := bytes.Repeat([]byte{byte(i)}, n)
	b[0] = tData
	return b
}

// With -k in TUN mode, the handshake and data round-trip through the outermost mask, in both
// modes and both directions; the receiver unmasks and then checks the tag.
func TestTunObfsRoundTrip(t *testing.T) {
	for _, mode := range []byte{tunGMAC, tunGCM} {
		p := newTunObfsPeers(t, mode)
		p.handshake(t)
		// received control bytes count the datagrams as they arrived, outer framing included
		if got, want := p.s.c.controlRxBytes.Load(), uint64(len(p.init)+28+len(p.conf)+28); got != want {
			t.Fatalf("mode %d: hub control rx %d bytes, want %d", mode, got, want)
		}
		if got, want := p.c.c.controlRxBytes.Load(), uint64(len(p.resp)+28); got != want {
			t.Fatalf("mode %d: client control rx %d bytes, want %d", mode, got, want)
		}
		for _, dir := range []struct {
			from, to *tunTransport
			addr     *net.UDPAddr
		}{{p.c, p.s, p.cAddr}, {p.s, p.c, p.sAddr}} {
			cap := &tunBatchCapture{limit: 1 << 30}
			w := &tunWireWriter{t: dir.from, bw: cap, ob: dir.from.ob}
			var ms []ipv4.Message
			for i := range 20 {
				ms = append(ms, ipv4.Message{Buffers: [][]byte{tunObfsData(i, 100+i*50)}})
			}
			if n, err := w.WriteBatch(ms, 0); n != len(ms) || err != nil {
				t.Fatalf("mode %d: sent %d, %v", mode, n, err)
			}
			sent := uint64(0)
			for _, b := range cap.packets {
				sent += uint64(len(b) + 28)
			}
			tx0, rx0 := dir.from.c.wireTxBytes.Load()-sent, dir.to.c.wireRxBytes.Load()
			for i, b := range cap.packets {
				if string(b[obfsPre:obfsPre+4]) == "FT01" {
					t.Fatalf("mode %d: packet %d: plain TUN prefix on the wire", mode, i)
				}
				if n := dir.to.openWire(b, len(b), dir.addr, p.now); n != len(ms[i].Buffers[0]) || !bytes.Equal(b[:n], ms[i].Buffers[0]) {
					t.Fatalf("mode %d: packet %d: openWire gave %d", mode, i, n)
				}
			}
			// a lossless link: data bytes received equal bytes sent, both as datagrams
			if tx, rx := dir.from.c.wireTxBytes.Load()-tx0, dir.to.c.wireRxBytes.Load()-rx0; tx != sent || rx != sent {
				t.Fatalf("mode %d: wire bytes tx %d rx %d, want %d", mode, tx, rx, sent)
			}
		}
	}
}

// Every byte the tag covers is still checked under the mask: flipping any byte of a wrapped
// data packet, except the padding bytes themselves (which carry nothing), gets it rejected.
// A wrong mask key is rejected too.
func TestTunObfsTamper(t *testing.T) {
	for _, mode := range []byte{tunGMAC, tunGCM} {
		p := newTunObfsPeers(t, mode)
		p.handshake(t)
		cap := &tunBatchCapture{limit: 1}
		w := &tunWireWriter{t: p.c, bw: cap, ob: p.c.ob}
		inner := tunObfsData(1, 200)
		w.pads = []int8{7}
		if n, _ := w.WriteBatch([]ipv4.Message{{Buffers: [][]byte{inner}}}, 0); n != 1 {
			t.Fatal("not sent")
		}
		wire := cap.packets[0]
		sealed := len(wire) - obfsPre - 7 - 1
		if sealed != len(inner)+tunOverhead {
			t.Fatalf("mode %d: wire %d bytes, want %d with padding 7", mode, len(wire), len(inner)+tunOverhead+obfsPre+8)
		}
		for i := range wire {
			if i >= obfsPre+sealed && i < len(wire)-1 {
				continue // padding
			}
			b := bytes.Clone(wire)
			b[i] ^= 0x40
			before := p.s.c.badTag.Load() + p.s.c.badSession.Load() + p.s.c.badSize.Load() + p.s.c.badSeq.Load()
			if n := p.s.openWire(b, len(b), p.cAddr, p.now); n >= 0 {
				t.Fatalf("mode %d: byte %d flipped: accepted (%d)", mode, i, n)
			}
			if after := p.s.c.badTag.Load() + p.s.c.badSession.Load() + p.s.c.badSize.Load() + p.s.c.badSeq.Load(); after == before {
				t.Fatalf("mode %d: byte %d flipped: rejected uncounted", mode, i)
			}
		}
		other := newObfs("another key")
		b := bytes.Clone(wire)
		p.s.ob, other = other, p.s.ob
		if n := p.s.openWire(b, len(b), p.cAddr, p.now); n >= 0 {
			t.Fatalf("mode %d: wrong mask key accepted", mode)
		}
		p.s.ob = other
		if n := p.s.openWire(wire, len(wire), p.cAddr, p.now); n != len(inner) {
			t.Fatalf("mode %d: the untampered packet: %d", mode, n)
		}
	}
}

// Across a capture (handshakes, keepalives, data), no byte at the start of the datagram is
// fixed: the salt and the masked 24-byte header vary per packet, session ID and prefix
// included. The handshakes' sizes vary too.
func TestTunObfsNoFixedBytes(t *testing.T) {
	var p *tunObfsPeers
	var capture [][]byte
	initSizes := map[int]bool{}
	for range 40 {
		p = newTunObfsPeers(t, tunGMAC) // a fresh link each time: same PSK, so same mask key
		p.handshake(t)
		capture = append(capture, p.cSent...)
		capture = append(capture, p.sSent...)
		initSizes[len(p.cSent[0])] = true
	}
	if len(initSizes) < 5 {
		t.Errorf("initiation sizes %v: want them varied", initSizes)
	}
	cap := &tunBatchCapture{limit: 1 << 30}
	w := &tunWireWriter{t: p.c, bw: cap, ob: p.c.ob}
	for i := range 100 {
		w.WriteBatch([]ipv4.Message{{Buffers: [][]byte{tunObfsData(i, 1200)}}}, 0)
	}
	capture = append(capture, cap.packets...)
	for off := 0; off < obfsPre+tunHeader; off++ {
		same := true
		for _, b := range capture[1:] {
			same = same && b[off] == capture[0][off]
		}
		if same {
			t.Errorf("offset %d: the same byte in all %d datagrams", off, len(capture))
		}
	}
}

// Through the encode loop's writer in TUN mode with -k and -wire-gso: the writer chooses the
// padding per run, the TUN writer seals and then wraps with it, the runs group, and every
// packet opens. The trace's wire length formula and the pacer's charge cover the real size.
func TestTunObfsWriterGSO(t *testing.T) {
	defer func(a *tunTransport, o *obfs, wg, on bool) { tunAuth, ob, *fWireGSO, gsoOn = a, o, wg, on }(tunAuth, ob, *fWireGSO, gsoOn)
	p := newTunObfsPeers(t, tunGCM)
	p.handshake(t)
	tunAuth, ob = p.c, p.c.ob
	*fWireGSO, gsoOn = true, true
	w := newWriter(sock{wire: true}, ob)
	if w.ob != nil || w.tw == nil || w.tw.ob != ob || w.pads == nil {
		t.Fatal("TUN writer: -k should move to the TUN writer")
	}
	f := &fakeGSOSend{}
	w.tw.bw = f
	w.mmsg = true
	wireGSO(w)
	if w.run == nil {
		t.Fatal("no padRun with -k -wire-gso in TUN mode")
	}
	if s := newSender(w, &pool{}); s.wrapOvh != tunOverhead+obfsOvh {
		t.Fatalf("charged overhead %d, want %d", s.wrapOvh, tunOverhead+obfsOvh)
	}
	sizes := append(slices.Repeat([]int{1000}, 30), slices.Repeat([]int{200}, 10)...)
	var inner [][]byte
	var pads []int
	for i, n := range sizes {
		b := tunObfsData(i, n)
		inner = append(inner, b)
		w.add(b, p.sAddr)
		pads = append(pads, int(w.pads[i]))
	}
	w.flush()
	if !slices.Equal(f.groups, []int{30, 10}) {
		t.Fatalf("groups %v, want [30 10]", f.groups)
	}
	h := tf.Header{Obfs: true, FixedWireOverhead: tunOverhead}
	salts := map[uint16]bool{}
	for i, b := range f.pkts {
		salts[binary.BigEndian.Uint16(b)] = true
		if wl := h.WireLen(&tf.Record{Len: uint16(len(inner[i])), Pad: byte(pads[i])}); wl != len(b) {
			t.Fatalf("packet %d: trace wire length %d, sent %d", i, wl, len(b))
		}
		if len(b)+28 > len(inner[i])+tunOverhead+obfsOvh+28 {
			t.Fatalf("packet %d: %d bytes, above the charge", i, len(b))
		}
		if n := p.s.openWire(b, len(b), p.cAddr, p.now); n != len(inner[i]) || !bytes.Equal(b[:n], inner[i]) {
			t.Fatalf("packet %d: openWire gave %d", i, n)
		}
	}
	if len(salts) < len(sizes)-5 {
		t.Errorf("%d distinct salts in %d packets", len(salts), len(sizes))
	}
}

// -k -'s key is derived from the PSK: the same for both ends, different for another PSK, and
// not the PSK itself.
func TestTunObfsKey(t *testing.T) {
	c, s := tunTestPeers(t, tunGMAC)
	if c.obfsKey() != s.obfsKey() || len(c.obfsKey()) != 32 {
		t.Fatal("ends disagree")
	}
	if c.obfsKey() == string(c.psk) {
		t.Fatal("the key is the PSK")
	}
	// the derivation is part of the wire format: both ends' builds must agree on it
	mac := hmac.New(sha256.New, c.psk)
	mac.Write([]byte("fecfwd FT01 obfuscation v1"))
	if c.obfsKey() != string(mac.Sum(nil)) {
		t.Fatal("the derivation changed")
	}
	o := newTunTransport(true, tunGMAC, c.key, c.peerKey, bytes.Repeat([]byte{7}, 32))
	if o.obfsKey() == c.obfsKey() {
		t.Fatal("another PSK, the same key")
	}
}

// -tun accepts -k now (not local -gso), and refuses -k - without a PSK (-tun-unsafe).
func TestTunObfsFlags(t *testing.T) {
	defer func(tun, k string, gso, unsafe bool) { *fTun, *fKey, *fGSO, *fTunUnsafe = tun, k, gso, unsafe }(*fTun, *fKey, *fGSO, *fTunUnsafe)
	*fTun = "tun0"
	*fKey, *fGSO, *fTunUnsafe = "", true, false
	if tunSetup() == nil {
		t.Error("-tun -gso accepted")
	}
	*fKey, *fGSO, *fTunUnsafe = "-", false, true
	if err := tunSetup(); err == nil || !strings.Contains(err.Error(), "-k -") {
		t.Errorf("-tun-unsafe -k -: %v, want -k -'s refusal", err)
	}
	if tunKeyOvh() != obfsOvh {
		t.Errorf("tunKeyOvh %d with -k", tunKeyOvh())
	}
	*fKey = ""
	if tunKeyOvh() != 0 {
		t.Errorf("tunKeyOvh %d without -k", tunKeyOvh())
	}
}

// In authenticated mode the path MTU must fit the largest control datagram, the initiation
// (144 bytes, plus -k's 18, plus 28 of IPv4/UDP), not only the largest data packet.
func TestTunObfsHandshakeMTU(t *testing.T) {
	defer func(tun, k, kf, priv, peer, psk string, mtu int, client bool, a *tunTransport, mp, bs int) {
		*fTun, *fKey, *fKeyFile, *fTunPrivate, *fTunPeer, *fTunKey, *fTunPathMTU, *fClient = tun, k, kf, priv, peer, psk, mtu, client
		tunAuth = a
		setMaxPayload(mp)
		bufSize = bs
	}(*fTun, *fKey, *fKeyFile, *fTunPrivate, *fTunPeer, *fTunKey, *fTunPathMTU, *fClient, tunAuth, maxPayload, bufSize)
	dir := t.TempDir()
	write := func(name string, b []byte) string {
		path := filepath.Join(dir, name)
		if err := os.WriteFile(path, b, 0o600); err != nil {
			t.Fatal(err)
		}
		return path
	}
	c, err := ecdh.X25519().GenerateKey(crand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	s, err := ecdh.X25519().GenerateKey(crand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	*fTun, *fClient, *fKeyFile = "tun0", true, ""
	*fTunPrivate, *fTunPeer = write("c.private", c.Bytes()), write("s.public", s.PublicKey().Bytes())
	*fTunKey = write("psk", bytes.Repeat([]byte{9}, 32))
	setMaxPayload(68) // a small data packet: the initiation is the larger datagram
	for _, k := range []struct {
		key string
		min int
	}{{"", tunInitLen + 28}, {"-", tunInitLen + obfsOvh + 28}} {
		*fKey = k.key
		*fTunPathMTU = k.min
		if err := tunSetup(); err != nil {
			t.Errorf("-k %q: path MTU %d refused: %v", k.key, k.min, err)
		}
		*fTunPathMTU = k.min - 1
		if err := tunSetup(); err == nil || !strings.Contains(err.Error(), "handshake") {
			t.Errorf("-k %q: path MTU %d: %v, want the handshake refusal", k.key, k.min-1, err)
		}
	}
}

// Trace analysis accepts only the fixed wire overheads fecfwd writes: none, or the TUN one.
func TestTraceOverheadMatchesTun(t *testing.T) {
	if tf.TunWireOverhead != tunOverhead {
		t.Fatalf("tracefmt.TunWireOverhead %d, tunOverhead %d", tf.TunWireOverhead, tunOverhead)
	}
}
