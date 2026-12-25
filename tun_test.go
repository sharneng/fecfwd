package main

import (
	"bytes"
	"crypto/ecdh"
	"crypto/rand"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	randv2 "math/rand/v2"
	"net"
	"net/netip"
	"sync"
	"testing"
	"time"

	"github.com/flynn/noise"
	"golang.org/x/net/ipv4"
)

// Every protection mode, by -tun-auth-alg name.
var tunModes = []struct {
	name string
	mode byte
}{{"gmac", tunGMAC}, {"gcm", tunGCM}, {"poly1305", tunPoly1305}, {"chacha20poly1305", tunChaCha}}

func tunTestPeers(t *testing.T, mode byte) (*tunTransport, *tunTransport) {
	t.Helper()
	key := func() noise.DHKey {
		k, err := ecdh.X25519().GenerateKey(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		return noise.DHKey{Private: k.Bytes(), Public: k.PublicKey().Bytes()}
	}
	c, s := key(), key()
	psk := bytes.Repeat([]byte{42}, 32)
	client := newTunTransport(true, mode, c, s.Public, psk)
	server := newTunTransport(false, mode, s, c.Public, psk)
	return client, server
}

type tunHandshakeTest struct {
	c, s                    *tunTransport
	cAddr, sAddr            *net.UDPAddr
	now                     time.Time
	init, response, confirm []byte
}

func setupTunHandshake(t *testing.T, mode byte) *tunHandshakeTest {
	t.Helper()
	c, s := tunTestPeers(t, mode)
	h := &tunHandshakeTest{c: c, s: s, cAddr: &net.UDPAddr{IP: net.IPv4(192, 0, 2, 1), Port: 1234}, sAddr: &net.UDPAddr{IP: net.IPv4(192, 0, 2, 2), Port: 5678}, now: time.Now()}
	c.remote = h.sAddr
	c.send = func(p []byte, _ *net.UDPAddr) { h.confirm = bytes.Clone(p) }
	s.send = func(p []byte, _ *net.UDPAddr) { h.response = bytes.Clone(p) }
	h.begin(t)
	return h
}

func (h *tunHandshakeTest) begin(t *testing.T) {
	t.Helper()
	if err := h.c.startInit(h.now); err != nil {
		t.Fatal(err)
	}
	h.init = bytes.Clone(h.c.initPacket)
	if len(h.init) != tunInitLen {
		t.Fatalf("init length %d", len(h.init))
	}
	h.response = nil
	h.s.open(h.init, len(h.init), h.cAddr, h.now)
	if len(h.response) != tunResponseLen || h.s.pending == nil {
		t.Fatalf("no pending response: %d", len(h.response))
	}
}

func (h *tunHandshakeTest) finish(t *testing.T) {
	t.Helper()
	h.confirm = nil
	h.c.open(h.response, len(h.response), h.sAddr, h.now)
	if len(h.confirm) != tunOverhead || h.c.active == nil {
		t.Fatal("no confirmation")
	}
	h.s.open(bytes.Clone(h.confirm), len(h.confirm), h.cAddr, h.now)
	if h.s.active == nil || h.s.active.id != h.c.active.id {
		t.Fatal("session not confirmed")
	}
}

func tunTestFrame(t *tunTransport, seq uint64, payload []byte) []byte {
	s := t.active
	return tunSeal(s.tx, t.mode, s.id, seq, make([]byte, len(payload)+tunOverhead), payload)
}

func TestTunSession(t *testing.T) {
	for _, m := range tunModes {
		mode := m.mode
		t.Run(m.name, func(t *testing.T) {
			h := setupTunHandshake(t, mode)
			if h.s.active != nil {
				t.Fatal("unconfirmed initiation activated")
			}
			// Retry after loss. The responder must replay the same response and
			// keep its pending session.
			response := bytes.Clone(h.response)
			h.now = h.now.Add(tunRetry)
			h.s.open(h.init, len(h.init), h.cAddr, h.now)
			if !bytes.Equal(response, h.response) {
				t.Fatal("retry changed transcript")
			}
			// A forged response must leave the exact outstanding initiation
			// usable when the real response arrives, even from another source.
			bad := bytes.Clone(response)
			bad[len(bad)-1] ^= 1
			attacker := &net.UDPAddr{IP: net.IPv4(192, 0, 2, 99), Port: 54321}
			h.c.open(bad, len(bad), attacker, h.now)
			if h.c.active != nil || h.c.initState == nil || h.c.c.badHandshakeMAC.Load() != 1 {
				t.Fatal("forged response consumed the outstanding handshake")
			}
			h.finish(t)
			c, s := h.c, h.s
			payload := []byte("test inner FEC payload")
			frame := func(seq uint64) []byte { return tunTestFrame(c, seq, payload) }
			check := func(p []byte, from *net.UDPAddr, good bool) {
				t.Helper()
				b := bytes.Clone(p)
				n := s.open(b, len(b), from, h.now)
				if good && (n != len(payload) || !bytes.Equal(b[:n], payload)) || !good && n != -1 {
					t.Fatalf("length %d, want success %v", n, good)
				}
			}
			p := frame(3)
			encrypted := mode == tunGCM || mode == tunChaCha
			if encrypted == bytes.Equal(p[tunHeader:len(p)-tunTag], payload) {
				t.Fatal("incorrect encryption mode")
			}
			check(p, h.cAddr, true)
			check(p, h.cAddr, false)
			check(frame(2), h.cAddr, true)
			bad = frame(replayWindow + 100)
			bad[len(bad)-1] ^= 1
			check(bad, h.cAddr, false)
			check(frame(3), h.cAddr, false)
			check(frame(replayWindow+100), h.cAddr, true)
			check(frame(4), h.cAddr, false)
			check(frame(0), h.cAddr, false)
			check(frame(tunMaxCounter+1), h.cAddr, false)
			newAddr := &net.UDPAddr{IP: net.IPv4(192, 0, 2, 10), Port: 12345}
			check(frame(replayWindow+99), newAddr, true)
			if !sameAddr(s.active.peer, h.cAddr) {
				t.Fatal("reordered packet moved endpoint")
			}
			check(frame(replayWindow+101), newAddr, true)
			if !sameAddr(s.active.peer, newAddr) {
				t.Fatal("authenticated packet did not roam")
			}
			// Direction and mode reflection.
			reflection := frame(replayWindow + 102)
			if c.open(bytes.Clone(reflection), len(reflection), h.sAddr, h.now) != -1 {
				t.Fatal("reflected frame accepted")
			}
			reflection[5] ^= 3
			check(reflection, h.cAddr, false)
			// Rekey with live traffic. Replay of a prior initiation cannot replace
			// pending or active keys. Old confirmed data can arrive during overlap,
			// but cannot move the current endpoint.
			oldInit := bytes.Clone(h.init)
			oldFrame := frame(replayWindow + 103)
			old := s.active
			h.now = h.now.Add(tunRekey)
			h.begin(t)
			if s.active != old {
				t.Fatal("init retired active session")
			}
			pending := s.pending
			h.now = h.now.Add(time.Second)
			s.open(oldInit, len(oldInit), newAddr, h.now)
			if s.pending != pending || s.active != old {
				t.Fatal("replayed init changed state")
			}
			h.finish(t)
			if s.active == old || s.previous != old {
				t.Fatal("incorrect overlap")
			}
			check(oldFrame, newAddr, true)
			if !sameAddr(s.active.peer, h.cAddr) {
				t.Fatal("old session moved endpoint")
			}
			h.now = h.now.Add(tunOverlap + time.Second)
			check(oldFrame, newAddr, false)
			// A server restart cannot authenticate a recorded transport message.
			restarted := newTunTransport(false, mode, s.key, s.peerKey, s.psk)
			restarted.send = func([]byte, *net.UDPAddr) {}
			restarted.open(oldInit, len(oldInit), newAddr, h.now)
			if restarted.active != nil || restarted.open(oldFrame, len(oldFrame), newAddr, h.now) != -1 {
				t.Fatal("restart accepted replay")
			}
		})
	}
}

func TestTunWrongPSKAndMode(t *testing.T) {
	check := func(clientMode, hubMode byte, psk byte) {
		c, s := tunTestPeers(t, clientMode)
		s = newTunTransport(false, hubMode, s.key, s.peerKey, bytes.Repeat([]byte{psk}, 32))
		now := time.Now()
		addr := &net.UDPAddr{IP: net.IPv4(192, 0, 2, 1), Port: 1234}
		s.send = func([]byte, *net.UDPAddr) { t.Fatal("mismatched link got a response") }
		c.send = func([]byte, *net.UDPAddr) { t.Fatal("unauthenticated confirmation") }
		if err := c.startInit(now); err != nil {
			t.Fatal(err)
		}
		s.open(c.initPacket, len(c.initPacket), addr, now)
		// The mode byte is not what protects: with it rewritten, the admission tag still fails.
		forged := bytes.Clone(c.initPacket)
		forged[5] = hubMode
		s.open(forged, len(forged), addr, now)
		if s.c.badHandshakeMAC.Load() == 0 {
			t.Fatal("rewritten mode byte passed the admission tag")
		}
		if c.active != nil || s.active != nil || s.pending != nil || !s.lastAttempt.IsZero() {
			t.Fatal("mismatch consumed admission or installed a session")
		}
	}
	for _, a := range tunModes {
		check(a.mode, a.mode, 12) // tunTestPeers' PSK is 42
		for _, b := range tunModes {
			if a.mode != b.mode {
				check(a.mode, b.mode, 42)
			}
		}
	}
}

func TestTunNoiseConfirmationStillRequired(t *testing.T) {
	c, s := tunTestPeers(t, tunGMAC)
	s = newTunTransport(false, s.mode, s.key, s.peerKey, bytes.Repeat([]byte{9}, 32))
	// Simulate disclosure of the derived admission key only. Passing the MAC
	// gate still must not bypass Noise's independently configured PSK.
	s.macKey = c.macKey
	addr := &net.UDPAddr{IP: net.IPv4(192, 0, 2, 1), Port: 1234}
	now := time.Now()
	var response []byte
	s.send = func(b []byte, _ *net.UDPAddr) { response = bytes.Clone(b) }
	c.send = func([]byte, *net.UDPAddr) { t.Fatal("unexpected confirmation") }
	if err := c.startInit(now); err != nil {
		t.Fatal(err)
	}
	s.open(c.initPacket, len(c.initPacket), addr, now)
	if len(response) != tunResponseLen || s.pending == nil || s.active != nil {
		t.Fatal("expected pending unconfirmed response")
	}
	c.open(response, len(response), addr, now)
	if c.active != nil || s.active != nil {
		t.Fatal("admission MAC bypassed Noise PSK")
	}
}

func TestTunHandshakeAdmissionDoS(t *testing.T) {
	h := setupTunHandshake(t, tunGMAC)
	h.finish(t)
	oldInit, oldResponse := bytes.Clone(h.init), bytes.Clone(h.response)
	h.now = h.now.Add(tunRekey)
	// A replayed once-valid initiation cannot consume the admission window.
	last := h.s.lastAttempt
	h.s.open(oldInit, len(oldInit), h.cAddr, h.now)
	if h.s.lastAttempt != last || h.s.pending != nil {
		t.Fatal("stale initiation consumed admission")
	}
	junk := make([]byte, tunInitLen)
	tunPrefix(junk, tunInit, tunGMAC)
	attacker := &net.UDPAddr{IP: net.IPv4(192, 0, 2, 99), Port: 9999}
	h.s.open(junk, len(junk), attacker, h.now)
	if h.s.lastAttempt != last || h.s.c.badHandshakeMAC.Load() != 1 {
		t.Fatal("junk initiation consumed admission")
	}
	h.now = h.now.Add(100 * time.Millisecond)
	h.begin(t)
	// A captured valid response to a different initiation must not consume
	// the current state, even though it bears a link-keyed MAC.
	state := h.c.initState
	h.c.open(oldResponse, len(oldResponse), attacker, h.now)
	if h.c.initState != state || h.c.c.badHandshakeMAC.Load() != 1 {
		t.Fatal("old response consumed current handshake")
	}
	h.finish(t)
}

// Compare the compact circular representation with the original sequence
// array across word boundaries, wraps, gaps and reordered packets.
func TestTunReplayBitmap(t *testing.T) {
	var r replayBitmap
	var c tunCounters
	if got := len(r.seen) * 8; got != 4096 {
		t.Fatalf("bitmap uses %d bytes", got)
	}
	var ref [replayWindow]uint64
	var high uint64
	check := func(seq uint64) {
		t.Helper()
		want := seq != 0 && seq <= tunMaxCounter && (high < replayWindow || seq > high-replayWindow) && ref[seq%replayWindow] != seq
		if got := r.admissible(seq, &c); got != want {
			t.Fatalf("seq %d high %d: got %v want %v", seq, high, got, want)
		}
		if want {
			r.accept(seq, &c)
			high = max(high, seq)
			ref[seq%replayWindow] = seq
		}
	}
	for seq := uint64(1); seq <= 2*replayWindow+1; seq++ {
		if seq%7 != 0 {
			check(seq)
			if seq%7 == 1 && seq > 1 {
				check(seq - 1)
				check(seq - 1)
			}
		}
	}
	check(high + replayWindow - 1)
	check(high - replayWindow + 1)
	check(high - replayWindow)
	check(high + replayWindow)
	check(high - replayWindow + 1)
	check(high + 64)
	check(high - 63)
	rng := randv2.New(randv2.NewPCG(19, 23))
	for i := 0; i < 20000; i++ {
		switch rng.IntN(10) {
		case 0:
			check(high + uint64(rng.IntN(2*replayWindow)+1))
		case 1, 2, 3:
			check(high - uint64(rng.IntN(2*replayWindow)))
		default:
			check(high + uint64(rng.IntN(128)+1))
		}
	}
}

type tunBatchCapture struct {
	packets [][]byte
	limit   int
}

func (w *tunBatchCapture) WriteBatch(ms []ipv4.Message, _ int) (int, error) {
	n := min(len(ms), w.limit)
	for _, m := range ms[:n] {
		w.packets = append(w.packets, bytes.Clone(m.Buffers[0]))
	}
	return n, nil
}

func TestTunBatchRetryAndCounterLimit(t *testing.T) {
	for _, m := range tunModes {
		mode := m.mode
		h := setupTunHandshake(t, mode)
		h.finish(t)
		cap := &tunBatchCapture{limit: 1}
		w := &tunWireWriter{t: h.c, bw: cap}
		ms := []ipv4.Message{{Buffers: [][]byte{[]byte("first")}}, {Buffers: [][]byte{[]byte("second")}}}
		if n, err := w.WriteBatch(ms, 0); n != 1 || err != nil {
			t.Fatalf("partial %d %v", n, err)
		}
		if n, err := w.WriteBatch(ms[1:], 0); n != 1 || err != nil {
			t.Fatalf("retry %d %v", n, err)
		}
		if a, b := binary.BigEndian.Uint64(cap.packets[0][16:24]), binary.BigEndian.Uint64(cap.packets[1][16:24]); b != a+2 {
			t.Fatalf("counters %d %d", a, b)
		}
		for i, p := range cap.packets {
			if n := h.s.open(p, len(p), h.cAddr, h.now); n != len(ms[i].Buffers[0]) || !bytes.Equal(p[:n], ms[i].Buffers[0]) {
				t.Fatal("bad packet")
			}
		}
		if h.c.c.wireTx.Load() != 2 || h.s.c.wireRx.Load() != 2 {
			t.Fatal("partial send or authenticated receive counters are incorrect")
		}
		h.c.active.next.Store(tunMaxCounter - 1)
		if n, err := w.WriteBatch(ms, 0); n != 0 || err == nil {
			t.Fatal("sender exceeded key limit")
		}
		if n, err := w.WriteBatch(ms[:1], 0); n != 1 || err != nil {
			t.Fatal("last allowed counter was lost")
		}
		if n, err := w.WriteBatch(ms[:1], 0); n != 0 || err == nil {
			t.Fatal("exhausted key sent another packet")
		}
	}
}

func TestTunIPValidation(t *testing.T) {
	p := make([]byte, 20)
	p[0] = 0x45
	binary.BigEndian.PutUint16(p[2:4], 20)
	copy(p[12:16], []byte{10, 90, 0, 2})
	allow := []netip.Prefix{netip.MustParsePrefix("10.90.0.2/32")}
	if !tunIPOK(p, allow) {
		t.Fatal("valid IPv4 rejected")
	}
	p[15] = 3
	if tunIPOK(p, allow) || !tunIPOK(p, nil) {
		t.Fatal("source filter")
	}
	p[0] = 0x65
	if tunIPOK(p, nil) {
		t.Fatal("IPv6 accepted")
	}
}

func TestTunCounterConcurrent(t *testing.T) {
	s := &tunSession{}
	const writers = 8
	const batches = 100
	const size = 64
	seen := make(chan uint64, writers*batches)
	var wg sync.WaitGroup
	for range writers {
		wg.Go(func() {
			for range batches {
				n, ok := s.reserve(size)
				if !ok {
					t.Error("unexpected exhaustion")
					return
				}
				seen <- n
			}
		})
	}
	wg.Wait()
	close(seen)
	used := make(map[uint64]bool)
	for n := range seen {
		for i := uint64(0); i < size; i++ {
			if used[n+i] {
				t.Fatalf("counter %d reused", n+i)
			}
			used[n+i] = true
		}
	}
	if len(used) != writers*batches*size {
		t.Fatal("wrong reservation count")
	}
}

func TestTunWrongStatic(t *testing.T) {
	c, s := tunTestPeers(t, tunGMAC)
	other, _ := tunTestPeers(t, tunGMAC)
	c = newTunTransport(true, c.mode, other.key, c.peerKey, c.psk)
	// A party with the admission key still needs the configured Noise static key.
	c.macKey = s.macKey
	now := time.Now()
	addr := &net.UDPAddr{IP: net.IPv4(192, 0, 2, 1), Port: 1234}
	s.send = func([]byte, *net.UDPAddr) { t.Fatal("unexpected reply to unknown static") }
	if err := c.startInit(now); err != nil {
		t.Fatal(err)
	}
	s.open(c.initPacket, len(c.initPacket), addr, now)
	if s.pending != nil || s.active != nil {
		t.Fatal("unknown static peer accepted")
	}
}

func TestTunPeerRestartRetiresOldProcess(t *testing.T) {
	h := setupTunHandshake(t, tunGMAC)
	h.finish(t)
	old := tunTestFrame(h.c, 100, []byte("old process"))
	oldInstance := h.c.instance
	h.c = newTunTransport(true, tunGMAC, h.c.key, h.c.peerKey, h.c.psk)
	h.c.remote = h.sAddr
	h.c.send = func(p []byte, _ *net.UDPAddr) { h.confirm = bytes.Clone(p) }
	h.now = h.now.Add(2 * time.Second)
	h.begin(t)
	if h.s.active.peerInstance != oldInstance {
		t.Fatal("unconfirmed restart retired peer")
	}
	h.finish(t)
	if h.s.active.peerInstance != h.c.instance || h.s.previous != nil {
		t.Fatal("restart did not retire old process keys")
	}
	if h.s.open(old, len(old), h.cAddr, h.now) != -1 {
		t.Fatal("old process packet accepted")
	}
}

func TestTunCapturedInitiationReplayBudget(t *testing.T) {
	h := setupTunHandshake(t, tunGMAC)
	h.finish(t)
	captured := bytes.Clone(h.init)
	reads := h.s.c.initReads.Load()
	last := h.s.lastAttempt
	// Advance well beyond the ordinary rate limit on every replay. The
	// entire flood eventually outlives the key and resets the watermark.
	for range 2000 {
		h.now = h.now.Add(time.Second)
		h.s.open(captured, len(captured), h.cAddr, h.now)
	}
	if h.s.active != nil || h.s.pending != nil || h.s.lastAttempt != last ||
		h.s.c.initReads.Load() != reads || h.s.c.initReplay.Load() != 2000 {
		t.Fatal("captured initiation reached Noise or consumed admission")
	}
	// A genuine new attempt after the flood succeeds immediately.
	h.begin(t)
	h.finish(t)
}

func TestTunInitCacheEviction(t *testing.T) {
	h := setupTunHandshake(t, tunGMAC)
	h.finish(t)
	old := bytes.Clone(h.init)
	reads := h.s.c.initReads.Load()
	// Evict the old tag with distinct entries without changing the live
	// confirmed timestamp. Old captures still fail cheaply on timestamp.
	for i := range tunInitCacheSize {
		var tag [tunHandshakeMACLen]byte
		binary.BigEndian.PutUint64(tag[:8], uint64(i+1))
		h.s.initCache.add(tag)
	}
	if h.s.initCache.contains([tunHandshakeMACLen]byte(old[len(old)-tunHandshakeMACLen:])) ||
		len(h.s.initCache.seen) != tunInitCacheSize {
		t.Fatal("cache is not bounded FIFO")
	}
	h.now = h.now.Add(time.Second)
	h.s.open(old, len(old), h.cAddr, h.now)
	if h.s.c.initReads.Load() != reads || h.s.pending != nil {
		t.Fatal("evicted stale capture reached Noise")
	}
	h.now = h.now.Add(100 * time.Millisecond)
	h.begin(t)
	h.finish(t)
}

func TestTunInitTimestampBindingAndRateLimit(t *testing.T) {
	c, s := tunTestPeers(t, tunGMAC)
	now := time.Now()
	addr := &net.UDPAddr{IP: net.IPv4(192, 0, 2, 1), Port: 1234}
	var response []byte
	s.send = func(p []byte, _ *net.UDPAddr) { response = bytes.Clone(p) }
	if err := c.startInit(now); err != nil {
		t.Fatal(err)
	}
	// Simulate a party with the admission MAC key which re-tags a genuine
	// Noise packet with another timestamp. Noise must authenticate that
	// exact timestamp too, and failing reads must consume the hard budget.
	packet := bytes.Clone(c.initPacket[:len(c.initPacket)-tunHandshakeMACLen])
	stamp := binary.BigEndian.Uint64(packet[8:tunInitPrefixLen])
	binary.BigEndian.PutUint64(packet[8:tunInitPrefixLen], stamp+1)
	bad := c.appendHandshakeTag(packet, nil)
	s.open(bad, len(bad), addr, now)
	if s.pending != nil || response != nil || s.c.initReads.Load() != 1 || s.lastAttempt != now {
		t.Fatal("changed admission timestamp accepted or read uncharged")
	}
	// A different tagged candidate inside the budget is limited and may
	// be retried later; it must not get cached before attempting Noise.
	s.open(c.initPacket, len(c.initPacket), addr, now.Add(100*time.Millisecond))
	if s.c.initReads.Load() != 1 || s.c.initLimited.Load() != 1 {
		t.Fatal("rate limit failed to bound tagged reads")
	}
	s.open(c.initPacket, len(c.initPacket), addr, now.Add(250*time.Millisecond))
	if s.c.initReads.Load() != 2 || s.pending == nil || len(response) != tunResponseLen {
		t.Fatal("legitimate retry did not get admission")
	}
	// Exact failed attempt is cached once it reaches Noise, including
	// cases where its outer timestamp is newer than the pending session.
	s.open(bad, len(bad), addr, now.Add(time.Second))
	if s.c.initReads.Load() != 2 {
		t.Fatal("failed admission tag replay reached Noise")
	}
}

func TestTunNewestInitWinsAfterHubRestart(t *testing.T) {
	for _, restart := range []bool{false, true} {
		for _, tick := range []bool{false, true} {
			name := "expired"
			if restart {
				name = "restart"
			}
			if tick {
				name += "/tick"
			} else {
				name += "/arrival"
			}
			t.Run(name, func(t *testing.T) {
				h := setupTunHandshake(t, tunGMAC)
				h.finish(t)
				// Capture a sequence of genuine, different past initiations.
				var captured [8][]byte
				for i := range captured {
					if err := h.c.startInit(h.now.Add(time.Duration(i+1) * time.Second)); err != nil {
						t.Fatal(err)
					}
					captured[i] = bytes.Clone(h.c.initPacket)
				}
				h.now = h.now.Add(tunKeyLife + time.Second)
				if err := h.c.startInit(h.now); err != nil {
					t.Fatal(err)
				}
				fresh := bytes.Clone(h.c.initPacket)
				freshStamp := binary.BigEndian.Uint64(fresh[8:tunInitPrefixLen])
				if restart {
					h.s = newTunTransport(false, h.s.mode, h.s.key, h.s.peerKey, h.s.psk)
				}
				var response []byte
				var destination *net.UDPAddr
				h.s.send = func(p []byte, dst *net.UDPAddr) {
					response, destination = bytes.Clone(p), dst
				}
				h.c.send = func(p []byte, _ *net.UDPAddr) { h.confirm = bytes.Clone(p) }
				attacker := &net.UDPAddr{IP: net.IPv4(192, 0, 2, 99), Port: 9999}
				initialReads := h.s.c.initReads.Load()

				// The first captured initiation takes the current Noise read
				// slot. The real one arrives within that window.
				h.s.open(captured[0], len(captured[0]), attacker, h.now)
				if h.s.c.initReads.Load() != initialReads+1 || !sameAddr(destination, attacker) {
					t.Fatal("first capture did not occupy the test slot")
				}
				response, destination = nil, nil
				h.s.open(fresh, len(fresh), h.cAddr, h.now.Add(100*time.Millisecond))
				h.s.open(captured[1], len(captured[1]), attacker, h.now.Add(200*time.Millisecond))
				if response != nil || h.s.c.initReads.Load() != initialReads+1 ||
					h.s.queuedInit.stamp != freshStamp {
					t.Fatal("fresh initiation was displaced or exceeded the work budget")
				}
				h.now = h.now.Add(tunInitInterval)
				if tick {
					// No further packets are necessary for a queued response.
					h.s.tick(h.now)
				} else {
					// The attacker tries to take the next available slot.
					h.s.open(captured[2], len(captured[2]), attacker, h.now)
				}
				if len(response) != tunResponseLen || !sameAddr(destination, h.cAddr) ||
					h.s.c.initReads.Load() != initialReads+2 || h.s.queuedInit.stamp != 0 {
					t.Fatal("next slot did not process the queued legitimate initiation")
				}
				h.confirm = nil
				h.c.open(response, len(response), h.sAddr, h.now)
				if len(h.confirm) != tunOverhead || h.c.active == nil {
					t.Fatal("client did not confirm")
				}
				h.s.open(h.confirm, len(h.confirm), h.cAddr, h.now)
				if h.s.active == nil || h.s.active.id != h.c.active.id {
					t.Fatal("fresh handshake failed after restart/expiry")
				}
				for _, p := range captured[3:] {
					h.now = h.now.Add(tunInitInterval)
					h.s.open(p, len(p), attacker, h.now)
				}
				if h.s.c.initReads.Load() != initialReads+2 || h.s.pending != nil {
					t.Fatal("old captures continued to charge Noise after reconnection")
				}
			})
		}
	}
}

func TestTunModeNames(t *testing.T) {
	seen := map[byte]bool{0: true}
	for _, m := range tunModes {
		if got := tunMode(m.name); got != m.mode || seen[got] {
			t.Errorf("%s: wire mode %d, want a unique %d", m.name, got, m.mode)
		}
		seen[m.mode] = true
	}
	for _, name := range []string{"", "GCM", "chacha20", "none"} {
		if got := tunMode(name); got != 0 {
			t.Errorf("%q: wire mode %d, want none", name, got)
		}
	}
}

// The ChaCha20-Poly1305 modes' wire bytes, from an independent implementation (Python integers, checked
// against RFC 8439 section 2.8.2).
// They pin the header, the counter's byte order in the nonce, what is associated data and what
// is encrypted. Every byte of a frame is covered by the tag.
func TestTunChaChaKnownAnswer(t *testing.T) {
	var key [32]byte
	for i := range key {
		key[i] = byte(i)
	}
	const id, counter = uint64(0x0102030405060708), uint64(0x01020304)
	payload := []byte("synthetic test")
	for _, tc := range []struct {
		name, wire string
		mode       byte
	}{
		{"poly1305", "46543031030300000102030405060708000000000102030473796e7468657469632074657374919edb1e8a7fd2abadb8281b9033f165", tunPoly1305},
		{"chacha20poly1305", "465430310304000001020304050607080000000001020304e5bb72c6b37452c0b74d5099db3473f001cd72f96f4a372441f3eb41bb6b", tunChaCha},
	} {
		want, err := hex.DecodeString(tc.wire)
		if err != nil {
			t.Fatal(err)
		}
		a := tunCipher(tc.mode, key)
		if got := tunSeal(a, tc.mode, id, counter, make([]byte, tunOverhead+len(payload)), payload); !bytes.Equal(got, want) {
			t.Errorf("%s: wire %x, want %x", tc.name, got, want)
		}
		if inner, ok := tunOpen(a, tc.mode, bytes.Clone(want), counter); !ok || !bytes.Equal(inner, payload) {
			t.Errorf("%s: known frame refused", tc.name)
		}
		for i := range want {
			bad := bytes.Clone(want)
			bad[i] ^= 1
			if _, ok := tunOpen(a, tc.mode, bad, counter); ok {
				t.Errorf("%s: byte %d flipped: accepted", tc.name, i)
			}
		}
		if _, ok := tunOpen(a, tc.mode, bytes.Clone(want), counter+1); ok {
			t.Errorf("%s: accepted under another counter", tc.name)
		}
	}
}

// What one packet costs in each mode: -bench TunProtect. Two bytes of offset are -k's.
func BenchmarkTunProtect(b *testing.B) {
	inner := make([]byte, 1404)
	for _, m := range tunModes {
		a := tunCipher(m.mode, [32]byte{1, 2, 3})
		for _, off := range []int{0, obfsPre} {
			buf := make([]byte, off+len(inner)+tunOverhead)
			b.Run(fmt.Sprintf("%s/seal/offset%d", m.name, off), func(b *testing.B) {
				b.SetBytes(int64(tunHeader + len(inner)))
				for i := 0; b.Loop(); i++ {
					tunSeal(a, m.mode, 1, uint64(i), buf[off:], inner)
				}
			})
		}
		wire := tunSeal(a, m.mode, 1, 7, make([]byte, len(inner)+tunOverhead), inner)
		buf := make([]byte, len(wire))
		b.Run(m.name+"/open", func(b *testing.B) {
			b.SetBytes(int64(tunHeader + len(inner)))
			for b.Loop() {
				copy(buf, wire) // decryption is in place
				if _, ok := tunOpen(a, m.mode, buf, 7); !ok {
					b.Fatal("refused")
				}
			}
		})
	}
}
