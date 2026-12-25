package main

import (
	"bytes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"net"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/flynn/noise"
	"golang.org/x/net/ipv4"
)

const (
	tunHandshakeMACLen = 16
	tunInitPrefixLen   = 16 // eight-byte kind header plus admission timestamp
	tunInitLen         = 128 + tunHandshakeMACLen
	tunInitCacheSize   = 256
	tunInitInterval    = 250 * time.Millisecond
	tunResponseLen     = 72 + tunHandshakeMACLen
	tunRetry           = 2 * time.Second
	tunHandshakeLife   = 20 * time.Second
	tunRekey           = 2 * time.Minute
	tunKeyLife         = 4 * time.Minute
	tunOverlap         = 20 * time.Second
	tunKeepalive       = 5 * time.Second
	tunUnresponsive    = 15 * time.Second
)

// Remember processed admission tags across pending/session expiry, so a
// capture cannot make us redo a Noise read when the timestamp watermark is
// reset. All access is under the transport mutex.
type tunInitCache struct {
	tags [tunInitCacheSize][tunHandshakeMACLen]byte
	seen map[[tunHandshakeMACLen]byte]struct{}
	next int
}

func (c *tunInitCache) contains(tag [tunHandshakeMACLen]byte) bool {
	_, ok := c.seen[tag]
	return ok
}

func (c *tunInitCache) add(tag [tunHandshakeMACLen]byte) {
	if c.contains(tag) {
		return
	}
	if c.seen == nil {
		c.seen = make(map[[tunHandshakeMACLen]byte]struct{}, tunInitCacheSize)
	}
	if len(c.seen) == len(c.tags) {
		delete(c.seen, c.tags[c.next])
	}
	c.tags[c.next] = tag
	c.seen[tag] = struct{}{}
	c.next = (c.next + 1) % len(c.tags)
}

// Hold only the newest MAC-verified candidate while Noise admission is
// rate-limited. A replay arriving just as the next slot opens cannot steal
// that slot from a newer initiation already waiting.
type tunQueuedInit struct {
	packet [tunInitLen]byte
	stamp  uint64 // zero: empty
	addr   *net.UDPAddr
	at     time.Time
}

type tunSession struct {
	id           uint64
	peerInstance uint64
	tx, rx       cipher.AEAD
	next         atomic.Uint64
	replay       replayBitmap
	created      time.Time
	peer         *net.UDPAddr
	lastRx       time.Time
}

// reserve allocates a run of unique explicit counters without ever wrapping
// or crossing the invocation limit, even with concurrent report/control writers.
func (s *tunSession) reserve(n int) (uint64, bool) {
	count := uint64(n)
	for {
		old := s.next.Load()
		if count > tunMaxCounter-old {
			return 0, false
		}
		if s.next.CompareAndSwap(old, old+count) {
			return old + 1, true
		}
	}
}

// Each transport is one configured peer. The lock guards session admission,
// replay and endpoint state. I/O is outside the lock. A writer reserves fresh
// counters at each actual send attempt (including retries), and keeps a session
// reference until the call returns. Old sessions never change the endpoint.
type tunTransport struct {
	mu             sync.Mutex
	client         bool
	mode           byte
	instance       uint64
	remoteInstance atomic.Uint64
	key            noise.DHKey
	peerKey, psk   []byte
	macKey         [sha256.Size]byte

	remote                    *net.UDPAddr // configured rendezvous for the initiator
	send                      func([]byte, *net.UDPAddr)
	ob                        *obfs // -k: control packets (handshakes, keepalives) are wrapped too
	active, previous, pending *tunSession
	previousUntil             time.Time

	initState              *noise.HandshakeState
	initPacket             []byte
	initAt, initSent       time.Time
	lastStamp              uint64 // highest confirmed initiation timestamp
	pendingStamp           uint64
	lastGenerated          uint64
	lastAttempt            time.Time
	initCache              tunInitCache
	queuedInit             tunQueuedInit
	response, receivedInit []byte
	responseSent           time.Time
	lastKeepalive          time.Time

	c     tunCounters
	trace *tunWireTrace
}

func newTunTransport(client bool, mode byte, key noise.DHKey, peer, psk []byte) *tunTransport {
	var instance [8]byte
	for binary.BigEndian.Uint64(instance[:]) == 0 {
		_, err := rand.Read(instance[:])
		check(err)
	}
	// Domain-separate the cheap admission key from the Noise PSK, and bind
	// the ordered static identities and mode. Only peers provisioned for this
	// link can generate a new admission tag.
	initiator, responder := key.Public, peer
	if !client {
		initiator, responder = responder, initiator
	}
	mac := hmac.New(sha256.New, psk)
	mac.Write([]byte("fecfwd FT01 handshake admission v1"))
	mac.Write([]byte{mode})
	mac.Write(initiator)
	mac.Write(responder)
	t := &tunTransport{client: client, mode: mode, key: key, peerKey: peer, psk: psk, instance: binary.BigEndian.Uint64(instance[:])}
	mac.Sum(t.macKey[:0])
	return t
}

// A response tag includes the exact outstanding initiation (including its
// tag). A captured valid response to an older exchange is therefore useless
// against a new Noise handshake. Data frames use their existing AEAD tag.
func (t *tunTransport) handshakeTag(packet, initiation []byte) [sha256.Size]byte {
	mac := hmac.New(sha256.New, t.macKey[:])
	mac.Write(initiation)
	mac.Write(packet)
	var tag [sha256.Size]byte
	mac.Sum(tag[:0])
	return tag
}

func (t *tunTransport) appendHandshakeTag(packet, initiation []byte) []byte {
	tag := t.handshakeTag(packet, initiation)
	return append(packet, tag[:tunHandshakeMACLen]...)
}

func (t *tunTransport) validHandshakeTag(packet, initiation []byte) bool {
	n := len(packet) - tunHandshakeMACLen
	tag := t.handshakeTag(packet[:n], initiation)
	if !hmac.Equal(packet[n:], tag[:tunHandshakeMACLen]) {
		t.c.badHandshakeMAC.Add(1)
		return false
	}
	return true
}

func (t *tunTransport) handshake() (*noise.HandshakeState, error) {
	prologue := make([]byte, 8)
	tunPrefix(prologue, 0, t.mode)
	var peer []byte
	if t.client {
		peer = t.peerKey
	}
	return noise.NewHandshakeState(noise.Config{
		CipherSuite: noise.NewCipherSuite(noise.DH25519, noise.CipherAESGCM, noise.HashSHA256),
		Pattern:     noise.HandshakeIK, Initiator: t.client, StaticKeypair: t.key,
		PeerStatic: peer, PresharedKey: t.psk, PresharedKeyPlacement: 2, Prologue: prologue,
	})
}

func newTunSession(mode byte, id, peerInstance uint64, first, second *noise.CipherState, client bool, peer *net.UDPAddr, now time.Time) *tunSession {
	// Split returns initiator->responder and responder->initiator in pattern order.
	if !client {
		first, second = second, first
	}
	return &tunSession{id: id, peerInstance: peerInstance, tx: tunCipher(mode, first.UnsafeKey()), rx: tunCipher(mode, second.UnsafeKey()), peer: peer, created: now, lastRx: now}
}

func (t *tunTransport) activate(s *tunSession, now time.Time) {
	t.previous, t.previousUntil = t.active, now.Add(tunOverlap)
	// A new peer process has a new FEC sequence space. Do not admit old
	// process frames into it, even when the old transport key is still valid.
	if t.previous != nil && t.previous.peerInstance != s.peerInstance {
		t.previous = nil
	}
	t.active = s
	t.remoteInstance.Store(s.peerInstance)
	if s == t.pending {
		t.lastStamp = t.pendingStamp
	}
	t.pending, t.pendingStamp = nil, 0
	t.response, t.receivedInit = nil, nil
	t.c.handshakes.Add(1)
}

func (t *tunTransport) collect(now time.Time) {
	if t.queuedInit.stamp != 0 && now.Sub(t.queuedInit.at) >= tunHandshakeLife {
		t.queuedInit = tunQueuedInit{}
	}
	if t.previous != nil && (!now.Before(t.previousUntil) || now.Sub(t.previous.created) >= tunKeyLife) {
		t.previous = nil
	}
	if t.pending != nil && now.Sub(t.pending.created) >= tunHandshakeLife {
		t.pending, t.pendingStamp = nil, 0
		t.response, t.receivedInit = nil, nil
	}
	if t.active != nil && now.Sub(t.active.created) >= tunKeyLife {
		t.active = nil
	}
	// No established or pending key remains. A client reboot with a clock
	// correction can initiate afresh; replayed initiations still cannot confirm.
	if t.active == nil && t.previous == nil && t.pending == nil {
		t.lastStamp = 0
	}
}

// startInit runs under mu. Retrying the same message retains its Noise
// transcript; a new attempt generates a fresh ephemeral and timestamp.
func (t *tunTransport) startInit(now time.Time) error {
	h, err := t.handshake()
	if err != nil {
		return err
	}
	stamp := max(uint64(now.UnixNano()), t.lastGenerated+1)
	t.lastGenerated = stamp
	var body [16]byte
	binary.BigEndian.PutUint64(body[:8], stamp)
	binary.BigEndian.PutUint64(body[8:], t.instance)
	prefix := make([]byte, tunInitPrefixLen)
	tunPrefix(prefix, tunInit, t.mode)
	// The outer admission MAC authenticates this timestamp. Noise also
	// carries an encrypted copy, which must match after static validation.
	binary.BigEndian.PutUint64(prefix[8:tunInitPrefixLen], stamp)
	p, _, _, err := h.WriteMessage(prefix, body[:])
	if err != nil {
		return err
	}
	t.initState, t.initPacket, t.initAt = h, t.appendHandshakeTag(p, nil), now
	t.initSent = time.Time{}
	return nil
}

// tick decides control traffic under mu, then sends outside the lock. The
// initiator retries over UDP and rekeys proactively on time or counter use.
func (t *tunTransport) tick(now time.Time) {
	var p []byte
	var dst *net.UDPAddr
	t.mu.Lock()
	t.collect(now)
	s := t.active
	if !t.client {
		p, dst = t.processQueuedInit(now)
	}
	if t.client && (s == nil || now.Sub(s.created) >= tunRekey ||
		now.Sub(s.lastRx) >= tunUnresponsive || s.next.Load() >= tunRekeyCounter ||
		s.replay.high >= tunRekeyCounter || t.initState != nil) {
		if t.initState == nil || now.Sub(t.initAt) >= tunHandshakeLife {
			_ = t.startInit(now)
		}
		if t.initState != nil && now.Sub(t.initSent) >= tunRetry {
			p, dst = t.initPacket, t.remote
			if s != nil && now.Sub(s.lastRx) < tunUnresponsive {
				dst = s.peer
			}
			t.initSent = now
		}
	}
	if p == nil && s != nil && now.Sub(t.lastKeepalive) >= tunKeepalive {
		if seq, ok := s.reserve(1); ok {
			p, dst = tunSeal(s.tx, t.mode, s.id, seq, make([]byte, tunOverhead), nil), s.peer
			t.lastKeepalive = now
		}
	}
	t.mu.Unlock()
	t.sendControl(p, dst)
}

func (t *tunTransport) sendControl(p []byte, dst *net.UDPAddr) {
	if len(p) != 0 && dst != nil {
		if t.ob != nil {
			// -k: wrapped like data, with random padding, so the handshakes' fixed sizes vary too
			p = t.ob.wrap(make([]byte, len(p)+obfsOvh+1), p)
		}
		t.c.controlTx.Add(1)
		t.send(p, dst)
	}
}

func (t *tunTransport) start(c *net.UDPConn, remote *net.UDPAddr) {
	t.remote = remote
	t.send = func(p []byte, dst *net.UDPAddr) {
		if n, err := c.WriteToUDP(p, dst); err == nil && n == len(p) {
			t.c.controlTxBytes.Add(uint64(n + 28))
		}
	}
	go func() {
		ticker := time.NewTicker(tunInitInterval)
		defer ticker.Stop()
		t.tick(time.Now())
		for now := range ticker.C {
			t.tick(now)
			t.trace.flush()
		}
	}()
}

// receiveHandshake returns a reply only after identifying the configured
// static peer. An initiation never changes the active endpoint or keys.
// The bounded pending response is replaced only by a newer initiation;
// retries of the identical initiation can get the same response.
func (t *tunTransport) receiveHandshake(b []byte, addr *net.UDPAddr, now time.Time) ([]byte, *net.UDPAddr) {
	if t.client {
		if b[4] != tunResponse || len(b) != tunResponseLen || t.initState == nil ||
			now.Sub(t.initAt) >= tunHandshakeLife {
			return nil, nil
		}
		if !t.validHandshakeTag(b, t.initPacket) {
			return nil, nil
		}
		body, first, second, err := t.initState.ReadMessage(nil, b[8:len(b)-tunHandshakeMACLen])
		if err != nil || len(body) != 16 || first == nil || second == nil {
			// Some Noise read failures may leave the handshake state partially
			// advanced. A subsequent tick starts a fresh ephemeral exchange.
			t.initState, t.initPacket = nil, nil
			return nil, nil
		}
		id := binary.BigEndian.Uint64(body[:8])
		peerInstance := binary.BigEndian.Uint64(body[8:])
		if id == 0 || peerInstance == 0 {
			return nil, nil
		}
		s := newTunSession(t.mode, id, peerInstance, first, second, true, addr, now)
		t.activate(s, now)
		t.initState, t.initPacket = nil, nil
		t.lastKeepalive = now
		seq, _ := s.reserve(1) // new session: first counter
		return tunSeal(s.tx, t.mode, s.id, seq, make([]byte, tunOverhead), nil), addr
	}
	if b[4] != tunInit || len(b) != tunInitLen {
		return nil, nil
	}
	if !t.validHandshakeTag(b, nil) {
		return nil, nil
	}
	if t.pending != nil && bytes.Equal(b, t.receivedInit) {
		if now.Sub(t.responseSent) >= time.Second {
			t.responseSent = now
			return t.response, addr
		}
		return nil, nil
	}
	// Reject authenticated stale timestamps before any public-key work,
	// even if the captured initiation's tag has fallen out of the cache.
	// The duplicate pending response path above is intentionally first.
	stamp := binary.BigEndian.Uint64(b[8:tunInitPrefixLen])
	tag := [tunHandshakeMACLen]byte(b[len(b)-tunHandshakeMACLen:])
	if stamp <= t.lastStamp || stamp <= t.pendingStamp || t.initCache.contains(tag) {
		t.c.initReplay.Add(1)
		return nil, nil
	}
	// Save only the highest authenticated timestamp. If no read slot is
	// available now, tick (or the next arrival) will process this candidate.
	// Never let an older capture displace a newer queued initiation.
	if stamp > t.queuedInit.stamp {
		copy(t.queuedInit.packet[:], b)
		t.queuedInit.stamp, t.queuedInit.addr, t.queuedInit.at = stamp, addr, now
	}
	if now.Sub(t.lastAttempt) < tunInitInterval {
		t.c.initLimited.Add(1)
		return nil, nil
	}
	return t.processQueuedInit(now)
}

// processQueuedInit runs under mu on packet arrival and on the existing
// control ticker. Every Noise attempt, even a failed one, uses a read slot.
func (t *tunTransport) processQueuedInit(now time.Time) ([]byte, *net.UDPAddr) {
	if t.queuedInit.stamp == 0 || now.Sub(t.lastAttempt) < tunInitInterval {
		return nil, nil
	}
	q := t.queuedInit
	t.queuedInit = tunQueuedInit{}
	b, addr, stamp := q.packet[:], q.addr, q.stamp
	tag := [tunHandshakeMACLen]byte(b[len(b)-tunHandshakeMACLen:])
	// Recheck against session state that may have advanced while queued.
	if now.Sub(q.at) >= tunHandshakeLife || stamp <= t.lastStamp ||
		stamp <= t.pendingStamp || t.initCache.contains(tag) {
		return nil, nil
	}
	t.lastAttempt = now
	t.initCache.add(tag)
	h, err := t.handshake()
	if err != nil {
		return nil, nil
	}
	t.c.initReads.Add(1)
	body, _, _, err := h.ReadMessage(nil, b[tunInitPrefixLen:len(b)-tunHandshakeMACLen])
	if err != nil || len(body) != 16 || !bytes.Equal(h.PeerStatic(), t.peerKey) {
		return nil, nil
	}
	peerInstance := binary.BigEndian.Uint64(body[8:])
	if peerInstance == 0 || binary.BigEndian.Uint64(body[:8]) != stamp {
		return nil, nil
	}
	var idBytes [8]byte
	if _, err := rand.Read(idBytes[:]); err != nil {
		return nil, nil
	}
	id := binary.BigEndian.Uint64(idBytes[:])
	if id == 0 || t.active != nil && id == t.active.id || t.previous != nil && id == t.previous.id {
		return nil, nil
	}
	prefix := make([]byte, 8)
	tunPrefix(prefix, tunResponse, t.mode)
	var responseBody [16]byte
	copy(responseBody[:8], idBytes[:])
	binary.BigEndian.PutUint64(responseBody[8:], t.instance)
	response, first, second, err := h.WriteMessage(prefix, responseBody[:])
	if err != nil || first == nil || second == nil {
		return nil, nil
	}
	t.pendingStamp = stamp
	t.pending = newTunSession(t.mode, id, peerInstance, first, second, false, addr, now)
	response = t.appendHandshakeTag(response, b)
	t.receivedInit, t.response, t.responseSent = bytes.Clone(b), response, now
	return response, addr
}

// openWire is open for a datagram as received: with -k (issue #52) it unmasks it first.
// The mask only hides fixed bytes; open's tag check is what authenticates.
// The byte counters count the datagram as received, as the TX counters count it as sent.
func (t *tunTransport) openWire(b []byte, n int, addr *net.UDPAddr, now time.Time) int {
	wire := n
	if t.ob != nil {
		if n = t.ob.unmask(b, n, 8); n < 0 {
			t.c.badTag.Add(1)
			return -1
		}
	}
	return t.openLen(b, n, wire, addr, now)
}

// open consumes handshakes and empty authenticated keepalives. On data success,
// it returns the inner length, after moving the FEC packet to the buffer start.
func (t *tunTransport) open(b []byte, n int, addr *net.UDPAddr, now time.Time) int {
	return t.openLen(b, n, n, addr, now)
}

// openLen is open for b[:n] that arrived as a datagram of wire bytes (n, or more with -k).
func (t *tunTransport) openLen(b []byte, n, wire int, addr *net.UDPAddr, now time.Time) int {
	if n < 8 || n > len(b) {
		t.c.badSize.Add(1)
		return -1
	}
	b = b[:n]
	if !tunValidPrefix(b, t.mode) {
		t.c.badTag.Add(1)
		return -1
	}
	if b[4] == tunInit || b[4] == tunResponse {
		t.mu.Lock()
		t.collect(now)
		p, dst := t.receiveHandshake(b, addr, now)
		t.mu.Unlock()
		t.c.controlRx.Add(1)
		t.c.controlRxBytes.Add(uint64(wire + 28))
		t.sendControl(p, dst)
		return 0
	}
	if b[4] != tunData || n < tunOverhead || n > maxInner+tunOverhead {
		t.c.badSize.Add(1)
		return -1
	}
	id := binary.BigEndian.Uint64(b[8:16])
	seq := binary.BigEndian.Uint64(b[16:24])
	traceRX := func(inner []byte, result string) {
		if t.trace != nil {
			t.trace.record("rx", now.UnixNano(), time.Now().UnixNano(), id, seq, inner, result)
		}
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	t.collect(now)
	s := t.active
	if s == nil || id != s.id {
		s = t.pending
		if s == nil || id != s.id {
			s = t.previous
			if s == nil || id != s.id {
				t.c.badSession.Add(1)
				traceRX(nil, "unknown-session")
				return -1
			}
		}
	}
	if !s.replay.admissible(seq, &t.c) {
		traceRX(nil, "replay-rejected")
		return -1
	}
	inner, ok := tunOpen(s.rx, t.mode, b, seq)
	if !ok {
		t.c.badTag.Add(1)
		traceRX(nil, "invalid-tag")
		return -1
	}
	fresh := s.replay.accept(seq, &t.c)
	if s == t.pending {
		// IKpsk2's first message authenticates the static key, not PSK.
		// This authenticated transport packet confirms the new session.
		t.activate(s, now)
	}
	if s == t.active {
		s.lastRx = now
		if fresh && !sameAddr(s.peer, addr) {
			s.peer = addr
			t.c.migrations.Add(1)
		}
	}
	traceRX(inner, "accepted")
	if len(inner) == 0 {
		t.c.controlRx.Add(1)
		t.c.controlRxBytes.Add(uint64(wire + 28))
		return 0
	}
	t.c.wireRx.Add(1)
	t.c.wireRxBytes.Add(uint64(wire + 28))
	copy(b, inner)
	return len(inner)
}

func (t *tunTransport) endpoint() net.Addr {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.active == nil || time.Since(t.active.created) >= tunKeyLife || t.active.next.Load() >= tunMaxCounter {
		return nil
	}
	return t.active.peer
}

// Each writer owns its scratch buffers. Protection is performed immediately
// before the kernel/GSO batch rather than when the packet enters the pacer.
// With -k (issue #52) the sealed datagram is then wrapped, outermost: its
// 24-byte header is exactly the masked span, so no byte of it is fixed.
type tunWireWriter struct {
	t    *tunTransport
	bw   batchWriter
	ob   *obfs
	pads []int8 // with ob: the padding of each packet of the next call (nil: random)
	msgs []ipv4.Message
	bufs [][]byte
}

func (w *tunWireWriter) WriteBatch(ms []ipv4.Message, flags int) (int, error) {
	w.t.mu.Lock()
	s := w.t.active
	if s == nil || time.Since(s.created) >= tunKeyLife {
		w.t.mu.Unlock()
		return 0, syscall.ENOTCONN
	}
	addr := s.peer
	w.t.mu.Unlock()
	if len(w.msgs) < len(ms) {
		for len(w.msgs) < len(ms) {
			w.msgs = append(w.msgs, ipv4.Message{Buffers: make([][]byte, 1)})
			w.bufs = append(w.bufs, make([]byte, maxInner+tunOverhead+obfsOvh+1))
		}
	}
	// Reserve an entire run. Concurrent keepalives/reports have disjoint
	// counters; the reservation also prevents crossing the hard limit.
	pads := w.pads
	w.pads = nil
	first, ok := s.reserve(len(ms))
	if !ok {
		return 0, errors.New("TUN key counter exhausted")
	}
	for i := range ms {
		b := ms[i].Buffers[0]
		if len(b) > maxInner {
			return 0, syscall.EMSGSIZE
		}
		if w.ob == nil {
			w.msgs[i].Buffers[0] = tunSeal(s.tx, w.t.mode, s.id, first+uint64(i), w.bufs[i], b)
		} else {
			p := -1
			if i < len(pads) {
				p = int(pads[i])
			}
			sealed := tunSeal(s.tx, w.t.mode, s.id, first+uint64(i), w.bufs[i][obfsPre:], b)
			w.msgs[i].Buffers[0] = w.ob.wrapPad(w.bufs[i], sealed, p)
		}
		w.msgs[i].Addr = addr
	}
	var start int64
	if w.t.trace != nil {
		start = time.Now().UnixNano()
	}
	count, err := w.bw.WriteBatch(w.msgs[:len(ms)], flags)
	var sentBytes uint64
	for i := 0; i < max(0, min(count, len(ms))); i++ {
		sentBytes += uint64(len(w.msgs[i].Buffers[0]) + 28)
	}
	w.t.c.wireTx.Add(uint64(max(0, min(count, len(ms)))))
	w.t.c.wireTxBytes.Add(sentBytes)
	if w.t.trace != nil {
		end := time.Now().UnixNano()
		for i, m := range ms {
			result := "unsent"
			if i < count {
				result = "sent"
			}
			w.t.trace.record("tx", start, end, s.id, first+uint64(i), m.Buffers[0], result)
		}
	}
	return count, err
}
