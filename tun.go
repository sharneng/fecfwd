package main

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"flag"
	"fmt"
	"hash"
	"io"
	"log"
	"math"
	"os"
	"sync/atomic"

	"golang.org/x/net/ipv4"
)

var (
	fTun       = flag.String("tun", "", "EXPERIMENTAL: use a Linux point-to-point TUN device; -l and -r are fixed wire UDP endpoints")
	fTunKey    = flag.String("tun-auth-keyfile", "", "EXPERIMENTAL: fresh shared 32-byte binary key per test run; opposite -c/-s roles")
	fTunAlg    = flag.String("tun-auth-alg", "gmac", "EXPERIMENTAL: authentication algorithm, gmac or hmac-sha256")
	fTunUnsafe = flag.Bool("tun-unsafe", false, "TEST ONLY: permit unauthenticated TUN packets from the fixed UDP peer")
)

const (
	macTag      = 16
	macOverhead = 8 + macTag
	// Delayed, lossy GSO traffic can reorder more than 10,000 wire datagrams.
	replayWindow = 32768
)

// A fresh key is required for each pair of processes. This experimental protocol does not
// implement key negotiation or persistent counters across restarts.
type packetMAC struct {
	hmac   hash.Hash
	gmac   cipher.AEAD
	digest [sha256.Size]byte
	nonce  [12]byte
}

func newPacketMAC(key []byte, alg string) *packetMAC {
	if alg == "hmac-sha256" {
		return &packetMAC{hmac: hmac.New(sha256.New, key)}
	}
	block, err := aes.NewCipher(key)
	check(err)
	gmac, err := cipher.NewGCM(block)
	check(err)
	return &packetMAC{gmac: gmac}
}

func (m *packetMAC) hashTag(b []byte) []byte {
	m.hmac.Reset()
	m.hmac.Write(b)
	return m.hmac.Sum(m.digest[:0])[:macTag]
}

func (m *packetMAC) seal(dst, inner []byte, seq uint64) []byte {
	n := copy(dst, inner)
	binary.BigEndian.PutUint64(dst[n:n+8], seq)
	if m.gmac != nil {
		binary.BigEndian.PutUint64(m.nonce[4:], seq)
		// Empty plaintext, the FEC packet and counter are authenticated as associated data.
		m.gmac.Seal(dst[n+8:n+8], m.nonce[:], nil, dst[:n+8])
	} else {
		copy(dst[n+8:n+macOverhead], m.hashTag(dst[:n+8]))
	}
	return dst[:n+macOverhead]
}

func (m *packetMAC) verify(b, tag []byte, seq uint64) bool {
	if m.gmac != nil {
		binary.BigEndian.PutUint64(m.nonce[4:], seq)
		_, err := m.gmac.Open(nil, m.nonce[:], tag, b)
		return err == nil
	}
	return hmac.Equal(m.hashTag(b), tag)
}

type tunAuthentication struct {
	sendKey                                 []byte
	alg                                     string
	recv                                    *packetMAC // one ordered wire decode stage
	next                                    atomic.Uint64
	high                                    uint64
	seen                                    [replayWindow / 64]uint64
	badSize, badSeq, old, duplicate, badTag atomic.Uint64
}

var tunAuth *tunAuthentication

func newTunAuthentication(key []byte, client bool, alg string) *tunAuthentication {
	derive := func(label string) []byte {
		mac := hmac.New(sha256.New, key)
		mac.Write([]byte(label))
		return mac.Sum(nil)
	}
	tx, rx := derive("fecfwd-tun-v1 "+alg+" client to server"), derive("fecfwd-tun-v1 "+alg+" server to client")
	if !client {
		tx, rx = rx, tx
	}
	return &tunAuthentication{sendKey: tx, alg: alg, recv: newPacketMAC(rx, alg)}
}

func (a *tunAuthentication) counter() uint64 {
	n := a.next.Add(1)
	if n > math.MaxUint32 {
		log.Fatal("experimental TUN authentication key exhausted; restart both peers with a fresh key")
	}
	return n
}

// advance clears only the circular slots newly entering the window. A jump of
// a whole window or more expires every slot. Called only after authentication.
func (a *tunAuthentication) advance(seq uint64) {
	gap := seq - a.high
	if gap >= replayWindow {
		clear(a.seen[:])
	} else {
		pos := (a.high + 1) % replayWindow
		for gap > 0 {
			bit := pos % 64
			n := min(gap, 64-bit)
			mask := (uint64(1)<<n - 1) << bit
			a.seen[pos/64] &^= mask
			pos = (pos + n) % replayWindow
			gap -= n
		}
	}
	a.high = seq
}

// open authenticates data, parity and reports before decoding or updating replay state.
// The window accepts reordered packets, including separated parity, and rejects duplicates.
func (a *tunAuthentication) open(buf []byte, n int) int {
	if n < macOverhead || n > len(buf) || n > maxInner+macOverhead {
		a.badSize.Add(1)
		return -1
	}
	inner := n - macOverhead
	seq := binary.BigEndian.Uint64(buf[inner : inner+8])
	pos := seq % replayWindow
	bit := uint64(1) << (pos % 64)
	if seq == 0 || seq > math.MaxUint32 {
		a.badSeq.Add(1)
		return -1
	}
	if a.high >= replayWindow && seq <= a.high-replayWindow {
		a.old.Add(1)
		return -1
	}
	if seq <= a.high && a.seen[pos/64]&bit != 0 {
		a.duplicate.Add(1)
		return -1
	}
	if !a.recv.verify(buf[:inner+8], buf[inner+8:n], seq) {
		a.badTag.Add(1)
		return -1
	}
	if seq > a.high {
		a.advance(seq)
	}
	a.seen[pos/64] |= bit
	return inner
}

func tunSetup() error {
	if *fTun == "" {
		if *fTunKey != "" || *fTunUnsafe {
			return errors.New("TUN authentication flags require -tun")
		}
		return nil
	}
	if (*fTunKey != "") == *fTunUnsafe {
		return errors.New("-tun requires exactly one of -tun-auth-keyfile or -tun-unsafe")
	}
	if *fKey != "" || *fKeyFile != "" || *fPace != "" || *fTrace != "" || *fGSO {
		return errors.New("experimental -tun does not support obfuscation, pacing, tracing or local UDP GSO")
	}
	if *fTunKey != "" {
		if *fTunAlg != "gmac" && *fTunAlg != "hmac-sha256" {
			return errors.New("-tun-auth-alg must be gmac or hmac-sha256")
		}
		key, err := os.ReadFile(*fTunKey)
		if err != nil {
			return err
		}
		if len(key) != 32 {
			return fmt.Errorf("-tun-auth-keyfile must contain exactly 32 random bytes")
		}
		if maxInner+macOverhead > 65507 {
			return errors.New("-maxpkt too large for authenticated TUN")
		}
		tunAuth = newTunAuthentication(key, *fClient, *fTunAlg)
		clear(key)
		bufSize = maxInner + macOverhead + 1
	}
	return nil
}

type tunDevice struct{ *os.File }

func (t *tunDevice) WriteBatch(ms []ipv4.Message, _ int) (int, error) {
	for i := range ms {
		b := ms[i].Buffers[0]
		n, err := t.Write(b)
		if err != nil {
			return i, err
		}
		if n != len(b) {
			return i, io.ErrShortWrite
		}
	}
	return len(ms), nil
}

func authLine() string {
	if tunAuth == nil {
		return ""
	}
	a := tunAuth
	return fmt.Sprintf(" | auth badsize %d badseq %d old %d duplicate %d badtag %d", a.badSize.Load(), a.badSeq.Load(), a.old.Load(), a.duplicate.Load(), a.badTag.Load())
}
