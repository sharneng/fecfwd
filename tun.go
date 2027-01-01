package main

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/hkdf"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/binary"
	"fmt"
	"io"
	"net/netip"
	"os"
	"sync/atomic"

	"github.com/sharneng/fecfwd/internal/chapoly"
	"golang.org/x/net/ipv4"
)

const (
	tunHeader       = 24
	tunTag          = 16
	tunOverhead     = tunHeader + tunTag
	replayWindow    = 32768
	tunMaxCounter   = uint64(1<<32 - 1)
	tunRekeyCounter = uint64(1 << 30)
)

const (
	tunInit     = 1
	tunResponse = 2
	tunData     = 3
	tunGMAC     = 1
	tunGCM      = 2
	tunPoly1305 = 3
	tunChaCha   = 4
)

var (
	tunAuth  *tunTransport
	tunBadIP atomic.Uint64
)

// tunMode is the wire mode byte of a cipher value, 0 if there is none.
func tunMode(alg string) byte {
	switch alg {
	case "gmac":
		return tunGMAC
	case "gcm":
		return tunGCM
	case "poly1305":
		return tunPoly1305
	case "chacha20poly1305":
		return tunChaCha
	}
	return 0
}

// tunEncrypts reports whether a mode encrypts the FEC datagram. Every mode uses the 24-byte
// header as associated data. An encrypting mode authenticates the FEC datagram as ciphertext;
// the others send it as plaintext and include it in the associated data.
func tunEncrypts(mode byte) bool { return mode == tunGCM || mode == tunChaCha }

// tunCipher is the AEAD of a mode.
func tunCipher(mode byte, key [32]byte) cipher.AEAD {
	if mode == tunPoly1305 || mode == tunChaCha {
		aead, err := chapoly.New(&key)
		check(err)
		return aead
	}
	return tunAEAD(key)
}

// tunAEAD is AES-256-GCM, for the gmac and gcm modes.
func tunAEAD(key [32]byte) cipher.AEAD {
	block, err := aes.NewCipher(key[:])
	check(err)
	aead, err := cipher.NewGCM(block)
	check(err)
	return aead
}

func tunPrefix(dst []byte, kind, mode byte) {
	copy(dst[:4], "FT01")
	dst[4], dst[5], dst[6], dst[7] = kind, mode, 0, 0
}

func tunValidPrefix(b []byte, mode byte) bool {
	return len(b) >= 8 && string(b[:4]) == "FT01" && b[5] == mode && b[6] == 0 && b[7] == 0
}

func tunSeal(a cipher.AEAD, mode byte, id, seq uint64, dst, inner []byte) []byte {
	tunPrefix(dst, tunData, mode)
	binary.BigEndian.PutUint64(dst[8:16], id)
	binary.BigEndian.PutUint64(dst[16:24], seq)
	var nonce [12]byte
	binary.BigEndian.PutUint64(nonce[4:], seq)
	if tunEncrypts(mode) {
		return a.Seal(dst[:tunHeader], nonce[:], inner, dst[:tunHeader])
	}
	n := tunHeader + copy(dst[tunHeader:], inner)
	return a.Seal(dst[:n], nonce[:], nil, dst[:n])
}

func tunOpen(a cipher.AEAD, mode byte, b []byte, seq uint64) ([]byte, bool) {
	var nonce [12]byte
	binary.BigEndian.PutUint64(nonce[4:], seq)
	var inner []byte
	var err error
	if tunEncrypts(mode) {
		// Exact overlap with ciphertext is supported by cipher.AEAD.
		inner, err = a.Open(b[tunHeader:tunHeader], nonce[:], b[tunHeader:], b[:tunHeader])
	} else {
		n := len(b) - tunTag
		_, err = a.Open(nil, nonce[:], b[n:], b[:n])
		inner = b[tunHeader:n]
	}
	return inner, err == nil
}

type replayBitmap struct {
	high uint64
	seen [replayWindow / 64]uint64
}

type tunCounters struct {
	badSize, badSeq, old, duplicate, badTag, badSession             atomic.Uint64
	badHandshakeMAC                                                 atomic.Uint64
	initReads, initReplay, initLimited                              atomic.Uint64
	reordered, maxLag, handshakes, migrations, controlTx, controlRx atomic.Uint64
	wireTx, wireRx, wireTxBytes, wireRxBytes                        atomic.Uint64
	controlTxBytes, controlRxBytes                                  atomic.Uint64
}

// admissible performs the cheap rejection checks. Only authenticated packets
// may call accept; forged high counters cannot move the window.
func (r *replayBitmap) admissible(seq uint64, c *tunCounters) bool {
	if seq == 0 || seq > tunMaxCounter {
		c.badSeq.Add(1)
		return false
	}
	if r.high >= replayWindow && seq <= r.high-replayWindow {
		c.old.Add(1)
		return false
	}
	pos := seq % replayWindow
	if seq <= r.high && r.seen[pos/64]&(uint64(1)<<(pos%64)) != 0 {
		c.duplicate.Add(1)
		return false
	}
	return true
}

func (r *replayBitmap) accept(seq uint64, c *tunCounters) bool {
	fresh := seq > r.high
	if fresh {
		gap := seq - r.high
		if gap >= replayWindow {
			clear(r.seen[:])
		} else {
			pos := (r.high + 1) % replayWindow
			for gap > 0 {
				bit := pos % 64
				n := min(gap, 64-bit)
				mask := (uint64(1)<<n - 1) << bit
				r.seen[pos/64] &^= mask
				pos = (pos + n) % replayWindow
				gap -= n
			}
		}
		r.high = seq
	} else {
		c.reordered.Add(1)
		lag := r.high - seq
		for old := c.maxLag.Load(); lag > old; old = c.maxLag.Load() {
			if c.maxLag.CompareAndSwap(old, lag) {
				break
			}
		}
	}
	pos := seq % replayWindow
	r.seen[pos/64] |= uint64(1) << (pos % 64)
	return fresh
}

// derivePSK is psk = derived: the preshared key calculated from this end's private key and the
// peer's public key, so both ends get the same (issue #96). Whoever has either private key, or can
// break X25519, has it too; an independent psk protects then. Called once, at the start.
func derivePSK(private, peer []byte, server bool) ([]byte, error) {
	own, err := ecdh.X25519().NewPrivateKey(private)
	if err != nil {
		return nil, err
	}
	public, err := ecdh.X25519().NewPublicKey(peer)
	if err != nil {
		return nil, err
	}
	shared, err := own.ECDH(public) // an error if it is all zeros
	if err != nil {
		return nil, err
	}
	defer clear(shared)
	cl, srv := own.PublicKey().Bytes(), peer
	if server {
		cl, srv = srv, cl
	}
	return hkdf.Key(sha256.New, shared, nil, "fecfwd FT01 derived psk v1"+string(cl)+string(srv), 32)
}

// startKeys derives psk, if it is derived, for a process that starts.
func (s *settings) startKeys() (err error) {
	if k := s.tunKeys; k.derived {
		k.psk, err = derivePSK(k.own.Private, k.peer, s.server)
		s.useKeys()
	}
	return err
}

// useKeys sets the obfs key that comes from psk, once psk is known, unless obfs is set.
func (s *settings) useKeys() {
	if k := s.tunKeys; s.pskObfs && k.psk != nil {
		s.key = pskObfsKey(k.psk)
	}
}

// pskObfsKey derives the default obfuscation key from the link's preshared key, domain-separated
// from the Noise and admission keys.
func pskObfsKey(psk []byte) string {
	mac := hmac.New(sha256.New, psk)
	mac.Write([]byte("fecfwd FT01 obfuscation v1"))
	return string(mac.Sum(nil))
}

// IPv4 is the initial deployment scope. Reject malformed/truncated packets
// and apply the peer source restriction after FEC recovery as well as direct data.
func tunIPOK(b []byte, allow []netip.Prefix) bool {
	if len(b) < 20 || len(b) > maxPayload || b[0]>>4 != 4 ||
		int(b[0]&15)*4 < 20 || int(b[0]&15)*4 > len(b) ||
		int(binary.BigEndian.Uint16(b[2:4])) != len(b) {
		return false
	}
	if len(allow) == 0 {
		return true
	}
	src := netip.AddrFrom4([4]byte(b[12:16]))
	for _, p := range allow {
		if p.Contains(src) {
			return true
		}
	}
	return false
}

type tunDevice struct{ *os.File }

func (t *tunDevice) WriteBatch(ms []ipv4.Message, _ int) (int, error) {
	allow := live().tunAllow
	for i := range ms {
		b := ms[i].Buffers[0]
		if !tunIPOK(b, allow) {
			tunBadIP.Add(1)
			continue
		}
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

func tunWireOverhead() int {
	if tunAuth != nil {
		return tunOverhead
	}
	return 0
}

func authLine() string {
	if conf.tun == "" {
		return ""
	}
	s := fmt.Sprintf(" | tun badip %d", tunBadIP.Load())
	if tunAuth == nil {
		return s
	}
	a := &tunAuth.c
	return s + fmt.Sprintf(" auth badsize %d badseq %d old %d duplicate %d badtag %d badsession %d badhandshakemac %d initreads %d initreplay %d initlimited %d reordered %d maxlag %d sessions %d migrations %d controltx %d controlrx %d wiretx %d/%dB wirerx %d/%dB controltxbytes %d controlrxbytes %d",
		a.badSize.Load(), a.badSeq.Load(), a.old.Load(), a.duplicate.Load(), a.badTag.Load(), a.badSession.Load(), a.badHandshakeMAC.Load(), a.initReads.Load(), a.initReplay.Load(), a.initLimited.Load(),
		a.reordered.Load(), a.maxLag.Load(), a.handshakes.Load(), a.migrations.Load(), a.controlTx.Load(), a.controlRx.Load(), a.wireTx.Load(), a.wireTxBytes.Load(), a.wireRx.Load(), a.wireRxBytes.Load(), a.controlTxBytes.Load(), a.controlRxBytes.Load())
}
