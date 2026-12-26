package main

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/netip"
	"os"
	"strings"
	"sync/atomic"

	"github.com/flynn/noise"
	"github.com/sharneng/fecfwd/internal/chapoly"
	"golang.org/x/net/ipv4"
)

var (
	fTun          = flag.String("tun", "", "Linux point-to-point IP TUN interface; one process per peer")
	fTunKey       = flag.String("tun-auth-keyfile", "", "32-byte binary preshared key for Noise IKpsk2")
	fTunPrivate   = flag.String("tun-private-key", "", "32-byte binary X25519 private key")
	fTunPeer      = flag.String("tun-peer-key", "", "32-byte binary X25519 peer public key")
	fTunAlg       = flag.String("tun-auth-alg", "gmac", "TUN protection: gmac or poly1305 (authenticated plaintext), gcm or chacha20poly1305 (encrypted); the ChaCha20-Poly1305 family suits CPUs without AES instructions")
	fTunUnsafe    = flag.Bool("tun-unsafe", false, "TEST ONLY: permit unauthenticated TUN packets from a fixed UDP peer")
	fTunPathMTU   = flag.Int("tun-path-mtu", 1500, "IPv4 WAN path MTU for TUN, including outer IP and UDP headers")
	fTunAllow     = flag.String("tun-allow-src", "", "comma-separated IPv4 source prefixes allowed from the peer (required on hub)")
	fTunWireTrace = flag.String("tun-wire-trace", "", "optional CSV of authenticated wire counters, FEC IDs and I/O times; diagnostic overhead")
	fTunTraceMax  = flag.Int64("tun-wire-trace-max", tunTraceDefaultMax, "with -tun-wire-trace: largest trace file, bytes; tracing stops there")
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
	tunAllow []netip.Prefix
	tunBadIP atomic.Uint64
)

// tunMode is the wire mode byte of a -tun-auth-alg value, 0 if there is none.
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

func readTunKey(path string) ([]byte, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	if len(b) != 32 {
		return nil, fmt.Errorf("%s must contain exactly 32 binary bytes", path)
	}
	return b, nil
}

func tunSetup() error {
	if *fTun == "" {
		if *fTunKey != "" || *fTunPrivate != "" || *fTunPeer != "" || *fTunUnsafe || *fTunAllow != "" || *fTunAlg != "gmac" || *fTunWireTrace != "" || *fTunPathMTU != 1500 || *fTunTraceMax != tunTraceDefaultMax {
			return errors.New("TUN options require -tun")
		}
		return nil
	}
	if *fGSO {
		return errors.New("-tun does not support local UDP -gso; use -wire-gso")
	}
	if *fTunUnsafe && *fKey == "-" {
		return errors.New("-k - derives the key from the TUN preshared key: not with -tun-unsafe")
	}
	if tunMode(*fTunAlg) == 0 {
		return errors.New("-tun-auth-alg must be gmac, gcm, poly1305 or chacha20poly1305")
	}
	if *fTunAllow != "" {
		for _, token := range strings.Split(*fTunAllow, ",") {
			p, err := netip.ParsePrefix(token)
			if err != nil || !p.Addr().Is4() {
				return fmt.Errorf("-tun-allow-src: invalid IPv4 prefix %q", token)
			}
			tunAllow = append(tunAllow, p.Masked())
		}
	}
	overhead := 0
	if *fTunUnsafe {
		if *fTunKey != "" || *fTunPrivate != "" || *fTunPeer != "" || *fTunAlg != "gmac" || *fTunWireTrace != "" {
			return errors.New("-tun-unsafe cannot use authentication options")
		}
	} else {
		if *fTunKey == "" || *fTunPrivate == "" || *fTunPeer == "" {
			return errors.New("-tun requires -tun-private-key, -tun-peer-key and -tun-auth-keyfile")
		}
		if *fServer && len(tunAllow) == 0 {
			return errors.New("authenticated hub requires -tun-allow-src")
		}
		priv, err := readTunKey(*fTunPrivate)
		if err != nil {
			return err
		}
		private, err := ecdh.X25519().NewPrivateKey(priv)
		if err != nil {
			return err
		}
		peer, err := readTunKey(*fTunPeer)
		if err != nil {
			return err
		}
		public, err := ecdh.X25519().NewPublicKey(peer)
		if err != nil {
			return err
		}
		if _, err = private.ECDH(public); err != nil {
			return fmt.Errorf("invalid TUN peer key: %w", err)
		}
		psk, err := readTunKey(*fTunKey)
		if err != nil {
			return err
		}
		if string(private.PublicKey().Bytes()) == string(peer) {
			return errors.New("TUN local and peer static keys must differ")
		}
		// The largest control datagram, the (wrapped) initiation, must fit the path too.
		if c := tunInitLen + tunKeyOvh() + 28; c > *fTunPathMTU {
			return fmt.Errorf("-tun-path-mtu %d: below the %d-byte handshake initiation (IPv4/UDP included)", *fTunPathMTU, c)
		}
		tunAuth = newTunTransport(*fClient, tunMode(*fTunAlg), noise.DHKey{Private: priv, Public: private.PublicKey().Bytes()}, peer, psk)
		overhead = tunOverhead
	}
	overhead += tunKeyOvh()
	if *fTunPathMTU < 68 || *fTunPathMTU > 65535 || maxPayload < 68 || maxInner+overhead+28 > *fTunPathMTU {
		return fmt.Errorf("-maxpkt %d exceeds TUN path budget (inner IP minimum 68; WAN MTU %d, overhead %d)", maxPayload, *fTunPathMTU, hdrLen+2+overhead+28)
	}
	// Reserve room for the fixed-size Noise initiation, even with a small inner MTU.
	bufSize = max(maxInner+overhead+1, tunInitLen+tunKeyOvh()+1)
	if *fTunWireTrace == "" && *fTunTraceMax != tunTraceDefaultMax {
		return errors.New("-tun-wire-trace-max requires -tun-wire-trace")
	}
	if *fTunTraceMax < tunTraceMinBudget {
		return fmt.Errorf("-tun-wire-trace-max must be at least %d bytes", tunTraceMinBudget)
	}
	if *fTunWireTrace != "" {
		var err error
		tunAuth.trace, err = openTunWireTrace(*fTunWireTrace, *fTunTraceMax)
		if err != nil {
			return err
		}
	}
	return nil
}

// tunKeyOvh is -k's worst-case growth of a TUN datagram (issue #52); 0 without -k.
func tunKeyOvh() int {
	if *fKey != "" || *fKeyFile != "" {
		return obfsOvh
	}
	return 0
}

// obfsKey derives -k -'s obfuscation key from the link's preshared key, domain-separated
// from the Noise and admission keys.
func (t *tunTransport) obfsKey() string {
	mac := hmac.New(sha256.New, t.psk)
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
	for i := range ms {
		b := ms[i].Buffers[0]
		if !tunIPOK(b, tunAllow) {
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
	if *fTun == "" {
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
