package main

// Obfuscation of the wire packets (-k KEY). Not encryption: the payload is already
// WireGuard ciphertext. It only removes the fixed bytes and the fixed sizes:
//
//	wire = salt(2) | inner[0:24] XOR mask[salt] | inner[24:] | padding(p) | p XOR mask[salt][24]
//
// inner is the plain fecfwd packet: its 8-byte header, then the payload, whose first
// 16 bytes are WireGuard's own header (type, receiver index, counter). salt is random
// per packet; mask[salt] = SHA-256(key | salt), precomputed for all 65,536 salts.
// p is 0..obfsMax-1 random bytes, so sizes vary: drawn per packet, or with -wire-gso per run
// of equal-size packets to one address (padRun, issue #52), so that the run has one wire size
// and UDP segmentation offload can group it. The receiver reads p from each packet either way:
// the wire format is the same.

import (
	"crypto/sha256"
	"encoding/binary"
	"math/rand/v2"
	"net"
)

const (
	obfsXor = 24                // bytes of inner masked
	obfsPre = 2                 // salt
	obfsMax = 16                // padding is 0..obfsMax-1 bytes
	obfsOvh = obfsPre + obfsMax // worst-case growth (the length byte fits in the padding budget)
)

type obfs struct {
	masks []byte // 65536 × 32
	junk  [256]byte
}

func newObfs(key string) *obfs {
	o := &obfs{masks: make([]byte, 65536*32)}
	buf := make([]byte, len(key)+2)
	copy(buf, key)
	for s := 0; s < 65536; s++ {
		binary.BigEndian.PutUint16(buf[len(key):], uint16(s))
		sum := sha256.Sum256(buf)
		copy(o.masks[s*32:], sum[:])
	}
	for i := range o.junk {
		o.junk[i] = byte(rand.Uint32())
	}
	return o
}

// wrap writes the wire form of inner into dst (cap >= len(inner)+obfsOvh+1) and returns it.
func (o *obfs) wrap(dst, inner []byte) []byte { return o.wrapPad(dst, inner, -1) }

// wrapPad is wrap with p bytes of padding (0..obfsMax-1); p < 0 draws it at random. inner may
// already sit at dst[obfsPre:] (the TUN writer seals there): the copy then moves nothing.
func (o *obfs) wrapPad(dst, inner []byte, p int) []byte {
	r := rand.Uint64()
	salt := uint16(r)
	if p < 0 {
		p = int((r >> 16) % obfsMax) // reduce before int(): int is 32 bits on mips
	}
	m := o.masks[int(salt)*32:]
	n := len(inner)
	dst = dst[:obfsPre+n+p+1]
	binary.BigEndian.PutUint16(dst, salt)
	copy(dst[obfsPre:], inner)
	x := min(n, obfsXor)
	for i := 0; i < x; i++ {
		dst[obfsPre+i] ^= m[i]
	}
	j := int(r >> 24)
	for i := 0; i < p; i++ {
		dst[obfsPre+n+i] = o.junk[byte(j+i)]
	}
	dst[obfsPre+n+p] = byte(p) ^ m[obfsXor]
	return dst
}

// padRun chooses the padding per run (-k with -wire-gso, issue #52): consecutive packets of
// one inner size to one address keep one p, so they have one wire size, which the GSO writer
// groups. A new p is drawn when the size or the address changes, or after a run as long as a
// group can be (-gso-limit packets, gsoMaxBytes). The salt, and so the masked bytes, still
// change on every packet. Each writer has its own: runs follow the order of its batches.
type padRun struct {
	limit int // -gso-limit
	ovh   int // bytes added after wrapping (the writer's authOvh)
	size  int // the run's inner size
	to    net.Addr
	p     int
	left  int // packets the run may still take
	draw  func() int
}

func newPadRun(limit, ovh int) *padRun {
	return &padRun{limit: limit, ovh: ovh, draw: drawPad}
}

// drawPad is a random padding length.
func drawPad() int { return rand.IntN(obfsMax) }

// pad returns the padding for an inner packet of n bytes to to.
func (r *padRun) pad(n int, to net.Addr) int {
	if r.left > 0 && n == r.size && sameAddr(to, r.to) {
		r.left--
		return r.p
	}
	r.size, r.to, r.p = n, to, r.draw()
	r.left = max(1, min(r.limit, gsoMaxBytes/(obfsPre+n+r.p+1+r.ovh))) - 1
	return r.p
}

// unwrap turns buf[:n] from wire form back into the inner packet at buf[0:], in place.
// It returns the inner length, or -1 if the packet can't be ours.
func (o *obfs) unwrap(buf []byte, n int) int {
	inner := o.unmask(buf, n, reportLen)
	if inner < 0 {
		return -1
	}
	if t := buf[0]; t != tData && t != tParity && t != tReport && t != tReportT && t != tReportC {
		return -1 // wrong key, or not ours
	}
	return inner
}

// unmask is unwrap without the check of the inner packet's type: it returns the inner length,
// or -1 if the padding doesn't fit or the inner packet would be shorter than least. TUN mode
// (issue #52) uses it directly: its inner packet is the authenticated TUN datagram, whose tag
// is the real check.
func (o *obfs) unmask(buf []byte, n, least int) int {
	if n < obfsPre+least+1 || n > len(buf) {
		return -1
	}
	salt := binary.BigEndian.Uint16(buf)
	m := o.masks[int(salt)*32:]
	p := int(buf[n-1] ^ m[obfsXor])
	inner := n - obfsPre - p - 1
	if p >= obfsMax || inner < least {
		return -1
	}
	copy(buf, buf[obfsPre:obfsPre+inner])
	x := min(inner, obfsXor)
	for i := 0; i < x; i++ {
		buf[i] ^= m[i]
	}
	return inner
}
