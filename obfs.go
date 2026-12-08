package main

// Obfuscation of the wire packets (-k KEY). Not encryption: the payload is already
// WireGuard ciphertext. It only removes the fixed bytes and the fixed sizes:
//
//	wire = salt(2) | inner[0:24] XOR mask[salt] | inner[24:] | padding(p) | p XOR mask[salt][24]
//
// inner is the plain fecfwd packet: its 8-byte header, then the payload, whose first
// 16 bytes are WireGuard's own header (type, receiver index, counter). salt is random
// per packet; mask[salt] = SHA-256(key | salt), precomputed for all 65,536 salts.
// p is 0..maxPad-1 random bytes, so sizes vary.

import (
	"crypto/sha256"
	"encoding/binary"
	"math/rand/v2"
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
func (o *obfs) wrap(dst, inner []byte) []byte {
	r := rand.Uint64()
	salt := uint16(r)
	p := int((r >> 16) % obfsMax) // reduce before int(): int is 32 bits on mips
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

// unwrap turns buf[:n] from wire form back into the inner packet at buf[0:], in place.
// It returns the inner length, or -1 if the packet can't be ours.
func (o *obfs) unwrap(buf []byte, n int) int {
	if n < obfsPre+reportLen+1 {
		return -1
	}
	salt := binary.BigEndian.Uint16(buf)
	m := o.masks[int(salt)*32:]
	p := int(buf[n-1] ^ m[obfsXor])
	inner := n - obfsPre - p - 1
	if p >= obfsMax || inner < reportLen {
		return -1
	}
	copy(buf, buf[obfsPre:obfsPre+inner])
	x := min(inner, obfsXor)
	for i := 0; i < x; i++ {
		buf[i] ^= m[i]
	}
	if t := buf[0]; t != tData && t != tParity && t != tReport {
		return -1 // wrong key, or not ours
	}
	return inner
}
