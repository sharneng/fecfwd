// Package chapoly is ChaCha20-Poly1305 (RFC 8439) that stays fast on 32-bit CPUs.
//
// golang.org/x/crypto has no assembly for them, and its portable Poly1305 multiplies 64-bit
// limbs, which a 32-bit CPU must emulate. On 32-bit targets New returns the implementation in
// this file, written with 32-bit limbs; elsewhere it returns x/crypto's. The results are
// identical, so peers of either kind interoperate.
package chapoly

import (
	"crypto/cipher"
	"crypto/subtle"
	"encoding/binary"
	"errors"
	"math/bits"
)

const (
	KeySize   = 32
	NonceSize = 12
	TagSize   = 16
)

var errOpen = errors.New("chapoly: message authentication failed")

// aead32 implements cipher.AEAD. It holds only the key, so one value may be used concurrently.
// As cipher.AEAD requires, the output may overlap the input only exactly (in-place use), and
// must not overlap the additional data.
type aead32 struct{ key [8]uint32 }

var _ cipher.AEAD = (*aead32)(nil)

func new32(key *[KeySize]byte) *aead32 {
	a := new(aead32)
	for i := range a.key {
		a.key[i] = binary.LittleEndian.Uint32(key[4*i:])
	}
	return a
}

func (a *aead32) NonceSize() int { return NonceSize }
func (a *aead32) Overhead() int  { return TagSize }

func (a *aead32) Seal(dst, nonce, plaintext, additionalData []byte) []byte {
	if len(nonce) != NonceSize {
		panic("chapoly: bad nonce length")
	}
	ret, out := grow(dst, len(plaintext)+TagSize)
	c := newChacha(&a.key, nonce)
	var ks [16]uint32
	c.block(0, &ks)
	var p poly
	p.init(&ks)
	c.xor(out[:len(plaintext)], plaintext)
	p.sum((*[TagSize]byte)(out[len(plaintext):]), additionalData, out[:len(plaintext)])
	return ret
}

func (a *aead32) Open(dst, nonce, ciphertext, additionalData []byte) ([]byte, error) {
	if len(nonce) != NonceSize {
		panic("chapoly: bad nonce length")
	}
	if len(ciphertext) < TagSize {
		return nil, errOpen
	}
	n := len(ciphertext) - TagSize
	c := newChacha(&a.key, nonce)
	var ks [16]uint32
	c.block(0, &ks)
	var p poly
	p.init(&ks)
	var tag [TagSize]byte
	p.sum(&tag, additionalData, ciphertext[:n])
	if subtle.ConstantTimeCompare(tag[:], ciphertext[n:]) != 1 {
		return nil, errOpen // before any plaintext is written
	}
	ret, out := grow(dst, n)
	c.xor(out, ciphertext[:n])
	return ret, nil
}

// grow extends in by n bytes, in place if its capacity allows: the whole, and the new part.
func grow(in []byte, n int) (head, tail []byte) {
	if total := len(in) + n; cap(in) >= total {
		head = in[:total]
	} else {
		head = make([]byte, total)
		copy(head, in)
	}
	return head, head[len(in):]
}

// chacha is one message's ChaCha20 state, without the block counter.
type chacha struct {
	key        *[8]uint32
	n0, n1, n2 uint32
}

func newChacha(key *[8]uint32, nonce []byte) chacha {
	le := binary.LittleEndian
	return chacha{key, le.Uint32(nonce), le.Uint32(nonce[4:]), le.Uint32(nonce[8:])}
}

// block writes the keystream block of the given counter. The quarter rounds are written out
// so that the state stays in registers where the CPU has enough of them.
func (c *chacha) block(counter uint32, out *[16]uint32) {
	const c0, c1, c2, c3 = 0x61707865, 0x3320646e, 0x79622d32, 0x6b206574
	k := c.key
	x0, x1, x2, x3 := uint32(c0), uint32(c1), uint32(c2), uint32(c3)
	x4, x5, x6, x7 := k[0], k[1], k[2], k[3]
	x8, x9, x10, x11 := k[4], k[5], k[6], k[7]
	x12, x13, x14, x15 := counter, c.n0, c.n1, c.n2
	for range 10 {
		x0 += x4
		x12 = bits.RotateLeft32(x12^x0, 16)
		x8 += x12
		x4 = bits.RotateLeft32(x4^x8, 12)
		x0 += x4
		x12 = bits.RotateLeft32(x12^x0, 8)
		x8 += x12
		x4 = bits.RotateLeft32(x4^x8, 7)

		x1 += x5
		x13 = bits.RotateLeft32(x13^x1, 16)
		x9 += x13
		x5 = bits.RotateLeft32(x5^x9, 12)
		x1 += x5
		x13 = bits.RotateLeft32(x13^x1, 8)
		x9 += x13
		x5 = bits.RotateLeft32(x5^x9, 7)

		x2 += x6
		x14 = bits.RotateLeft32(x14^x2, 16)
		x10 += x14
		x6 = bits.RotateLeft32(x6^x10, 12)
		x2 += x6
		x14 = bits.RotateLeft32(x14^x2, 8)
		x10 += x14
		x6 = bits.RotateLeft32(x6^x10, 7)

		x3 += x7
		x15 = bits.RotateLeft32(x15^x3, 16)
		x11 += x15
		x7 = bits.RotateLeft32(x7^x11, 12)
		x3 += x7
		x15 = bits.RotateLeft32(x15^x3, 8)
		x11 += x15
		x7 = bits.RotateLeft32(x7^x11, 7)

		x0 += x5
		x15 = bits.RotateLeft32(x15^x0, 16)
		x10 += x15
		x5 = bits.RotateLeft32(x5^x10, 12)
		x0 += x5
		x15 = bits.RotateLeft32(x15^x0, 8)
		x10 += x15
		x5 = bits.RotateLeft32(x5^x10, 7)

		x1 += x6
		x12 = bits.RotateLeft32(x12^x1, 16)
		x11 += x12
		x6 = bits.RotateLeft32(x6^x11, 12)
		x1 += x6
		x12 = bits.RotateLeft32(x12^x1, 8)
		x11 += x12
		x6 = bits.RotateLeft32(x6^x11, 7)

		x2 += x7
		x13 = bits.RotateLeft32(x13^x2, 16)
		x8 += x13
		x7 = bits.RotateLeft32(x7^x8, 12)
		x2 += x7
		x13 = bits.RotateLeft32(x13^x2, 8)
		x8 += x13
		x7 = bits.RotateLeft32(x7^x8, 7)

		x3 += x4
		x14 = bits.RotateLeft32(x14^x3, 16)
		x9 += x14
		x4 = bits.RotateLeft32(x4^x9, 12)
		x3 += x4
		x14 = bits.RotateLeft32(x14^x3, 8)
		x9 += x14
		x4 = bits.RotateLeft32(x4^x9, 7)
	}
	out[0], out[1], out[2], out[3] = x0+c0, x1+c1, x2+c2, x3+c3
	out[4], out[5], out[6], out[7] = x4+k[0], x5+k[1], x6+k[2], x7+k[3]
	out[8], out[9], out[10], out[11] = x8+k[4], x9+k[5], x10+k[6], x11+k[7]
	out[12], out[13], out[14], out[15] = x12+counter, x13+c.n0, x14+c.n1, x15+c.n2
}

// xor encrypts or decrypts src into dst (the same length), from block 1: block 0 is the
// Poly1305 key. Messages are datagrams, far from the 32-bit block counter's limit.
func (c *chacha) xor(dst, src []byte) {
	var ks [16]uint32
	le := binary.LittleEndian
	for counter := uint32(1); len(src) > 0; counter++ {
		c.block(counter, &ks)
		if len(src) < 64 {
			var last [64]byte
			for i, w := range ks {
				le.PutUint32(last[4*i:], w)
			}
			for i, b := range src {
				dst[i] = b ^ last[i]
			}
			return
		}
		s, d := (*[64]byte)(src), (*[64]byte)(dst)
		for i, w := range ks {
			le.PutUint32(d[4*i:4*i+4], le.Uint32(s[4*i:4*i+4])^w)
		}
		src, dst = src[64:], dst[64:]
	}
}

// poly is Poly1305 with 32-bit limbs: h is the accumulator (h[4] holds the few bits above
// 2^128), r the clamped multiplier and s the final addend.
type poly struct {
	h [5]uint32
	r [4]uint32
	s [4]uint32
}

// init takes the one-time key from the first 32 bytes of a keystream block.
func (p *poly) init(key *[16]uint32) {
	p.h = [5]uint32{}
	p.r = [4]uint32{key[0] & 0x0fffffff, key[1] & 0x0ffffffc, key[2] & 0x0ffffffc, key[3] & 0x0ffffffc}
	p.s = [4]uint32(key[4:8])
}

// sum writes the AEAD tag: both parts, each zero-padded to whole blocks, then their lengths.
func (p *poly) sum(tag *[TagSize]byte, additionalData, ciphertext []byte) {
	p.padded(additionalData)
	p.padded(ciphertext)
	var lens [16]byte
	binary.LittleEndian.PutUint64(lens[:], uint64(len(additionalData)))
	binary.LittleEndian.PutUint64(lens[8:], uint64(len(ciphertext)))
	p.blocks(lens[:])
	p.finish(tag)
}

func (p *poly) padded(b []byte) {
	n := len(b) &^ 15
	p.blocks(b[:n])
	if n < len(b) {
		var last [16]byte
		copy(last[:], b[n:])
		p.blocks(last[:])
	}
}

// blocks absorbs whole 16-byte blocks: h = (h + block + 2^128) * r mod 2^130-5.
//
// Limb products of weight 2^128 and up fold down: r[1..3] are multiples of 4, so
// 2^128*r[i] = 2^130*(r[i]/4) = 5*(r[i]/4) = r[i]+r[i]/4, which is t[i] below.
//
// Bounds: h4 <= 4 on entry, so <= 6 after the addition; r[i] < 2^28 and t[i] < 2^28.4. Each d
// is below 4*2^32*2^28.4 plus small terms, under 2^63; h4*t[i] and the new h4 fit 32 bits.
func (p *poly) blocks(m []byte) {
	le := binary.LittleEndian
	h0, h1, h2, h3, h4 := p.h[0], p.h[1], p.h[2], p.h[3], p.h[4]
	r0, r1, r2, r3 := p.r[0], p.r[1], p.r[2], p.r[3]
	t1, t2, t3 := r1+r1>>2, r2+r2>>2, r3+r3>>2
	for len(m) >= 16 {
		b := (*[16]byte)(m)
		m = m[16:]
		var c uint32
		h0, c = bits.Add32(h0, le.Uint32(b[0:4]), 0)
		h1, c = bits.Add32(h1, le.Uint32(b[4:8]), c)
		h2, c = bits.Add32(h2, le.Uint32(b[8:12]), c)
		h3, c = bits.Add32(h3, le.Uint32(b[12:16]), c)
		h4 += c + 1

		d := uint64(h0)*uint64(r0) + uint64(h1)*uint64(t3) + uint64(h2)*uint64(t2) + uint64(h3)*uint64(t1)
		x0 := uint32(d)
		d = d>>32 + uint64(h0)*uint64(r1) + uint64(h1)*uint64(r0) + uint64(h2)*uint64(t3) + uint64(h3)*uint64(t2) + uint64(h4*t1)
		x1 := uint32(d)
		d = d>>32 + uint64(h0)*uint64(r2) + uint64(h1)*uint64(r1) + uint64(h2)*uint64(r0) + uint64(h3)*uint64(t3) + uint64(h4*t2)
		x2 := uint32(d)
		d = d>>32 + uint64(h0)*uint64(r3) + uint64(h1)*uint64(r2) + uint64(h2)*uint64(r1) + uint64(h3)*uint64(r0) + uint64(h4*t3)
		x3 := uint32(d)
		h4 = h4*r0 + uint32(d>>32)

		// The part at 2^130 and above, times 5: (h4>>2)*4 + (h4>>2).
		c = h4&^3 + h4>>2
		h4 &= 3
		h0, c = bits.Add32(x0, c, 0)
		h1, c = bits.Add32(x1, 0, c)
		h2, c = bits.Add32(x2, 0, c)
		h3, c = bits.Add32(x3, 0, c)
		h4 += c
	}
	p.h = [5]uint32{h0, h1, h2, h3, h4}
}

// finish reduces h fully, in constant time, and writes h + s mod 2^128.
func (p *poly) finish(tag *[TagSize]byte) {
	// g = h - (2^130-5) = h + 5 - 2^130. h < 2*(2^130-5), so one subtraction is enough.
	g0, c := bits.Add32(p.h[0], 5, 0)
	g1, c := bits.Add32(p.h[1], 0, c)
	g2, c := bits.Add32(p.h[2], 0, c)
	g3, c := bits.Add32(p.h[3], 0, c)
	use := -((p.h[4] + c) >> 2) // all ones if h >= 2^130-5, else 0
	h0, c := bits.Add32(p.h[0]&^use|g0&use, p.s[0], 0)
	h1, c := bits.Add32(p.h[1]&^use|g1&use, p.s[1], c)
	h2, c := bits.Add32(p.h[2]&^use|g2&use, p.s[2], c)
	h3, _ := bits.Add32(p.h[3]&^use|g3&use, p.s[3], c)
	le := binary.LittleEndian
	le.PutUint32(tag[0:], h0)
	le.PutUint32(tag[4:], h1)
	le.PutUint32(tag[8:], h2)
	le.PutUint32(tag[12:], h3)
}
