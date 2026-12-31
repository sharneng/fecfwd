package chapoly

import (
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"math/rand/v2"
	"testing"

	"golang.org/x/crypto/chacha20poly1305"
	"golang.org/x/crypto/poly1305"
)

func unhex(t testing.TB, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// RFC 8439 section 2.8.2, for the 32-bit code and for what New returns here.
func TestRFC8439(t *testing.T) {
	key := [KeySize]byte(unhex(t, "808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f"))
	nonce, aad := unhex(t, "070000004041424344454647"), unhex(t, "50515253c0c1c2c3c4c5c6c7")
	plain := []byte("Ladies and Gentlemen of the class of '99: If I could offer you only one tip for the future, sunscreen would be it.")
	want := unhex(t, "d31a8d34648e60db7b86afbc53ef7ec2a4aded51296e08fea9e2b5a736ee62d63dbea45e8ca9671282fafb69da92728b1a71de0a9e060b2905d6a5b67ecd3b3692ddbd7f2d778b8c9803aee328091b58fab324e4fad675945585808b4831d7bc3ff4def08e4b7a9de576d26586cec64b61161ae10b594f09e26a7e902ecbd0600691")
	a, err := New(&key)
	if err != nil {
		t.Fatal(err)
	}
	if got := a.Seal(nil, nonce, plain, aad); !bytes.Equal(got, want) {
		t.Errorf("New: %x", got)
	}
	if got := new32(&key).Seal(nil, nonce, plain, aad); !bytes.Equal(got, want) {
		t.Errorf("32-bit: %x", got)
	}
}

func poly32(key *[32]byte, m []byte) (tag [16]byte) {
	var ks [16]uint32
	for i := range 8 {
		ks[i] = binary.LittleEndian.Uint32(key[4*i:])
	}
	var p poly
	p.init(&ks)
	p.blocks(m)
	p.finish(&tag)
	return tag
}

// Keys and messages an AEAD cannot be steered to: RFC 8439 appendix A.3's reduction and carry
// cases (7 to 11), then every combination of extreme limbs, against x/crypto.
func TestPoly1305Carries(t *testing.T) {
	for i, tc := range []struct{ r, s, m, tag string }{
		{"02000000000000000000000000000000", "00000000000000000000000000000000", "ffffffffffffffffffffffffffffffff", "03000000000000000000000000000000"},
		{"02000000000000000000000000000000", "ffffffffffffffffffffffffffffffff", "02000000000000000000000000000000", "03000000000000000000000000000000"},
		{"01000000000000000000000000000000", "00000000000000000000000000000000", "fffffffffffffffffffffffffffffffff0ffffffffffffffffffffffffffffff11000000000000000000000000000000", "05000000000000000000000000000000"},
		{"01000000000000000000000000000000", "00000000000000000000000000000000", "fffffffffffffffffffffffffffffffffbfefefefefefefefefefefefefefefe01010101010101010101010101010101", "00000000000000000000000000000000"},
		{"02000000000000000000000000000000", "00000000000000000000000000000000", "fdffffffffffffffffffffffffffffff", "faffffffffffffffffffffffffffffff"},
		{"01000000000000000400000000000000", "00000000000000000000000000000000", "e33594d7505e43b900000000000000003394d7505e4379cd01000000000000000000000000000000000000000000000001000000000000000000000000000000", "14000000000000005500000000000000"},
		{"01000000000000000400000000000000", "00000000000000000000000000000000", "e33594d7505e43b900000000000000003394d7505e4379cd010000000000000000000000000000000000000000000000", "13000000000000000000000000000000"},
	} {
		key := [32]byte(append(unhex(t, tc.r), unhex(t, tc.s)...))
		if got := poly32(&key, unhex(t, tc.m)); hex.EncodeToString(got[:]) != tc.tag {
			t.Errorf("case %d: %x, want %s", i, got, tc.tag)
		}
	}
	// All-ones blocks under tiny multipliers keep h just below a multiple of 2^128, so the fold
	// of the bits above 2^130 carries through every limb, which random data never does.
	for r := range byte(8) {
		for n := range 64 {
			key := [32]byte{r}
			m := bytes.Repeat([]byte{0xff}, 16*n)
			var want [16]byte
			poly1305.Sum(&want, m, &key)
			if got := poly32(&key, m); got != want {
				t.Fatalf("r %d, %d all-ones blocks: %x, want %x", r, n, got, want)
			}
		}
	}
	limbs := []uint32{0, 1, 3, 4, 5, 0x0ffffffc, 0x7fffffff, 0x80000000, 0xfffffffa, 0xfffffffb, 0xfffffffc, 0xffffffff}
	rnd := rand.New(rand.NewPCG(1, 2))
	fill := func(b []byte) {
		for i := 0; i+4 <= len(b); i += 4 {
			binary.LittleEndian.PutUint32(b[i:], limbs[rnd.IntN(len(limbs))])
		}
	}
	for i := range 20000 {
		var key [32]byte
		m := make([]byte, 16*rnd.IntN(8))
		fill(key[:])
		fill(m)
		var want [16]byte
		poly1305.Sum(&want, m, &key)
		if got := poly32(&key, m); got != want {
			t.Fatalf("#%d key %x message %x: %x, want %x", i, key, m, got, want)
		}
	}
}

// checkSame compares the 32-bit code with x/crypto on one message: sealing apart and in place,
// opening in place, and refusal of a changed tag with the buffer left as it was. off
// misaligns the buffers, as obfs does.
func checkSame(t *testing.T, key *[KeySize]byte, nonce, aad, plain []byte, off int) {
	t.Helper()
	ref, err := chacha20poly1305.New(key[:])
	if err != nil {
		t.Fatal(err)
	}
	a := new32(key)
	want := ref.Seal(nil, nonce, plain, aad)
	if got := a.Seal([]byte("head"), nonce, plain, aad); string(got[:4]) != "head" || !bytes.Equal(got[4:], want) {
		t.Fatalf("seal %d+%d bytes: %x, want %x", len(aad), len(plain), got, want)
	}
	buf := make([]byte, off+len(plain)+TagSize)[off:]
	copy(buf, plain)
	if got := a.Seal(buf[:0], nonce, buf[:len(plain)], aad); !bytes.Equal(got, want) {
		t.Fatalf("seal in place, %d+%d bytes", len(aad), len(plain))
	}
	bad := bytes.Clone(buf)
	bad[len(bad)-1-len(bad)%TagSize] ^= 0x10
	before := bytes.Clone(bad)
	if got, err := a.Open(bad[:0], nonce, bad, aad); err == nil || got != nil || !bytes.Equal(bad, before) {
		t.Fatal("changed tag accepted, or plaintext written")
	}
	got, err := a.Open(buf[:0], nonce, buf, aad)
	if err != nil || !bytes.Equal(got, plain) {
		t.Fatalf("open %d+%d bytes: %v", len(aad), len(plain), err)
	}
}

func TestMatchesReference(t *testing.T) {
	src := rand.NewChaCha8([32]byte{76})
	rnd := rand.New(src)
	var key [KeySize]byte
	nonce := make([]byte, NonceSize)
	for i := range 3000 {
		// every length up to a few blocks, then random ones, on both sides
		aad, plain := make([]byte, i%70), make([]byte, i/70)
		if i%4 == 0 {
			aad, plain = make([]byte, rnd.IntN(1600)), make([]byte, rnd.IntN(1600))
		}
		src.Read(key[:])
		src.Read(nonce)
		src.Read(aad)
		src.Read(plain)
		checkSame(t, &key, nonce, aad, plain, i%4)
	}
	if _, err := new32(&key).Open(nil, nonce, make([]byte, TagSize-1), nil); err == nil {
		t.Error("opened less than a tag")
	}
}

func TestNoAllocations(t *testing.T) {
	a := new32(&[KeySize]byte{1})
	nonce := make([]byte, NonceSize)
	buf := make([]byte, 1500)
	if n := testing.AllocsPerRun(100, func() {
		s := a.Seal(buf[24:24], nonce, buf[24:1400], buf[:24])
		if _, err := a.Open(s[:0], nonce, s, buf[:24]); err != nil {
			t.Fatal(err)
		}
	}); n != 0 {
		t.Errorf("%v allocations per packet", n)
	}
}

// FuzzMatchesReference: any key, nonce, data and lengths give x/crypto's bytes.
func FuzzMatchesReference(f *testing.F) {
	f.Add([]byte("key"), []byte("nonce"), []byte("header"), []byte("payload"))
	f.Add(bytes.Repeat([]byte{0xff}, 32), bytes.Repeat([]byte{0xff}, 12), make([]byte, 24), bytes.Repeat([]byte{0xff}, 200))
	f.Fuzz(func(t *testing.T, k, n, aad, plain []byte) {
		var key [KeySize]byte
		copy(key[:], k)
		nonce := make([]byte, NonceSize)
		copy(nonce, n)
		checkSame(t, &key, nonce, aad, plain, len(k)%4)
	})
}
