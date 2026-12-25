//go:build 386 || arm || mips || mipsle

package chapoly

import "crypto/cipher"

// New returns a ChaCha20-Poly1305 AEAD.
func New(key *[KeySize]byte) (cipher.AEAD, error) { return new32(key), nil }
