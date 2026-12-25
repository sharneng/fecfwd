//go:build !(386 || arm || mips || mipsle)

package chapoly

import (
	"crypto/cipher"

	"golang.org/x/crypto/chacha20poly1305"
)

// New returns a ChaCha20-Poly1305 AEAD.
func New(key *[KeySize]byte) (cipher.AEAD, error) { return chacha20poly1305.New(key[:]) }
