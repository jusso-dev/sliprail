package vault

import (
	"bytes"
	"crypto/sha256"
	"testing"
)

func FuzzCipherSealOpenAndTamper(f *testing.F) {
	f.Add([]byte("key-seed-1"), []byte("sliprail:credential:1:ssh_private_key"), []byte("secret-payload"), uint8(0))
	f.Add([]byte("key-seed-2"), []byte(""), []byte(""), uint8(7))
	f.Add([]byte("key-seed-3"), []byte("sliprail:totp:user-9"), []byte("JBSWY3DPEHPK3PXP"), uint8(255))

	f.Fuzz(func(t *testing.T, keySeed, aad, plain []byte, flipPos uint8) {
		if len(aad) > 4096 || len(plain) > 16384 {
			return
		}
		key := sha256.Sum256(keySeed)
		c, err := NewCipher(key[:])
		if err != nil {
			t.Fatalf("NewCipher(32B): %v", err)
		}

		ct, nonce, err := c.Seal(aad, plain)
		if err != nil {
			t.Fatalf("Seal: %v", err)
		}
		opened, err := c.Open(aad, ct, nonce)
		if err != nil {
			t.Fatalf("Open round-trip failed: %v", err)
		}
		if !bytes.Equal(opened, plain) {
			t.Fatalf("Open round-trip mismatch: got %x want %x", opened, plain)
		}
		ZeroBytes(opened)
		for i, b := range opened {
			if b != 0 {
				t.Fatalf("ZeroBytes left non-zero byte at %d", i)
			}
		}

		// Tampering with AAD must fail authentication.
		altAAD := append(append([]byte(nil), aad...), '!')
		if _, err := c.Open(altAAD, ct, nonce); err == nil {
			t.Fatalf("Open accepted altered AAD")
		}

		// Flipping any bit in ciphertext or tag must fail authentication.
		if len(ct) > 0 {
			tamperedCT := append([]byte(nil), ct...)
			tamperedCT[int(flipPos)%len(tamperedCT)] ^= 0x01
			if _, err := c.Open(aad, tamperedCT, nonce); err == nil {
				t.Fatalf("Open accepted bit-flipped ciphertext")
			}
		}

		// Flipping any bit in nonce must fail authentication.
		tamperedNonce := append([]byte(nil), nonce...)
		tamperedNonce[int(flipPos)%len(tamperedNonce)] ^= 0x80
		if _, err := c.Open(aad, ct, tamperedNonce); err == nil {
			t.Fatalf("Open accepted bit-flipped nonce")
		}
	})
}
