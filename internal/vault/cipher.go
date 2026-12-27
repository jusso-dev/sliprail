package vault

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/rsa"
	"errors"
	"fmt"
	"io"
	"math/big"

	"golang.org/x/crypto/ssh"
)

// Cipher provides authenticated AES-256-GCM encryption for vaulted credentials at rest.
type Cipher struct {
	aead cipher.AEAD
}

// NewCipher constructs an AES-256-GCM cipher from a 32-byte master key.
func NewCipher(key []byte) (*Cipher, error) {
	if len(key) != 32 {
		return nil, fmt.Errorf("vault key must be 32 bytes, got %d", len(key))
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, fmt.Errorf("init AES cipher: %w", err)
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return nil, fmt.Errorf("init GCM: %w", err)
	}
	return &Cipher{aead: aead}, nil
}

// Seal encrypts plaintext with a fresh random nonce and binds additional authenticated data (AAD).
func (c *Cipher) Seal(aad, plaintext []byte) (ciphertext, nonce []byte, err error) {
	if c == nil || c.aead == nil {
		return nil, nil, errors.New("vault cipher is not initialised")
	}
	nonce = make([]byte, c.aead.NonceSize())
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return nil, nil, fmt.Errorf("generate nonce: %w", err)
	}
	ciphertext = c.aead.Seal(nil, nonce, plaintext, aad)
	return ciphertext, nonce, nil
}

// Open authenticates and decrypts ciphertext using the supplied nonce and AAD.
func (c *Cipher) Open(aad, ciphertext, nonce []byte) ([]byte, error) {
	if c == nil || c.aead == nil {
		return nil, errors.New("vault cipher is not initialised")
	}
	if len(nonce) != c.aead.NonceSize() {
		return nil, errors.New("invalid nonce length")
	}
	if len(ciphertext) < c.aead.Overhead() {
		return nil, errors.New("decrypt vaulted secret: authentication failed")
	}
	plaintext, err := c.aead.Open(nil, nonce, ciphertext, aad)
	if err != nil {
		return nil, errors.New("decrypt vaulted secret: authentication failed")
	}
	return plaintext, nil
}

// ZeroBytes overwrites a byte slice with zeros to reduce secret residency in memory.
func ZeroBytes(b []byte) {
	for i := range b {
		b[i] = 0
	}
}

// SSHKeyFingerprint validates an SSH private key PEM (optionally passphrase-protected)
// and returns the SHA-256 fingerprint of its corresponding public key while wiping
// parsed private key material from memory before returning.
func SSHKeyFingerprint(privateKeyPEM, passphrase []byte) (string, error) {
	if len(privateKeyPEM) == 0 {
		return "", errors.New("private key is empty")
	}
	var (
		rawKey any
		err    error
	)
	if len(passphrase) > 0 {
		rawKey, err = ssh.ParseRawPrivateKeyWithPassphrase(privateKeyPEM, passphrase)
	} else {
		rawKey, err = ssh.ParseRawPrivateKey(privateKeyPEM)
	}
	if err != nil {
		return "", fmt.Errorf("parse SSH private key: %w", err)
	}
	defer WipeParsedPrivateKey(rawKey)

	signer, err := ssh.NewSignerFromKey(rawKey)
	if err != nil {
		return "", fmt.Errorf("parse SSH private key: %w", err)
	}
	return ssh.FingerprintSHA256(signer.PublicKey()), nil
}

// WipeParsedPrivateKey zeroes raw secret material inside a parsed Ed25519, ECDSA, or RSA
// private key (including math/big backing word arrays) to reduce secret residency in RAM.
func WipeParsedPrivateKey(raw any) {
	switch k := raw.(type) {
	case *ed25519.PrivateKey:
		if k != nil {
			ZeroBytes(*k)
		}
	case ed25519.PrivateKey:
		ZeroBytes(k)
	case *ecdsa.PrivateKey:
		if k != nil {
			wipeBigInt(k.D)
		}
	case *rsa.PrivateKey:
		if k != nil {
			wipeBigInt(k.D)
			for _, p := range k.Primes {
				wipeBigInt(p)
			}
			wipeBigInt(k.Precomputed.Dp)
			wipeBigInt(k.Precomputed.Dq)
			wipeBigInt(k.Precomputed.Qinv)
			for i := range k.Precomputed.CRTValues {
				wipeBigInt(k.Precomputed.CRTValues[i].Exp)
				wipeBigInt(k.Precomputed.CRTValues[i].Coeff)
				wipeBigInt(k.Precomputed.CRTValues[i].R)
			}
		}
	}
}

func wipeBigInt(n *big.Int) {
	if n == nil {
		return
	}
	clear(n.Bits())
	n.SetInt64(0)
}
