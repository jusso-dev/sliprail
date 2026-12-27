package vault

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"encoding/pem"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"
)

func TestCipherSealOpenAndTamperRejection(t *testing.T) {
	key := make([]byte, 32)
	_, _ = rand.Read(key)

	c, err := NewCipher(key)
	if err != nil {
		t.Fatalf("new cipher: %v", err)
	}

	aad := []byte("sliprail:credential:cred-1:ssh_private_key")
	plain := []byte("super-secret-material")

	ct, nonce, err := c.Seal(aad, plain)
	if err != nil {
		t.Fatalf("seal: %v", err)
	}
	if string(ct) == string(plain) {
		t.Fatalf("ciphertext matches plaintext")
	}

	opened, err := c.Open(aad, ct, nonce)
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	if string(opened) != string(plain) {
		t.Fatalf("opened plaintext mismatch")
	}

	// Wrong AAD must fail authentication.
	if _, err := c.Open([]byte("sliprail:credential:cred-2:ssh_private_key"), ct, nonce); err == nil {
		t.Fatalf("expected error with wrong AAD")
	}

	// Flipped bit in ciphertext must fail authentication.
	tampered := append([]byte(nil), ct...)
	tampered[0] ^= 0x01
	if _, err := c.Open(aad, tampered, nonce); err == nil {
		t.Fatalf("expected error with tampered ciphertext")
	}

	ZeroBytes(opened)
	for _, b := range opened {
		if b != 0 {
			t.Fatalf("expected zeroed byte slice")
		}
	}
}

func TestSSHKeyFingerprint(t *testing.T) {
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generate ed25519 key: %v", err)
	}

	block, err := ssh.MarshalPrivateKey(priv, "sliprail-test")
	if err != nil {
		t.Fatalf("marshal private key: %v", err)
	}
	pemBytes := pem.EncodeToMemory(block)

	fp, err := SSHKeyFingerprint(pemBytes, nil)
	if err != nil {
		t.Fatalf("fingerprint unencrypted key: %v", err)
	}
	if !strings.HasPrefix(fp, "SHA256:") {
		t.Fatalf("expected SHA256 fingerprint, got %s", fp)
	}

	passphrase := []byte("correct-horse-battery")
	encBlock, err := ssh.MarshalPrivateKeyWithPassphrase(priv, "sliprail-enc", passphrase)
	if err != nil {
		t.Fatalf("marshal encrypted private key: %v", err)
	}
	encPEM := pem.EncodeToMemory(encBlock)

	fpEnc, err := SSHKeyFingerprint(encPEM, passphrase)
	if err != nil {
		t.Fatalf("fingerprint encrypted key: %v", err)
	}
	if fpEnc != fp {
		t.Fatalf("expected matching fingerprints, got %s vs %s", fpEnc, fp)
	}

	if _, err := SSHKeyFingerprint([]byte("not-a-key"), nil); err == nil {
		t.Fatalf("expected error on invalid PEM")
	}

	// Verify ECDSA and RSA private keys also compute valid SHA256 fingerprints cleanly.
	ecKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate ecdsa: %v", err)
	}
	ecBlock, err := ssh.MarshalPrivateKey(ecKey, "ecdsa-test")
	if err != nil {
		t.Fatalf("marshal ecdsa: %v", err)
	}
	if ecFP, err := SSHKeyFingerprint(pem.EncodeToMemory(ecBlock), nil); err != nil || !strings.HasPrefix(ecFP, "SHA256:") {
		t.Fatalf("expected ECDSA SHA256 fingerprint, got fp=%q err=%v", ecFP, err)
	}

	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("generate rsa: %v", err)
	}
	rsaBlock, err := ssh.MarshalPrivateKey(rsaKey, "rsa-test")
	if err != nil {
		t.Fatalf("marshal rsa: %v", err)
	}
	if rsaFP, err := SSHKeyFingerprint(pem.EncodeToMemory(rsaBlock), nil); err != nil || !strings.HasPrefix(rsaFP, "SHA256:") {
		t.Fatalf("expected RSA SHA256 fingerprint, got fp=%q err=%v", rsaFP, err)
	}
}

func TestCipherKeyValidationNonceUniquenessAndTruncationRejection(t *testing.T) {
	for _, badLen := range []int{0, 16, 24, 31, 33, 64} {
		if _, err := NewCipher(make([]byte, badLen)); err == nil {
			t.Fatalf("expected NewCipher to reject %d-byte key", badLen)
		}
	}

	key1 := make([]byte, 32)
	key2 := make([]byte, 32)
	_, _ = rand.Read(key1)
	_, _ = rand.Read(key2)
	c1, _ := NewCipher(key1)
	c2, _ := NewCipher(key2)

	aad := []byte("sliprail:test:aad")
	plain := []byte("identical-secret-input")
	seenNonces := make(map[string]bool, 500)
	var sampleCT, sampleNonce []byte
	for i := 0; i < 500; i++ {
		ct, nonce, err := c1.Seal(aad, plain)
		if err != nil {
			t.Fatalf("seal %d: %v", i, err)
		}
		if seenNonces[string(nonce)] {
			t.Fatalf("nonce collision detected at iteration %d", i)
		}
		seenNonces[string(nonce)] = true
		sampleCT, sampleNonce = ct, nonce
	}

	// Wrong key, flipped nonce, truncated/oversized nonce, and truncated ciphertext must all fail.
	if _, err := c2.Open(aad, sampleCT, sampleNonce); err == nil {
		t.Fatalf("expected wrong master key to fail decryption")
	}
	badNonce := append([]byte(nil), sampleNonce...)
	badNonce[0] ^= 0x80
	if _, err := c1.Open(aad, sampleCT, badNonce); err == nil {
		t.Fatalf("expected flipped nonce bit to fail authentication")
	}
	if _, err := c1.Open(aad, sampleCT, sampleNonce[:len(sampleNonce)-1]); err == nil {
		t.Fatalf("expected short nonce to be rejected")
	}
	if _, err := c1.Open(aad, sampleCT, append(sampleNonce, 0x00)); err == nil {
		t.Fatalf("expected oversized nonce to be rejected")
	}
	if _, err := c1.Open(aad, sampleCT[:8], sampleNonce); err == nil {
		t.Fatalf("expected truncated ciphertext to fail authentication")
	}

	// Nil / zero-value cipher must fail closed without panicking.
	var nilCipher *Cipher
	if _, _, err := nilCipher.Seal(aad, plain); err == nil {
		t.Fatalf("expected nil cipher Seal to return error")
	}
	if _, err := nilCipher.Open(aad, sampleCT, sampleNonce); err == nil {
		t.Fatalf("expected nil cipher Open to return error")
	}
	var zeroCipher Cipher
	if _, err := zeroCipher.Open(aad, sampleCT, sampleNonce); err == nil {
		t.Fatalf("expected uninitialised cipher Open to return error")
	}
}

func TestWipeParsedPrivateKeyZeroesBackingMemory(t *testing.T) {
	// 1. Ed25519 private key (pointer and value).
	_, edPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generate ed25519: %v", err)
	}
	WipeParsedPrivateKey(&edPriv)
	for i, b := range edPriv {
		if b != 0 {
			t.Fatalf("ed25519 byte %d not zeroed after WipeParsedPrivateKey", i)
		}
	}

	// 2. ECDSA private key: verify underlying big.Int backing word array is zeroed in RAM.
	ecKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate ecdsa: %v", err)
	}
	ecBits := ecKey.D.Bits()
	if len(ecBits) == 0 {
		t.Fatalf("expected non-empty ECDSA scalar words")
	}
	WipeParsedPrivateKey(ecKey)
	for i, w := range ecBits {
		if w != 0 {
			t.Fatalf("ECDSA scalar backing word %d not zeroed in RAM (got %x)", i, w)
		}
	}

	// 3. RSA private key: verify D, Primes, and Precomputed backing word arrays are zeroed in RAM.
	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("generate rsa: %v", err)
	}
	rsaDBits := rsaKey.D.Bits()
	rsaP0Bits := rsaKey.Primes[0].Bits()
	rsaDpBits := rsaKey.Precomputed.Dp.Bits()
	WipeParsedPrivateKey(rsaKey)
	for i, w := range rsaDBits {
		if w != 0 {
			t.Fatalf("RSA D backing word %d not zeroed in RAM", i)
		}
	}
	for i, w := range rsaP0Bits {
		if w != 0 {
			t.Fatalf("RSA Prime[0] backing word %d not zeroed in RAM", i)
		}
	}
	for i, w := range rsaDpBits {
		if w != 0 {
			t.Fatalf("RSA Precomputed.Dp backing word %d not zeroed in RAM", i)
		}
	}

	// Nil safety check.
	WipeParsedPrivateKey(nil)
}
