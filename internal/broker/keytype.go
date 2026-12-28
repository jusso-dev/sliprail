package broker

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"fmt"

	"golang.org/x/crypto/ssh"
)

// The kinds of SSH keys that Sliprail can sign certificates with. Hosts in FIPS mode do not accept Ed25519, only ECDSA and RSA.
const (
	KeyEd25519 = "ed25519"
	KeyECDSA   = "ecdsa"
)

// keyKind returns the kind of a public key as authorized_keys has it.
func keyKind(algorithm string) string {
	switch algorithm {
	case ssh.KeyAlgoECDSA256, ssh.KeyAlgoECDSA384, ssh.KeyAlgoECDSA521:
		return KeyECDSA
	}
	return KeyEd25519
}

func newSSHKey(kind string) (crypto.Signer, error) {
	switch kind {
	case KeyEd25519:
		_, key, err := ed25519.GenerateKey(rand.Reader)
		return key, err
	case KeyECDSA:
		return ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	}
	return nil, fmt.Errorf("key_type must be %s or %s", KeyEd25519, KeyECDSA)
}
