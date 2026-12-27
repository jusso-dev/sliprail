package auth

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"fmt"
	"strconv"
	"strings"

	"golang.org/x/crypto/argon2"

	"github.com/jusso-dev/sliprail/internal/vault"
)

const (
	argonMemory      uint32 = 64 * 1024 // 64 MiB
	argonIterations  uint32 = 3
	argonParallelism uint8  = 2
	argonSaltLen            = 16
	argonKeyLen      uint32 = 32
	maxPasswordBytes        = 1024
	maxArgonMemory   uint32 = 512 * 1024 // 512 MiB hard DoS cap
	maxArgonIter     uint32 = 20
	maxArgonPar      uint8  = 16
	// dummyArgon2Hash matches our Argon2id work factor so failed logins for unknown or federated
	// accounts consume identical CPU/memory time and do not expose an account-enumeration timing oracle.
	dummyArgon2Hash = "$argon2id$v=19$m=65536,t=3,p=2$AAAAAAAAAAAAAAAAAAAAAA$AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
)

// hashing limits how many passwords are checked at once. Each check takes 64 MiB, so a flood of sign-ins could
// otherwise use up the memory of the server.
var hashing = make(chan struct{}, 4)

// waitToHash waits for one of the places, unless the caller gives up first.
func waitToHash(ctx context.Context) (done func(), err error) {
	select {
	case hashing <- struct{}{}:
		return func() { <-hashing }, nil
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

// HashPassword hashes a plaintext password with salted Argon2id.
func HashPassword(password string) (string, error) {
	if len(password) < 6 {
		return "", errors.New("password must be at least 6 characters")
	}
	if len(password) > maxPasswordBytes {
		return "", fmt.Errorf("password must be %d bytes or fewer", maxPasswordBytes)
	}
	salt := make([]byte, argonSaltLen)
	if _, err := rand.Read(salt); err != nil {
		return "", fmt.Errorf("generate password salt: %w", err)
	}
	defer vault.ZeroBytes(salt)
	pwBytes := []byte(password)
	defer vault.ZeroBytes(pwBytes)
	done, err := waitToHash(context.Background())
	if err != nil {
		return "", err
	}
	defer done()
	hash := argon2.IDKey(pwBytes, salt, argonIterations, argonMemory, argonParallelism, argonKeyLen)
	defer vault.ZeroBytes(hash)
	b64Salt := base64.RawStdEncoding.EncodeToString(salt)
	b64Hash := base64.RawStdEncoding.EncodeToString(hash)
	return fmt.Sprintf("$argon2id$v=%d$m=%d,t=%d,p=%d$%s$%s",
		argon2.Version, argonMemory, argonIterations, argonParallelism, b64Salt, b64Hash), nil
}

// VerifyPassword checks a plaintext password against a stored Argon2id hash in constant time.
func VerifyPassword(password, encoded string) bool {
	done, err := waitToHash(context.Background())
	if err != nil {
		return false
	}
	defer done()
	return verifyPassword(password, encoded)
}

// verifyPassword is VerifyPassword for a caller that has one of the places already.
func verifyPassword(password, encoded string) bool {
	if len(password) == 0 || len(password) > maxPasswordBytes {
		return false
	}
	parts := strings.Split(encoded, "$")
	if len(parts) != 6 || parts[0] != "" || parts[1] != "argon2id" || parts[2] != fmt.Sprintf("v=%d", argon2.Version) {
		return false
	}

	var mem, iter uint32
	var par uint8
	var seenM, seenT, seenP bool
	for _, kv := range strings.Split(parts[3], ",") {
		pair := strings.SplitN(kv, "=", 2)
		if len(pair) != 2 {
			return false
		}
		v, err := strconv.ParseUint(pair[1], 10, 32)
		if err != nil {
			return false
		}
		switch pair[0] {
		case "m":
			if seenM {
				return false
			}
			seenM = true
			mem = uint32(v)
		case "t":
			if seenT {
				return false
			}
			seenT = true
			iter = uint32(v)
		case "p":
			if seenP || v > uint64(maxArgonPar) {
				return false
			}
			seenP = true
			par = uint8(v)
		default:
			return false
		}
	}
	if !seenM || !seenT || !seenP || mem == 0 || mem > maxArgonMemory || iter == 0 || iter > maxArgonIter || par == 0 || par > maxArgonPar {
		return false
	}

	salt, err := base64.RawStdEncoding.DecodeString(parts[4])
	if err != nil || len(salt) < 8 || len(salt) > 64 {
		return false
	}
	defer vault.ZeroBytes(salt)
	expectedHash, err := base64.RawStdEncoding.DecodeString(parts[5])
	if err != nil || len(expectedHash) < 16 || len(expectedHash) > 128 {
		return false
	}
	defer vault.ZeroBytes(expectedHash)
	pwBytes := []byte(password)
	defer vault.ZeroBytes(pwBytes)
	actualHash := argon2.IDKey(pwBytes, salt, iter, mem, par, uint32(len(expectedHash)))
	defer vault.ZeroBytes(actualHash)
	return subtle.ConstantTimeCompare(actualHash, expectedHash) == 1
}
