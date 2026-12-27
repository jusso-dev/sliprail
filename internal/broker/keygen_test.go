package broker_test

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"

	"github.com/jusso-dev/sliprail/internal/audit"
	"github.com/jusso-dev/sliprail/internal/broker"
	"github.com/jusso-dev/sliprail/internal/store"
	"github.com/jusso-dev/sliprail/internal/vault"
)

func TestGenerateSSHKeyZeroExposureAndRotationCompatibility(t *testing.T) {
	ctx := context.Background()
	st, err := store.Open(filepath.Join(t.TempDir(), "keygen.db"))
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	defer st.Close()

	key1 := make([]byte, 32)
	key2 := make([]byte, 32)
	_, _ = rand.Read(key1)
	_, _ = rand.Read(key2)

	cipher1, err := vault.NewCipher(key1)
	if err != nil {
		t.Fatalf("new cipher: %v", err)
	}
	auditLog := audit.NewLogger(st, nil)
	b := broker.NewBroker(st, cipher1, auditLog)

	actor := broker.ActorContext{
		UserID:   "admin-1",
		Email:    "carol.admin@acme.demo",
		Role:     "admin",
		ClientIP: "127.0.0.1",
	}

	gen, err := b.GenerateSSHKey(ctx, actor, broker.GenerateSSHKeyInput{
		Name:        "syd-managed-ed25519",
		Username:    "opsadmin",
		Description: "Server-side generated keypair",
	})
	if err != nil {
		t.Fatalf("GenerateSSHKey: %v", err)
	}

	// Ensure serialised response never contains private key material.
	rawResp, _ := json.Marshal(gen)
	if strings.Contains(string(rawResp), "PRIVATE KEY") {
		t.Fatalf("GenerateSSHKey response leaked private key material!")
	}
	if gen.Algorithm != "ssh-ed25519" {
		t.Fatalf("expected ssh-ed25519, got %q", gen.Algorithm)
	}
	if !strings.HasPrefix(gen.AuthorizedLine, "ssh-ed25519 ") || !strings.HasSuffix(gen.AuthorizedLine, " sliprail:syd-managed-ed25519") {
		t.Fatalf("unexpected authorized_line: %q", gen.AuthorizedLine)
	}

	pubKey, _, _, _, err := ssh.ParseAuthorizedKey([]byte(gen.AuthorizedLine))
	if err != nil {
		t.Fatalf("parse authorized_line: %v", err)
	}
	if ssh.FingerprintSHA256(pubKey) != gen.Credential.Fingerprint {
		t.Fatalf("fingerprint mismatch: %s vs %s", ssh.FingerprintSHA256(pubKey), gen.Credential.Fingerprint)
	}

	// Resolve server-side and verify private key parses and derives the exact same public key.
	payload, meta, err := b.Resolve(ctx, actor, gen.Credential.ID, broker.Destination{TargetID: "t-1", TargetName: "syd-01"}, "s-1", "g-1")
	if err != nil {
		t.Fatalf("Resolve generated key: %v", err)
	}
	defer payload.Wipe()
	if meta.Username != "opsadmin" || payload.Username != "opsadmin" {
		t.Fatalf("unexpected username: meta=%q payload=%q", meta.Username, payload.Username)
	}
	signer, err := ssh.ParsePrivateKey(payload.PrivateKey)
	if err != nil {
		t.Fatalf("parse resolved private key: %v", err)
	}
	if ssh.FingerprintSHA256(signer.PublicKey()) != gen.Credential.Fingerprint {
		t.Fatalf("resolved private key does not match returned public key fingerprint")
	}

	// Verify master key rotation seamlessly re-encrypts the generated key.
	rotatedCount, err := broker.RotateMasterKey(ctx, st, auditLog, key1, key2)
	if err != nil {
		t.Fatalf("RotateMasterKey: %v", err)
	}
	if rotatedCount != 1 {
		t.Fatalf("expected 1 rotated credential, got %d", rotatedCount)
	}

	cipher2, _ := vault.NewCipher(key2)
	b2 := broker.NewBroker(st, cipher2, auditLog)
	payload2, _, err := b2.Resolve(ctx, actor, gen.Credential.ID, broker.Destination{TargetID: "t-1", TargetName: "syd-01"}, "s-2", "g-2")
	if err != nil {
		t.Fatalf("Resolve after key rotation: %v", err)
	}
	defer payload2.Wipe()
	signer2, err := ssh.ParsePrivateKey(payload2.PrivateKey)
	if err != nil || ssh.FingerprintSHA256(signer2.PublicKey()) != gen.Credential.Fingerprint {
		t.Fatalf("post-rotation private key verification failed: %v", err)
	}

	// Duplicate name must fail cleanly.
	if _, err := b2.GenerateSSHKey(ctx, actor, broker.GenerateSSHKeyInput{
		Name:     "syd-managed-ed25519",
		Username: "opsadmin",
	}); err == nil {
		t.Fatalf("expected error on duplicate credential name")
	}

	// Audit chain must remain intact.
	res, err := auditLog.VerifyChain(ctx)
	if err != nil || !res.Valid {
		t.Fatalf("audit chain invalid: err=%v res=%+v", err, res)
	}
}
