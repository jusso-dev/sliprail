package broker

import (
	"context"
	"crypto/rand"
	"path/filepath"
	"testing"

	"github.com/jusso-dev/sliprail/internal/audit"
	"github.com/jusso-dev/sliprail/internal/store"
	"github.com/jusso-dev/sliprail/internal/vault"
)

func TestRotateMasterKeyAtomicAndRollbackOnWrongKey(t *testing.T) {
	ctx := context.Background()
	st, err := store.Open(filepath.Join(t.TempDir(), "rotate.db"))
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	defer st.Close()

	oldKey := make([]byte, 32)
	newKey := make([]byte, 32)
	wrongKey := make([]byte, 32)
	_, _ = rand.Read(oldKey)
	_, _ = rand.Read(newKey)
	_, _ = rand.Read(wrongKey)

	oldCipher, _ := vault.NewCipher(oldKey)
	auditLog := audit.NewLogger(st, nil)
	brOld := NewBroker(st, oldCipher, auditLog)
	actor := ActorContext{UserID: "u-admin", Email: "carol@acme.demo", Role: "admin"}

	c1, err := brOld.Create(ctx, actor, CreateInput{
		Name:     "local-ssh-1",
		Provider: ProviderLocal,
		Kind:     KindSSHPassword,
		Username: "opsadmin",
		Password: "FirstVaultPassword!1",
	})
	if err != nil {
		t.Fatalf("create c1: %v", err)
	}
	c2, err := brOld.Create(ctx, actor, CreateInput{
		Name:       "local-key-2",
		Provider:   ProviderLocal,
		Kind:       KindSSHPrivateKey,
		Username:   "sre",
		PrivateKey: generateTestSSHKeyPEM(t),
	})
	if err != nil {
		t.Fatalf("create c2: %v", err)
	}
	// External Keyring credential must remain untouched.
	_, err = brOld.Create(ctx, actor, CreateInput{
		Name:        "keyring-ext",
		Provider:    ProviderKeyring,
		Kind:        KindSSHPrivateKey,
		ExternalRef: "https://kv-au.vault.azure.net/secrets/s1",
	})
	if err != nil {
		t.Fatalf("create external cred: %v", err)
	}

	// Wrong old key must fail and roll back without damaging existing ciphertexts!
	if _, err := RotateMasterKey(ctx, st, auditLog, wrongKey, newKey); err == nil {
		t.Fatalf("expected error rotating with wrong old key")
	}
	pCheck, _, err := brOld.Resolve(ctx, actor, c1.ID, Destination{TargetID: "t", TargetName: "host"}, "s", "g")
	if err != nil || string(pCheck.Password) != "FirstVaultPassword!1" {
		t.Fatalf("existing credential corrupted after failed rotation: err=%v", err)
	}
	pCheck.Wipe()

	// Valid rotation re-encrypts both local credentials atomically.
	count, err := RotateMasterKey(ctx, st, auditLog, oldKey, newKey)
	if err != nil || count != 2 {
		t.Fatalf("expected 2 re-encrypted credentials, got count=%d err=%v", count, err)
	}

	// Old cipher must no longer decrypt rotated rows.
	if _, _, err := brOld.Resolve(ctx, actor, c1.ID, Destination{TargetID: "t", TargetName: "host"}, "s", "g"); err == nil {
		t.Fatalf("expected old key to fail decrypting rotated credential")
	}

	// New cipher decrypts both credentials identically.
	newCipher, _ := vault.NewCipher(newKey)
	brNew := NewBroker(st, newCipher, auditLog)
	p1, _, err := brNew.Resolve(ctx, actor, c1.ID, Destination{TargetID: "t", TargetName: "host"}, "s", "g")
	if err != nil || string(p1.Password) != "FirstVaultPassword!1" {
		t.Fatalf("new key failed decrypting c1: err=%v", err)
	}
	p1.Wipe()
	p2, _, err := brNew.Resolve(ctx, actor, c2.ID, Destination{TargetID: "t", TargetName: "host"}, "s", "g")
	if err != nil || len(p2.PrivateKey) == 0 {
		t.Fatalf("new key failed decrypting c2: err=%v", err)
	}
	p2.Wipe()

	// Verify audit chain integrity including vault.master_key_rotated.
	ver, err := auditLog.VerifyChain(ctx)
	if err != nil || !ver.Valid {
		t.Fatalf("audit chain invalid after key rotation: %+v", ver)
	}
}

func TestRotateMasterKeyPreservesCredentialAndCARotationTimestamps(t *testing.T) {
	ctx := context.Background()
	st, err := store.Open(filepath.Join(t.TempDir(), "rotate-preserve-age.db"))
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	defer st.Close()

	oldKey := make([]byte, 32)
	newKey := make([]byte, 32)
	_, _ = rand.Read(oldKey)
	_, _ = rand.Read(newKey)

	oldCipher, _ := vault.NewCipher(oldKey)
	auditLog := audit.NewLogger(st, nil)
	brOld := NewBroker(st, oldCipher, auditLog)
	actor := ActorContext{UserID: "u-admin", Email: "carol@acme.au", Role: "admin"}

	cred, err := brOld.Create(ctx, actor, CreateInput{
		Name:     "aged-static-cred",
		Provider: ProviderLocal,
		Kind:     KindSSHPassword,
		Username: "opsadmin",
		Password: "AgedPassword!2025",
	})
	if err != nil {
		t.Fatalf("create cred: %v", err)
	}
	if _, err := brOld.InitOrRotateSSHCA(ctx, actor, false, ""); err != nil {
		t.Fatalf("init ssh ca: %v", err)
	}

	const oldCredRotatedAt = "2025-01-15T00:00:00Z"
	const oldCARotatedAt = "2025-02-20T00:00:00Z"
	if _, err := st.DB().ExecContext(ctx, `UPDATE credentials SET rotated_at = ? WHERE id = ?`, oldCredRotatedAt, cred.ID); err != nil {
		t.Fatalf("backdate cred rotated_at: %v", err)
	}
	if _, err := st.DB().ExecContext(ctx, `UPDATE ssh_ca_keys SET rotated_at = ? WHERE id = ?`, oldCARotatedAt, sshUserCAID); err != nil {
		t.Fatalf("backdate ca rotated_at: %v", err)
	}

	if _, err := RotateMasterKey(ctx, st, auditLog, oldKey, newKey); err != nil {
		t.Fatalf("RotateMasterKey: %v", err)
	}

	newCipher, _ := vault.NewCipher(newKey)
	brNew := NewBroker(st, newCipher, auditLog)
	meta, err := brNew.Get(ctx, cred.ID)
	if err != nil {
		t.Fatalf("get cred: %v", err)
	}
	if meta.RotatedAt != oldCredRotatedAt {
		t.Fatalf("RotateMasterKey overwrote credential rotated_at (would falsely reset credential staleness): got %q want %q", meta.RotatedAt, oldCredRotatedAt)
	}
	caInfo, err := brNew.GetSSHCAInfo(ctx)
	if err != nil {
		t.Fatalf("get ssh ca info: %v", err)
	}
	if caInfo.RotatedAt != oldCARotatedAt {
		t.Fatalf("RotateMasterKey overwrote SSH CA rotated_at: got %q want %q", caInfo.RotatedAt, oldCARotatedAt)
	}

	// Verify both ciphertexts actually decrypt cleanly under the new master key.
	rep, err := VerifyVaultDecryption(ctx, st, newKey)
	if err != nil || rep.LocalCredentialsChecked != 1 || !rep.SSHCAChecked {
		t.Fatalf("VerifyVaultDecryption failed after master key rotation: rep=%+v err=%v", rep, err)
	}
}
