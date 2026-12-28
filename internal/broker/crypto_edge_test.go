package broker_test

import (
	"bytes"
	"context"
	"crypto/rand"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/jusso-dev/sliprail/internal/audit"
	"github.com/jusso-dev/sliprail/internal/broker"
	"github.com/jusso-dev/sliprail/internal/store"
	"github.com/jusso-dev/sliprail/internal/vault"
)

func TestLocalVaultAADSwapAttackAndMasterKeyRotationRollback(t *testing.T) {
	ctx := context.Background()
	st, err := store.Open(filepath.Join(t.TempDir(), "crypto-edge.db"))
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
	br := broker.NewBroker(st, oldCipher, auditLog)
	actor := broker.ActorContext{UserID: "u-admin", Email: "carol@acme.au", Role: "admin"}

	credA, err := br.Create(ctx, actor, broker.CreateInput{
		Name:     "cred-alpha",
		Provider: broker.ProviderLocal,
		Kind:     broker.KindSSHPassword,
		Username: "ops-a",
		Password: "SecretAlpha!2026",
	})
	if err != nil {
		t.Fatalf("create credA: %v", err)
	}
	credB, err := br.Create(ctx, actor, broker.CreateInput{
		Name:     "cred-beta",
		Provider: broker.ProviderLocal,
		Kind:     broker.KindSSHPassword,
		Username: "ops-b",
		Password: "SecretBeta!2026",
	})
	if err != nil {
		t.Fatalf("create credB: %v", err)
	}
	if _, err := br.InitOrRotateSSHCA(ctx, actor, false, ""); err != nil {
		t.Fatalf("init ssh ca: %v", err)
	}

	// Capture original credB ciphertext/nonce for later restoration.
	var origBCT, origBNonce, aCT, aNonce []byte
	if err := st.DB().QueryRowContext(ctx, `SELECT ciphertext, nonce FROM credentials WHERE id = ?`, credA.ID).Scan(&aCT, &aNonce); err != nil {
		t.Fatalf("read credA blob: %v", err)
	}
	if err := st.DB().QueryRowContext(ctx, `SELECT ciphertext, nonce FROM credentials WHERE id = ?`, credB.ID).Scan(&origBCT, &origBNonce); err != nil {
		t.Fatalf("read credB blob: %v", err)
	}

	// 1. Cross-row ciphertext swap attack: copying credA's ciphertext+nonce into credB MUST fail AAD authentication!
	if _, err := st.DB().ExecContext(ctx, `UPDATE credentials SET ciphertext = ?, nonce = ? WHERE id = ?`, aCT, aNonce, credB.ID); err != nil {
		t.Fatalf("inject swapped ciphertext: %v", err)
	}
	if _, _, err := br.Resolve(ctx, actor, credB.ID, broker.Destination{TargetID: "t-1", TargetName: "syd-01"}, "s-1", "g-1"); err == nil {
		t.Fatalf("AAD failed to defeat cross-row ciphertext swap attack!")
	}

	// 2. Master-key rotation while credB is corrupted MUST roll back atomically (leaving credA readable under oldKey)!
	if _, err := broker.RotateMasterKey(ctx, st, auditLog, oldKey, newKey); err == nil {
		t.Fatalf("expected RotateMasterKey to fail when a vaulted credential row is corrupted")
	}
	pA, _, err := br.Resolve(ctx, actor, credA.ID, broker.Destination{TargetID: "t-1", TargetName: "syd-01"}, "s-2", "g-2")
	if err != nil || string(pA.Password) != "SecretAlpha!2026" {
		t.Fatalf("expected credA intact under oldKey after rollback, got err=%v", err)
	}
	pA.Wipe()

	// 3. Restore credB -> atomic master-key rotation succeeds across credentials + SSH CA!
	if _, err := st.DB().ExecContext(ctx, `UPDATE credentials SET ciphertext = ?, nonce = ? WHERE id = ?`, origBCT, origBNonce, credB.ID); err != nil {
		t.Fatalf("restore credB blob: %v", err)
	}
	count, err := broker.RotateMasterKey(ctx, st, auditLog, oldKey, newKey)
	if err != nil || count < 2 {
		t.Fatalf("expected atomic master key rotation to succeed (>=2 records), got count=%d err=%v", count, err)
	}

	// Old cipher must no longer decrypt credA; new cipher decrypts both credA and credB cleanly!
	if _, _, err := br.Resolve(ctx, actor, credA.ID, broker.Destination{TargetID: "t-1", TargetName: "syd-01"}, "s-3", "g-3"); err == nil {
		t.Fatalf("expected old master key to fail decrypting rotated credential")
	}
	newCipher, _ := vault.NewCipher(newKey)
	brNew := broker.NewBroker(st, newCipher, auditLog)
	pNewA, _, err := brNew.Resolve(ctx, actor, credA.ID, broker.Destination{TargetID: "t-1", TargetName: "syd-01"}, "s-4", "g-4")
	if err != nil || string(pNewA.Password) != "SecretAlpha!2026" {
		t.Fatalf("expected credA readable under newKey, got err=%v", err)
	}
	pNewA.Wipe()
	pNewB, _, err := brNew.Resolve(ctx, actor, credB.ID, broker.Destination{TargetID: "t-1", TargetName: "syd-01"}, "s-5", "g-5")
	if err != nil || string(pNewB.Password) != "SecretBeta!2026" {
		t.Fatalf("expected credB readable under newKey, got err=%v", err)
	}
	pNewB.Wipe()
}

func TestEntraTokenSourceBlocksRedirectsAndSecretPayloadWipe(t *testing.T) {
	var attackerHits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/attacker" {
			attackerHits.Add(1)
			w.WriteHeader(http.StatusOK)
			return
		}
		http.Redirect(w, r, "/attacker", http.StatusTemporaryRedirect)
	}))
	defer srv.Close()

	ts := &broker.EntraClientCredentialsTokenSource{
		TenantID:      "au-tenant",
		ClientID:      "client-1",
		ClientSecret:  "super-secret-client-secret",
		TokenEndpoint: srv.URL + "/oauth2/v2.0/token",
		HTTPClient:    srv.Client(),
	}
	_, err := ts.AccessToken(context.Background())
	if err == nil || !strings.Contains(err.Error(), "redirects are blocked") {
		t.Fatalf("expected Entra token endpoint redirect to be blocked, got err=%v", err)
	}
	if attackerHits.Load() != 0 {
		t.Fatalf("redirect target received client_secret request (%d hit(s))!", attackerHits.Load())
	}

	// Verify SecretPayload.Wipe zeroes every secret byte slice cleanly.
	p := &broker.SecretPayload{
		Password:   []byte("pw-secret"),
		PrivateKey: []byte("-----BEGIN OPENSSH PRIVATE KEY-----"),
		Passphrase: []byte("pass-phrase"),
		Token:      []byte("bearer-tok"),
	}
	p.Wipe()
	for name, slice := range map[string][]byte{
		"Password":   p.Password,
		"PrivateKey": p.PrivateKey,
		"Passphrase": p.Passphrase,
		"Token":      p.Token,
	} {
		for _, b := range slice {
			if b != 0 {
				t.Fatalf("SecretPayload.Wipe did not zero %s", name)
			}
		}
	}
}

func TestSSHCAPrincipalValidationAndMaxTTLCap(t *testing.T) {
	ctx := context.Background()
	st, err := store.Open(filepath.Join(t.TempDir(), "sshca-sec.db"))
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	defer st.Close()

	key := bytes.Repeat([]byte{0x44}, 32)
	c, _ := vault.NewCipher(key)
	b := broker.NewBroker(st, c, audit.NewLogger(st, nil))
	actor := broker.ActorContext{UserID: "u-admin", Email: "carol@acme.au", Role: "admin", ClientIP: "127.0.0.1"}

	if _, err := b.InitOrRotateSSHCA(ctx, actor, false, ""); err != nil {
		t.Fatalf("init ssh ca: %v", err)
	}

	validUntil := time.Now().UTC().Add(15 * time.Minute)
	// 1. Unsafe principals (newlines, commas, whitespace, leading dash, >64 chars) must be refused.
	for _, badPrincipal := range []string{
		"",
		"root,opsadmin",
		"opsadmin\nroot",
		"-oProxyCommand=id",
		"ops admin",
		strings.Repeat("a", 65),
	} {
		if _, err := b.IssueEphemeralUserCert(ctx, actor, badPrincipal, "t1", "prod-01", "s1", "g1", validUntil); err == nil {
			t.Fatalf("expected invalid SSH principal %q to be rejected", badPrincipal)
		}
	}

	// 2. Excessively long lifetime (>24h ceiling) and expired timestamps must be refused.
	if _, err := b.IssueEphemeralUserCert(ctx, actor, "opsadmin", "t1", "prod-01", "s1", "g1", time.Now().UTC().Add(48*time.Hour)); err == nil {
		t.Fatalf("expected >24h certificate lifetime to be rejected")
	}
	if _, err := b.IssueEphemeralUserCert(ctx, actor, "opsadmin", "t1", "prod-01", "s1", "g1", time.Now().UTC().Add(-time.Minute)); err == nil {
		t.Fatalf("expected expired certificate lifetime to be rejected")
	}

	// 3. Valid short-lived principal succeeds with strict permit-pty-only extensions.
	issued, err := b.IssueEphemeralUserCert(ctx, actor, "ops_admin-01", "t1", "prod-01", "s1", "g1", validUntil)
	if err != nil {
		t.Fatalf("expected valid ephemeral cert to mint, got %v", err)
	}
	cert, ok := issued.Signer.PublicKey().(*ssh.Certificate)
	if !ok {
		t.Fatalf("expected *ssh.Certificate from issued signer, got %T", issued.Signer.PublicKey())
	}
	if _, hasPTY := cert.Permissions.Extensions["permit-pty"]; len(cert.Permissions.Extensions) != 1 || !hasPTY {
		t.Fatalf("expected strict permit-pty-only extensions, got %+v", cert.Permissions.Extensions)
	}
	issued.Wipe()
	if issued.Signer != nil {
		t.Fatalf("expected IssuedSSHCert.Wipe to detach signer")
	}

	// 4. Concurrent ephemeral cert issuance allocates strictly unique monotonic serials under -race.
	const workers = 10
	serials := make(chan uint64, workers)
	errs := make(chan error, workers)
	var wg sync.WaitGroup
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			ic, iErr := b.IssueEphemeralUserCert(ctx, actor, "opsadmin", "t1", "prod-01", "s-conc", "g-conc", validUntil)
			if iErr != nil {
				errs <- iErr
				return
			}
			serials <- ic.Serial
			ic.Wipe()
		}(i)
	}
	wg.Wait()
	close(serials)
	close(errs)
	for err := range errs {
		t.Fatalf("concurrent IssueEphemeralUserCert failed: %v", err)
	}
	seen := make(map[uint64]bool, workers)
	for s := range serials {
		if seen[s] {
			t.Fatalf("duplicate SSH User CA certificate serial allocated concurrently: %d", s)
		}
		seen[s] = true
	}
	if len(seen) != workers {
		t.Fatalf("expected %d unique serials, got %d", workers, len(seen))
	}

	// 5. Revocation reason / key_id length caps and control-char rejection prevent audit bloat/injection.
	if _, err := b.RevokeSSHCertSerial(ctx, actor, 1, "k1", strings.Repeat("x", 501)); err == nil {
		t.Fatalf("expected >500-char revocation reason to be rejected")
	}
	if _, err := b.RevokeSSHCertSerial(ctx, actor, 1, strings.Repeat("k", 257), "ok"); err == nil {
		t.Fatalf("expected >256-char revocation key_id to be rejected")
	}
	if _, err := b.RevokeSSHCertSerial(ctx, actor, 1, "key\ninjected", "ok"); err == nil {
		t.Fatalf("expected control characters in revocation key_id to be rejected")
	}

	// 6. ListIssuedSSHCerts must fail closed on cancelled context / DB failure rather than reporting Revoked=false.
	cancelledCtx, cancel := context.WithCancel(ctx)
	cancel()
	if _, err := b.ListIssuedSSHCerts(cancelledCtx, 10); err == nil {
		t.Fatalf("expected ListIssuedSSHCerts to fail closed on cancelled context")
	}
}

func TestConcurrentSSHCAInitIdempotentAndGenerateSSHKeyValidation(t *testing.T) {
	ctx := context.Background()
	st, err := store.Open(filepath.Join(t.TempDir(), "sshca-conc-init.db"))
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	defer st.Close()

	// Nil cipher must fail fast on GenerateSSHKey before key generation.
	bNoCipher := broker.NewBroker(st, nil, nil)
	actor := broker.ActorContext{UserID: "u-admin", Email: "carol@acme.au", Role: "admin"}
	if _, err := bNoCipher.GenerateSSHKey(ctx, actor, broker.GenerateSSHKeyInput{Name: "k", Username: "ops"}); err == nil {
		t.Fatalf("expected GenerateSSHKey with nil cipher to fail")
	}

	key := bytes.Repeat([]byte{0x66}, 32)
	c, _ := vault.NewCipher(key)
	b := broker.NewBroker(st, c, audit.NewLogger(st, nil))

	// Control chars in Name/Username and >500-rune Description must be rejected.
	if _, err := b.GenerateSSHKey(ctx, actor, broker.GenerateSSHKeyInput{Name: "bad\nname", Username: "ops"}); err == nil {
		t.Fatalf("expected control char in key name to be rejected")
	}
	if _, err := b.GenerateSSHKey(ctx, actor, broker.GenerateSSHKeyInput{Name: "good", Username: "ops\radmin"}); err == nil {
		t.Fatalf("expected control char in username to be rejected")
	}
	if _, err := b.GenerateSSHKey(ctx, actor, broker.GenerateSSHKeyInput{
		Name:        "good",
		Username:    "ops",
		Description: strings.Repeat("d", 501),
	}); err == nil {
		t.Fatalf("expected >500-char description to be rejected")
	}

	// Concurrent uninitialised InitOrRotateSSHCA(rotate=false) must be idempotent without UNIQUE failures.
	const workers = 8
	fps := make(chan string, workers)
	errs := make(chan error, workers)
	var wg sync.WaitGroup
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			info, initErr := b.InitOrRotateSSHCA(ctx, actor, false, "")
			if initErr != nil {
				errs <- initErr
				return
			}
			fps <- info.Fingerprint
		}()
	}
	wg.Wait()
	close(fps)
	close(errs)
	for err := range errs {
		t.Fatalf("concurrent idempotent InitOrRotateSSHCA failed: %v", err)
	}
	var firstFP string
	for fp := range fps {
		if fp == "" {
			t.Fatalf("empty CA fingerprint returned")
		}
		if firstFP == "" {
			firstFP = fp
		} else if fp != firstFP {
			t.Fatalf("concurrent idempotent InitOrRotateSSHCA returned inconsistent fingerprints: %q vs %q", firstFP, fp)
		}
	}
}

func TestGenerateSSHKeyCommentInjectionSanitisedAndProbeZeroLengthLeak(t *testing.T) {
	ctx := context.Background()
	st, err := store.Open(filepath.Join(t.TempDir(), "keygen-sec.db"))
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	defer st.Close()

	key := bytes.Repeat([]byte{0x55}, 32)
	c, _ := vault.NewCipher(key)
	b := broker.NewBroker(st, c, audit.NewLogger(st, nil))
	actor := broker.ActorContext{UserID: "u-admin", Email: "carol@acme.au", Role: "admin"}

	// 1. Comment containing newline injection must be flattened to a single authorized_keys line.
	gen, err := b.GenerateSSHKey(ctx, actor, broker.GenerateSSHKeyInput{
		Name:     "syd-safe-key",
		Username: "opsadmin",
		Comment:  "legit\nssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIMalicious injected@evil",
	})
	if err != nil {
		t.Fatalf("GenerateSSHKey: %v", err)
	}
	if strings.ContainsAny(gen.AuthorizedLine, "\r\n") {
		t.Fatalf("expected newlines stripped from AuthorizedLine, got %q", gen.AuthorizedLine)
	}
	if _, _, _, _, err := ssh.ParseAuthorizedKey([]byte(gen.AuthorizedLine)); err != nil {
		t.Fatalf("expected sanitised AuthorizedLine to remain a single valid OpenSSH key line: %v", err)
	}

	// 2. TestResolve on password credentials must not expose exact password byte length in summary.
	pwCred, err := b.Create(ctx, actor, broker.CreateInput{
		Name:     "pw-zero-leak",
		Provider: broker.ProviderLocal,
		Kind:     broker.KindSSHPassword,
		Username: "ops",
		Password: "UltraSecretPassword12345!",
	})
	if err != nil {
		t.Fatalf("create password cred: %v", err)
	}
	res, err := b.TestResolve(ctx, actor, pwCred.ID)
	if err != nil || !res.OK {
		t.Fatalf("TestResolve failed: err=%v res=%+v", err, res)
	}
	if strings.Contains(res.Summary, "25 bytes") || strings.Contains(res.Summary, "UltraSecret") {
		t.Fatalf("TestResolve summary leaked secret length or value: %q", res.Summary)
	}
}
