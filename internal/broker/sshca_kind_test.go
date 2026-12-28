package broker_test

import (
	"context"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/jusso-dev/sliprail/internal/audit"
	"github.com/jusso-dev/sliprail/internal/broker"
	"github.com/jusso-dev/sliprail/internal/store"
	"github.com/jusso-dev/sliprail/internal/vault"
)

// Hosts in FIPS mode accept no Ed25519, so the signing key and the key of each session must both be ECDSA if someone chooses that.
func TestKindOfTheSigningKey(t *testing.T) {
	ctx := context.Background()
	st, err := store.Open(filepath.Join(t.TempDir(), "sliprail.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	cipher, err := vault.NewCipher(make([]byte, 32))
	if err != nil {
		t.Fatal(err)
	}
	b := broker.NewBroker(st, cipher, audit.NewLogger(st, nil))
	admin := broker.ActorContext{Email: "kim@acme.au", Role: "admin"}
	for _, step := range []struct {
		rotate     bool
		kind, want string
	}{
		{false, "", ssh.KeyAlgoED25519},
		{true, "ecdsa", ssh.KeyAlgoECDSA384},
		{true, "", ssh.KeyAlgoECDSA384}, // it stays what it was
		{true, "ed25519", ssh.KeyAlgoED25519},
	} {
		info, err := b.InitOrRotateSSHCA(ctx, admin, step.rotate, step.kind)
		if err != nil || info.Algorithm != step.want || !strings.HasPrefix(info.PublicKey, step.want+" ") {
			t.Fatalf("%+v: %+v, %v", step, info, err)
		}
		issued, err := b.IssueEphemeralUserCert(ctx, admin, "ops", "t", "web", "s", "g", time.Now().Add(time.Hour))
		if err != nil {
			t.Fatal(err)
		}
		cert := issued.Signer.PublicKey().(*ssh.Certificate)
		if cert.Key.Type() != step.want || cert.SignatureKey.Type() != step.want {
			t.Errorf("%+v: the session has a key of the kind %s, signed by %s", step, cert.Key.Type(), cert.SignatureKey.Type())
		}
		checker := ssh.CertChecker{IsUserAuthority: func(k ssh.PublicKey) bool { return ssh.FingerprintSHA256(k) == info.Fingerprint }}
		if err := checker.CheckCert("ops", cert); err != nil {
			t.Errorf("%+v: %v", step, err)
		}
		if _, err := issued.Signer.Sign(strings.NewReader(strings.Repeat("r", 200)), []byte("data")); err != nil {
			t.Errorf("%+v: %v", step, err)
		}
	}
	if _, err := b.InitOrRotateSSHCA(ctx, admin, true, "rsa"); err == nil {
		t.Error("an unknown kind was accepted")
	}
}
