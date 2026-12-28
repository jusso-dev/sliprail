package broker_test

import (
	"context"
	"path/filepath"
	"testing"
	"time"

	"github.com/jusso-dev/sliprail/internal/audit"
	"github.com/jusso-dev/sliprail/internal/broker"
	"github.com/jusso-dev/sliprail/internal/store"
	"github.com/jusso-dev/sliprail/internal/vault"
)

// A stored password is not used if its use cannot be logged. The same must hold for a certificate, which signs in just
// as well. The test states what should happen, so a failure shows the fault.
func TestCertificateIsNotIssuedIfItCannotBeLogged(t *testing.T) {
	ctx := context.Background()
	st, err := store.Open(filepath.Join(t.TempDir(), "ca.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	cipher, err := vault.NewCipher(make([]byte, 32))
	if err != nil {
		t.Fatal(err)
	}
	b := broker.NewBroker(st, cipher, audit.NewLogger(st, nil))
	who := broker.ActorContext{Email: "alice@acme.au"}
	if _, err := b.InitOrRotateSSHCA(ctx, who, false, ""); err != nil {
		t.Fatal(err)
	}
	if _, err := st.DB().Exec(`CREATE TRIGGER audit_fails BEFORE INSERT ON audit_events BEGIN SELECT RAISE(ABORT, 'database or disk is full'); END`); err != nil {
		t.Fatal(err)
	}
	cert, err := b.IssueEphemeralUserCert(ctx, who, "root", "t", "dc-01", "ses", "grant", time.Now().Add(time.Hour))
	if err == nil {
		t.Errorf("a certificate for %s was issued, and nothing about it is in the log", cert.Principal)
	}
}
