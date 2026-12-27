package broker_test

import (
	"context"
	"database/sql"
	"path/filepath"
	"testing"

	"github.com/jusso-dev/sliprail/internal/audit"
	"github.com/jusso-dev/sliprail/internal/broker"
	"github.com/jusso-dev/sliprail/internal/store"
	"github.com/jusso-dev/sliprail/internal/vault"
)

// Another program, such as a backup or a Sliprail command, holds the database for longer than the server waits.
func TestSecretIsNotReleasedIfItCannotBeLogged(t *testing.T) {
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "rights.db")
	st, err := store.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	cipher, err := vault.NewCipher(make([]byte, 32))
	if err != nil {
		t.Fatal(err)
	}
	log := audit.NewLogger(st, nil)
	b := broker.NewBroker(st, cipher, log)
	cred, err := b.Create(ctx, broker.ActorContext{Email: "admin@acme.au"}, broker.CreateInput{
		Name: "dc-admin", Provider: broker.ProviderLocal, Kind: broker.KindSSHPassword, Username: "administrator", Password: "the-real-password"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := st.DB().Exec(`PRAGMA busy_timeout = 100`); err != nil { // 5 seconds in production
		t.Fatal(err)
	}

	other, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatal(err)
	}
	defer other.Close()
	other.SetMaxOpenConns(1)
	if _, err := other.Exec(`BEGIN IMMEDIATE`); err != nil {
		t.Fatal(err)
	}
	secret, _, resolveErr := b.Resolve(ctx, broker.ActorContext{Email: "op@acme.au"}, cred.ID, broker.Destination{TargetName: "dc-01", Host: "dc-01", Port: 22}, "ses-1", "grant-1")
	if _, err := other.Exec(`ROLLBACK`); err != nil {
		t.Fatal(err)
	}
	if resolveErr != nil {
		return // refused, as it should be
	}
	events, err := log.Query(ctx, audit.QueryFilter{Action: "credential.brokered", Limit: 5}, false)
	if err != nil {
		t.Fatal(err)
	}
	t.Errorf("the password was released (%v) and the log has %d events about it", string(secret.Password) == "the-real-password", len(events))
}
