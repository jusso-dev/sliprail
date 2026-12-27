package broker

import (
	"bytes"
	"context"
	"errors"
	"path/filepath"
	"testing"

	"github.com/jusso-dev/sliprail/internal/audit"
	"github.com/jusso-dev/sliprail/internal/store"
	"github.com/jusso-dev/sliprail/internal/vault"
)

func TestCheckVaultKeyFindsAWrongKeyBeforeAnyoneConnects(t *testing.T) {
	ctx := context.Background()
	st, err := store.Open(filepath.Join(t.TempDir(), "key.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	right, wrong := bytes.Repeat([]byte{1}, 32), bytes.Repeat([]byte{2}, 32)
	if err := CheckVaultKey(ctx, st, wrong); err != nil {
		t.Fatalf("a new database has nothing to open: %v", err)
	}
	cipher, err := vault.NewCipher(right)
	if err != nil {
		t.Fatal(err)
	}
	br := NewBroker(st, cipher, audit.NewLogger(st, nil))
	for _, name := range []string{"one", "two"} {
		if _, err := br.Create(ctx, ActorContext{UserID: "u", Email: "carol@acme.au", Role: "admin"},
			CreateInput{Name: name, Provider: ProviderLocal, Kind: KindSSHPassword, Username: "ops", Password: "secret"}); err != nil {
			t.Fatal(err)
		}
	}
	if err := CheckVaultKey(ctx, st, right); err != nil {
		t.Fatalf("the right key: %v", err)
	}
	if err := CheckVaultKey(ctx, st, wrong); !errors.Is(err, ErrVaultKeyMismatch) {
		t.Fatalf("the wrong key: %v", err)
	}
	if _, err := st.DB().Exec(`UPDATE credentials SET ciphertext = x'00' WHERE name = 'one'`); err != nil {
		t.Fatal(err)
	}
	if err := CheckVaultKey(ctx, st, right); err != nil {
		t.Fatalf("one damaged credential must not stop the server: %v", err)
	}
}
