package broker

import (
	"bytes"
	"context"
	"errors"
	"path/filepath"
	"strings"
	"testing"

	"github.com/jusso-dev/sliprail/internal/audit"
	"github.com/jusso-dev/sliprail/internal/store"
	"github.com/jusso-dev/sliprail/internal/vault"
)

func TestHostAllowed(t *testing.T) {
	for _, tc := range []struct {
		allowed, host string
		port          int
		want          bool
	}{
		{"", "anything.example", 22, true},
		{"db-01.example.com.au", "db-01.example.com.au", 22, true},
		{"db-01.example.com.au", "DB-01.Example.com.au.", 2222, true},
		{"db-01.example.com.au", "db-01.example.com.au.evil.example", 22, false},
		{"db-01.example.com.au", "xdb-01.example.com.au", 22, false},
		{"*.example.com.au", "a.b.example.com.au", 22, true},
		{"*.example.com.au", "example.com.au", 22, false},
		{"*.example.com.au", "evilexample.com.au", 22, false},
		{"web-01:22, web-02", "web-01", 22, true},
		{"web-01:22, web-02", "web-01", 2222, false},
		{"web-01:22, web-02", "web-02", 2222, true},
		{"10.0.0.5", "10.0.0.5", 22, true},
		{"10.0.0.5", "::ffff:10.0.0.5", 22, true},
		{"10.0.0.5", "10.0.0.50", 22, false},
		{"[fd00::1]:6443", "fd00:0:0::1", 6443, true},
		{"fd00::1", "[fd00::1]", 6443, true},
	} {
		allowed, err := normaliseAllowedHosts(tc.allowed)
		if err != nil {
			t.Errorf("%q: %v", tc.allowed, err)
		}
		if got := hostAllowed(allowed, tc.host, tc.port); got != tc.want {
			t.Errorf("%q to %s:%d: got %v, want %v", tc.allowed, tc.host, tc.port, got, tc.want)
		}
	}
	for _, bad := range []string{"*", "*.*", "a b/c", "web-01:0", "web-01:99999", "http://web-01", "we*b", "-", "10.0.0.0/8"} {
		if got, err := normaliseAllowedHosts(bad); err == nil {
			t.Errorf("%q was accepted as %q", bad, got)
		}
	}
}

func TestACredentialGoesOnlyToTheHostsItWasStoredFor(t *testing.T) {
	ctx := context.Background()
	st, err := store.Open(filepath.Join(t.TempDir(), "hosts.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	cipher, _ := vault.NewCipher(bytes.Repeat([]byte{7}, 32))
	ledger := audit.NewLogger(st, nil)
	br := NewBroker(st, cipher, ledger)
	actor := ActorContext{UserID: "u", Email: "carol@acme.au", Role: "admin"}
	cred, err := br.Create(ctx, actor, CreateInput{Name: "db", Provider: ProviderLocal, Kind: KindSSHPassword, Username: "ops", Password: "secret", AllowedHosts: "DB-01.acme.au"})
	if err != nil || cred.AllowedHosts != "db-01.acme.au" {
		t.Fatalf("create: %+v, %v", cred, err)
	}
	send := func(host string) error {
		t.Helper()
		p, _, err := br.Resolve(ctx, actor, cred.ID, Destination{TargetID: "t", TargetName: "db", Host: host, Port: 22}, "s", "g")
		if (err == nil) != (p != nil && string(p.Password) != "") {
			t.Fatalf("%s: a refusal and a password at once", host)
		}
		return err
	}
	if err := send("db-01.acme.au"); err != nil {
		t.Fatalf("the right host: %v", err)
	}
	if err := send("attacker.example"); !errors.Is(err, ErrHostNotAllowed) || !strings.Contains(err.Error(), "db-01.acme.au") {
		t.Fatalf("another host: %v", err)
	}
	if ev, _ := ledger.Query(ctx, audit.QueryFilter{Action: "credential.host_refused", Limit: 5}, true); len(ev) != 1 || ev[0].Details["host"] != "attacker.example" {
		t.Fatalf("the refusal was not logged: %+v", ev)
	}

	// Someone who can write to the database can change what is shown, but not what was sealed.
	if _, err := st.DB().Exec(`UPDATE credentials SET allowed_hosts = ''`); err != nil {
		t.Fatal(err)
	}
	if err := send("attacker.example"); !errors.Is(err, ErrHostNotAllowed) {
		t.Fatalf("a changed database widened the limit: %v", err)
	}
	wider := "*.acme.au"
	if _, err := br.Rotate(ctx, actor, cred.ID, RotateInput{AllowedHosts: &wider}); err == nil {
		t.Fatal("the limit was changed without the secret")
	}
	if got, err := br.Rotate(ctx, actor, cred.ID, RotateInput{Password: "secret2"}); err != nil || got.AllowedHosts != "db-01.acme.au" {
		t.Fatalf("a new password should keep the sealed limit: %+v, %v", got, err)
	}
	if _, err := br.Rotate(ctx, actor, cred.ID, RotateInput{Password: "secret2", AllowedHosts: &wider}); err != nil {
		t.Fatal(err)
	}
	if err := send("db-02.acme.au"); err != nil {
		t.Fatalf("after widening it with the secret: %v", err)
	}
	if err := send("attacker.example"); !errors.Is(err, ErrHostNotAllowed) {
		t.Fatalf("outside the wider limit: %v", err)
	}
	if list, err := br.List(ctx); err != nil || len(list) != 1 || list[0].AllowedHosts != "*.acme.au" {
		t.Fatalf("list: %+v, %v", list, err)
	}
	key, err := br.GenerateSSHKey(ctx, actor, GenerateSSHKeyInput{Name: "key", Username: "ops", AllowedHosts: "web-01:22"})
	if err != nil || key.Credential.AllowedHosts != "web-01:22" {
		t.Fatalf("generated key: %+v, %v", key.Credential, err)
	}
	if _, _, err := br.Resolve(ctx, actor, key.Credential.ID, Destination{Host: "web-01", Port: 2222}, "s", "g"); !errors.Is(err, ErrHostNotAllowed) {
		t.Fatalf("a generated key on another port: %v", err)
	}
}
