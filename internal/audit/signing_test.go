package audit

import (
	"context"
	"errors"
	"strings"
	"testing"
)

func TestTurningOnSigningKeepsAnExistingLedgerValid(t *testing.T) {
	ctx := context.Background()
	unsigned, st := newStatusLogger(t, 3)
	key := []byte("0123456789abcdef0123456789abcdef")
	signed := NewLogger(st, key)
	if err := signed.PrepareSigning(ctx); err != nil {
		t.Fatalf("turn on signing: %v", err)
	}
	appendEvents(t, signed, 2)
	res, err := signed.VerifyChain(ctx)
	if err != nil || !res.Valid || res.TotalEvents != 6 || res.SignedFromSeq != 4 {
		t.Fatalf("expected a valid ledger signed from event 4, got %+v (err=%v)", res, err)
	}
	if err := signed.PrepareSigning(ctx); err != nil {
		t.Fatalf("a normal restart must change nothing: %v", err)
	}
	if res, _ := signed.VerifyChain(ctx); res.TotalEvents != 6 {
		t.Fatalf("a normal restart added events: %+v", res)
	}

	// The first signature also protects the events before it.
	if _, err := st.DB().Exec(`UPDATE audit_events SET reason = 'x' WHERE seq = 2`); err != nil {
		t.Fatal(err)
	}
	if res, _ := NewLogger(st, key).VerifyChain(ctx); res.Valid {
		t.Fatalf("tampering before signing began must be caught, got %+v", res)
	}
	if _, err := st.DB().Exec(`UPDATE audit_events SET reason = '' WHERE seq = 2`); err != nil {
		t.Fatal(err)
	}

	for name, l := range map[string]*Logger{"no key": unsigned, "wrong key": NewLogger(st, []byte("another-key-another-key-another!"))} {
		if err := l.PrepareSigning(ctx); !errors.Is(err, ErrSigningKeyMismatch) {
			t.Errorf("%s: a server that cannot sign this ledger must not start, got %v", name, err)
		}
		if err := l.CheckSigningKey(ctx); !errors.Is(err, ErrSigningKeyMismatch) {
			t.Errorf("%s: commands must refuse to write, got %v", name, err)
		}
	}
}

func TestSignaturesCannotBeStripped(t *testing.T) {
	ctx := context.Background()
	key := []byte("0123456789abcdef0123456789abcdef")
	_, st := newStatusLogger(t, 2)
	signed := NewLogger(st, key)
	if err := signed.PrepareSigning(ctx); err != nil {
		t.Fatal(err)
	}
	appendEvents(t, signed, 3)
	for name, stmt := range map[string]string{
		"one signature removed after signing began": `UPDATE audit_events SET hmac_sig = '' WHERE seq = 5`,
		"every signature removed":                   `UPDATE audit_events SET hmac_sig = ''`,
	} {
		if _, err := st.DB().Exec(stmt); err != nil {
			t.Fatal(err)
		}
		res, err := NewLogger(st, key).VerifyChain(ctx)
		if err != nil || res.Valid || !strings.Contains(strings.ToLower(res.Error), "sign") {
			t.Errorf("%s: expected a signature failure, got %+v (err=%v)", name, res, err)
		}
	}
}
