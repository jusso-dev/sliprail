package audit_test

import (
	"context"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jusso-dev/sliprail/internal/audit"
	"github.com/jusso-dev/sliprail/internal/store"
)

func TestPeriodicAuditIntegrityMonitorDetectsTampering(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	st, err := store.Open(filepath.Join(t.TempDir(), "monitor.db"))
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	defer st.Close()

	logger := audit.NewLogger(st, nil)
	if _, err := logger.Record(ctx, audit.Entry{
		Action:     "auth.login",
		ActorEmail: "alice@acme.au",
	}); err != nil {
		t.Fatalf("record audit event: %v", err)
	}

	var failedCount atomic.Int32
	logger.StartIntegrityMonitor(ctx, 40*time.Millisecond, func(res audit.VerificationResult) {
		if !res.Valid {
			failedCount.Add(1)
		}
	})

	res, ts, ok := logger.LastVerification()
	if !ok || !res.Valid || ts.IsZero() {
		t.Fatalf("expected initial verification to succeed and populate LastVerification, got ok=%v res=%+v ts=%v", ok, res, ts)
	}
	if failedCount.Load() != 0 {
		t.Fatalf("expected zero failures on intact chain")
	}

	// Tamper with seq=1 directly in SQLite and verify background monitor detects it on the next tick.
	if _, err := st.DB().ExecContext(ctx, `UPDATE audit_events SET actor_email = 'tampered@evil.test' WHERE seq = 1`); err != nil {
		t.Fatalf("tamper audit row: %v", err)
	}

	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if failedCount.Load() >= 1 {
			last, _, hasLast := logger.LastVerification()
			if hasLast && !last.Valid && last.BrokenAtSeq == 1 {
				return
			}
		}
		time.Sleep(25 * time.Millisecond)
	}
	t.Fatalf("background audit integrity monitor failed to detect tampering within timeout (failedCount=%d)", failedCount.Load())
}
