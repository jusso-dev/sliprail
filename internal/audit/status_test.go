package audit

import (
	"context"
	"fmt"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/jusso-dev/sliprail/internal/store"
)

func newStatusLogger(t *testing.T, events int) (*Logger, *store.Store) {
	t.Helper()
	st, err := store.Open(filepath.Join(t.TempDir(), "status.db"))
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })
	l := NewLogger(st, nil)
	appendEvents(t, l, events)
	return l, st
}

func appendEvents(t *testing.T, l *Logger, n int) {
	t.Helper()
	for i := 0; i < n; i++ {
		if _, err := l.Record(context.Background(), Entry{Action: "session.command", Outcome: "success", Details: map[string]any{"i": i}}); err != nil {
			t.Fatalf("record event: %v", err)
		}
	}
}

func (l *Logger) mustStatus(t *testing.T) VerificationResult {
	t.Helper()
	res, err := l.Status(context.Background())
	if err != nil {
		t.Fatalf("status: %v", err)
	}
	return res
}

func TestStatusFollowsNewEventsWithoutAFullCheck(t *testing.T) {
	l, st := newStatusLogger(t, 5)
	if res := l.mustStatus(t); !res.Valid || res.TotalEvents != 5 {
		t.Fatalf("expected 5 valid events, got %+v", res)
	}
	appendEvents(t, l, 3)
	res := l.mustStatus(t)
	if !res.Valid || res.TotalEvents != 8 || res.LastSeq != 8 || res.FirstSeq != 1 {
		t.Fatalf("expected status to include new events, got %+v", res)
	}
	full, err := l.VerifyChain(context.Background())
	if err != nil || full.HeadHash != res.HeadHash || full.TotalEvents != res.TotalEvents {
		t.Fatalf("status disagrees with a full check: %+v vs %+v (err=%v)", res, full, err)
	}

	// Tampering with a new event is caught at once.
	appendEvents(t, l, 1)
	if _, err := st.DB().Exec(`UPDATE audit_events SET details_json = '{"i":99}' WHERE seq = 9`); err != nil {
		t.Fatal(err)
	}
	if res := l.mustStatus(t); res.Valid || res.BrokenAtSeq != 9 {
		t.Fatalf("expected tampering at 9, got %+v", res)
	}
	if res := l.mustStatus(t); res.Valid {
		t.Fatalf("a broken ledger must stay reported as broken, got %+v", res)
	}
}

func TestRunningServerNoticesATruncatedOrRewrittenLedger(t *testing.T) {
	t.Run("truncated", func(t *testing.T) {
		l, st := newStatusLogger(t, 6)
		l.mustStatus(t)
		if _, err := st.DB().Exec(`DELETE FROM audit_events WHERE seq > 4`); err != nil {
			t.Fatal(err)
		}
		if res := l.mustStatus(t); res.Valid || !strings.Contains(res.Error, "removed or rewritten") {
			t.Fatalf("expected truncation to be reported, got %+v", res)
		}
	})
	t.Run("rewritten", func(t *testing.T) {
		l, st := newStatusLogger(t, 6)
		l.mustStatus(t)
		if _, err := st.DB().Exec(`DELETE FROM audit_events`); err != nil {
			t.Fatal(err)
		}
		// Someone with database access builds a new, internally consistent chain of the same length.
		forger := NewLogger(st, nil)
		appendEvents(t, forger, 7)
		if res, err := forger.VerifyChain(context.Background()); err != nil || !res.Valid {
			t.Fatalf("the forged chain should be valid by itself, got %+v (err=%v)", res, err)
		}
		if res, err := l.VerifyChain(context.Background()); err != nil || res.Valid {
			t.Fatalf("expected the rewrite to be reported, got %+v (err=%v)", res, err)
		}
	})
}

func TestVerificationCoversEveryPage(t *testing.T) {
	l, st := newStatusLogger(t, verifyPageSize+5)
	if res, err := l.VerifyChain(context.Background()); err != nil || !res.Valid || res.TotalEvents != verifyPageSize+5 {
		t.Fatalf("expected all pages verified, got %+v (err=%v)", res, err)
	}
	for _, seq := range []int{verifyPageSize, verifyPageSize + 1} { // either side of the page boundary
		t.Run(fmt.Sprint(seq), func(t *testing.T) {
			if _, err := st.DB().Exec(`UPDATE audit_events SET reason = 'x' WHERE seq = ?`, seq); err != nil {
				t.Fatal(err)
			}
			if res, err := NewLogger(st, nil).VerifyChain(context.Background()); err != nil || res.Valid || res.BrokenAtSeq != int64(seq) {
				t.Fatalf("expected tampering at %d, got %+v (err=%v)", seq, res, err)
			}
			if _, err := st.DB().Exec(`UPDATE audit_events SET reason = '' WHERE seq = ?`, seq); err != nil {
				t.Fatal(err)
			}
		})
	}
	if _, err := st.DB().Exec(`INSERT INTO audit_events SELECT 0, 'zero', timestamp, action, outcome, severity, actor_id, actor_email, actor_role, target_id, target_name,
		session_id, grant_id, client_ip, reason, ticket_ref, details_json, prev_hash, 'zero', hmac_sig FROM audit_events WHERE seq = 1`); err != nil {
		t.Fatalf("insert event 0: %v", err)
	}
	if res, err := NewLogger(st, nil).VerifyChain(context.Background()); err != nil || res.Valid {
		t.Fatalf("an event before the first one must be reported, got %+v (err=%v)", res, err)
	}
}

func TestMonitorReportsACheckThatCannotFinish(t *testing.T) {
	l, st := newStatusLogger(t, 2)
	if _, err := st.DB().Exec(`ALTER TABLE audit_events RENAME TO moved`); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	var got string
	l.StartIntegrityMonitor(ctx, time.Hour, func(res VerificationResult) { got = res.Error })
	if !strings.Contains(got, "could not finish") {
		t.Fatalf("a failed check must be reported, got %q", got)
	}
}
