package audit

import (
	"bytes"
	"context"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jusso-dev/sliprail/internal/store"
)

func TestAuditChainAndTamperDetection(t *testing.T) {
	ctx := context.Background()
	hmacKey := []byte("0123456789abcdef0123456789abcdef")

	st, err := store.Open(filepath.Join(t.TempDir(), "audit.db"))
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	defer st.Close()

	logger := NewLogger(st, hmacKey)

	ev1, err := logger.Record(ctx, Entry{
		Action:     "auth.login",
		Outcome:    "success",
		ActorID:    "usr-1",
		ActorEmail: "alice@acme.demo",
		ActorRole:  "operator",
		ClientIP:   "10.0.0.5",
		Details:    map[string]any{"method": "oidc", "tenant": "au-tenant"},
	})
	if err != nil {
		t.Fatalf("record ev1: %v", err)
	}
	if ev1.Seq != 1 || ev1.PrevHash != GenesisPrevHash {
		t.Fatalf("unexpected ev1 chain metadata: seq=%d prev=%s", ev1.Seq, ev1.PrevHash)
	}

	ev2, err := logger.Record(ctx, Entry{
		Action:     "access.requested",
		Outcome:    "success",
		ActorID:    "usr-1",
		ActorEmail: "alice@acme.demo",
		ActorRole:  "operator",
		TargetID:   "tgt-1",
		TargetName: "prod-bastion-syd",
		GrantID:    "grt-1",
		Reason:     "Patch kernel CVE",
		TicketRef:  "CHG-2026-0192",
	})
	if err != nil {
		t.Fatalf("record ev2: %v", err)
	}
	if ev2.Seq != 2 || ev2.PrevHash != ev1.EventHash {
		t.Fatalf("ev2 prev hash did not chain from ev1")
	}

	ev3, err := logger.Record(ctx, Entry{
		Action:     "session.killed",
		Outcome:    "success",
		ActorID:    "usr-2",
		ActorEmail: "bob@acme.demo",
		ActorRole:  "approver",
		TargetID:   "tgt-1",
		TargetName: "prod-bastion-syd",
		SessionID:  "ses-1",
		Reason:     "Unexpected command | escalation=true",
	})
	if err != nil {
		t.Fatalf("record ev3: %v", err)
	}
	if ev3.Severity != "high" {
		t.Fatalf("expected high severity for session.killed, got %s", ev3.Severity)
	}

	// Verify intact chain.
	res, err := logger.VerifyChain(ctx)
	if err != nil {
		t.Fatalf("verify chain: %v", err)
	}
	if !res.Valid || res.TotalEvents != 3 || res.HeadHash != ev3.EventHash || !res.HMACChecked {
		t.Fatalf("expected valid 3-event chain, got %+v", res)
	}

	// Export JSONL and verify offline.
	events, err := logger.Query(ctx, QueryFilter{Limit: 100}, true)
	if err != nil {
		t.Fatalf("query events: %v", err)
	}
	var jsonBuf bytes.Buffer
	if err := ExportJSONL(&jsonBuf, events); err != nil {
		t.Fatalf("export jsonl: %v", err)
	}
	offlineRes, err := VerifyJSONL(bytes.NewReader(jsonBuf.Bytes()), hmacKey)
	if err != nil {
		t.Fatalf("verify jsonl: %v", err)
	}
	if !offlineRes.Valid || offlineRes.TotalEvents != 3 || offlineRes.HeadHash != ev3.EventHash {
		t.Fatalf("expected valid offline jsonl verification, got %+v", offlineRes)
	}

	// Export CEF and check escaping.
	var cefBuf bytes.Buffer
	if err := ExportCEF(&cefBuf, events); err != nil {
		t.Fatalf("export cef: %v", err)
	}
	cefText := cefBuf.String()
	if !strings.Contains(cefText, "CEF:0|Sliprail|Sliprail|") {
		t.Fatalf("expected CEF header, got: %s", cefText)
	}
	if !strings.Contains(cefText, `reason=Unexpected command | escalation\=true`) {
		t.Fatalf("expected escaped '=' in CEF extension, got: %s", cefText)
	}

	// Tamper with ev2 reason in SQLite directly and ensure verification detects it.
	if _, err := st.DB().Exec(`UPDATE audit_events SET reason = 'Forged reason' WHERE seq = 2`); err != nil {
		t.Fatalf("tamper db: %v", err)
	}
	tamperedRes, err := logger.VerifyChain(ctx)
	if err != nil {
		t.Fatalf("verify tampered chain: %v", err)
	}
	if tamperedRes.Valid || tamperedRes.BrokenAtSeq != 2 {
		t.Fatalf("expected tamper detected at seq 2, got %+v", tamperedRes)
	}

	// Restore ev2 and delete ev1 to test sequence gap detection.
	if _, err := st.DB().Exec(`UPDATE audit_events SET reason = 'Patch kernel CVE' WHERE seq = 2`); err != nil {
		t.Fatalf("restore ev2: %v", err)
	}
	if _, err := st.DB().Exec(`DELETE FROM audit_events WHERE seq = 1`); err != nil {
		t.Fatalf("delete ev1: %v", err)
	}
	gapRes, err := logger.VerifyChain(ctx)
	if err != nil {
		t.Fatalf("verify gap chain: %v", err)
	}
	if gapRes.Valid || gapRes.BrokenAtSeq != 2 {
		t.Fatalf("expected sequence gap detected at seq 2, got %+v", gapRes)
	}
}

func TestLoggerListenerCanReenterWithoutDeadlock(t *testing.T) {
	ctx := context.Background()
	st, err := store.Open(filepath.Join(t.TempDir(), "reenter.db"))
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	defer st.Close()

	logger := NewLogger(st, []byte("0123456789abcdef0123456789abcdef"))

	var triggered atomic.Bool
	var followUpErr atomic.Value
	logger.AddListener(func(ev Event) {
		// Re-entrant reads and writes inside a listener must not deadlock logger.mu.
		_ = logger.SinkHealth()
		_ = logger.IsSinkDegraded()
		if ev.Action == "auth.login" && triggered.CompareAndSwap(false, true) {
			if _, rErr := logger.Record(ctx, Entry{
				Action:     "audit.listener_followup",
				Outcome:    "success",
				ActorEmail: ev.ActorEmail,
				Details:    map[string]any{"parent_seq": ev.Seq},
			}); rErr != nil {
				followUpErr.Store(rErr)
			}
		}
	})

	done := make(chan error, 1)
	go func() {
		_, rErr := logger.Record(ctx, Entry{
			Action:     "auth.login",
			Outcome:    "success",
			ActorEmail: "alice@acme.au",
		})
		done <- rErr
	}()

	select {
	case rErr := <-done:
		if rErr != nil {
			t.Fatalf("record with re-entrant listener failed: %v", rErr)
		}
	case <-time.After(3 * time.Second):
		t.Fatalf("re-entrant audit listener deadlocked Logger.Record")
	}

	if v := followUpErr.Load(); v != nil {
		t.Fatalf("listener follow-up Record failed: %v", v)
	}

	ver, err := logger.VerifyChain(ctx)
	if err != nil {
		t.Fatalf("verify chain: %v", err)
	}
	if !ver.Valid || ver.TotalEvents != 2 {
		t.Fatalf("expected intact 2-event chain after re-entrant listener, got %+v", ver)
	}
}

func TestStreamingVerificationAndCheckpointAtomicHead(t *testing.T) {
	ctx := context.Background()
	hmacKey := []byte("fedcba9876543210fedcba9876543210")

	st, err := store.Open(filepath.Join(t.TempDir(), "streaming.db"))
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	defer st.Close()

	logger := NewLogger(st, hmacKey)
	var midEv, lastEv Event
	for i := 1; i <= 50; i++ {
		ev, rErr := logger.Record(ctx, Entry{
			Action:     "access.requested",
			Outcome:    "success",
			ActorEmail: "ops@acme.au",
			TargetName: "syd-db-01",
			Details:    map[string]any{"iteration": i},
		})
		if rErr != nil {
			t.Fatalf("record event %d: %v", i, rErr)
		}
		if i == 25 {
			midEv = ev
		}
		lastEv = ev
	}

	cp, err := logger.GenerateCheckpoint(ctx, "Acme IT", "Australia (Sydney)")
	if err != nil {
		t.Fatalf("generate checkpoint: %v", err)
	}
	if cp.LastSeq != 50 || cp.LastEventID != lastEv.EventID || cp.LastEventTimestamp != lastEv.Timestamp || cp.HeadHash != lastEv.EventHash {
		t.Fatalf("checkpoint metadata mismatch: %+v", cp)
	}

	// Append one more event after checkpointing and verify streaming DB + JSONL checkpoint checks both succeed.
	if _, err := logger.Record(ctx, Entry{Action: "session.ended", Outcome: "success", ActorEmail: "ops@acme.au"}); err != nil {
		t.Fatalf("record post-checkpoint event: %v", err)
	}
	dbVer, err := logger.VerifyCheckpointAgainstDB(ctx, cp)
	if err != nil || !dbVer.Valid || !dbVer.AnchorMatched || dbVer.LedgerLastSeq != 51 {
		t.Fatalf("streaming DB checkpoint verification failed: err=%v res=%+v", err, dbVer)
	}

	events, err := logger.Query(ctx, QueryFilter{Limit: 100}, true)
	if err != nil {
		t.Fatalf("query events: %v", err)
	}
	var jsonl bytes.Buffer
	if err := ExportJSONL(&jsonl, events); err != nil {
		t.Fatalf("export jsonl: %v", err)
	}
	jsonlVer, err := VerifyCheckpointAgainstJSONL(cp, bytes.NewReader(jsonl.Bytes()), hmacKey)
	if err != nil || !jsonlVer.Valid || !jsonlVer.AnchorMatched || jsonlVer.LedgerLastSeq != 51 {
		t.Fatalf("streaming JSONL checkpoint verification failed: err=%v res=%+v", err, jsonlVer)
	}

	// Verify subset JSONL streaming checks non-adjacent and adjacent events cleanly.
	var subset bytes.Buffer
	if err := ExportJSONL(&subset, []Event{events[0], midEv, events[25], lastEv}); err != nil {
		t.Fatalf("export subset jsonl: %v", err)
	}
	subVer, err := VerifyEventSubsetJSONL(bytes.NewReader(subset.Bytes()), hmacKey)
	if err != nil || !subVer.Valid || subVer.TotalEvents != 4 || subVer.FirstSeq != 1 || subVer.LastSeq != 50 {
		t.Fatalf("streaming subset JSONL verification failed: err=%v res=%+v", err, subVer)
	}

	// Tamper seq 25 in DB and ensure streaming VerifyCheckpointAgainstDB catches it cleanly.
	if _, err := st.DB().Exec(`UPDATE audit_events SET target_name = 'tampered-host' WHERE seq = 25`); err != nil {
		t.Fatalf("tamper seq 25: %v", err)
	}
	badVer, err := logger.VerifyCheckpointAgainstDB(ctx, cp)
	if err != nil {
		t.Fatalf("verify tampered DB checkpoint returned unexpected error: %v", err)
	}
	if badVer.Valid || badVer.LedgerChainValid || badVer.ChainVerification.BrokenAtSeq != 25 {
		t.Fatalf("expected streaming DB checkpoint check to fail at seq 25, got %+v", badVer)
	}
}
