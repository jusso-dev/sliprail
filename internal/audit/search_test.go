package audit_test

import (
	"context"
	"encoding/json"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/jusso-dev/sliprail/internal/audit"
	"github.com/jusso-dev/sliprail/internal/store"
)

func TestAuditLedgerForensicFreeTextSearchAndTimeRange(t *testing.T) {
	ctx := context.Background()
	st, err := store.Open(filepath.Join(t.TempDir(), "search.db"))
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	defer st.Close()

	logger := audit.NewLogger(st, nil)
	base := time.Now().UTC().Add(-2 * time.Hour)

	_, _ = logger.Record(ctx, audit.Entry{
		Timestamp:  base,
		Action:     "access.requested",
		ActorEmail: "alice@acme.au",
		TargetName: "syd-prod-bastion-01",
		ClientIP:   "203.0.113.45",
		TicketRef:  "CHG-2026-4411",
		Reason:     "Kernel patch rollout",
		Details:    map[string]any{"change_window": "sydney_after_hours"},
	})
	_, _ = logger.Record(ctx, audit.Entry{
		Timestamp:  base.Add(90 * time.Minute),
		Action:     "access.break_glass_invoked",
		Severity:   "critical",
		ActorEmail: "bob@acme.au",
		TargetName: "mel-core-dc-01",
		ClientIP:   "198.51.100.7",
		TicketRef:  "INC-2026-9090",
		Reason:     "Emergency Active Directory replication outage",
	})

	// Match by incident ticket reference.
	byTicket, err := logger.Query(ctx, audit.QueryFilter{Search: "INC-2026-9090"}, false)
	if err != nil || len(byTicket) != 1 || byTicket[0].TargetName != "mel-core-dc-01" {
		t.Fatalf("expected 1 match for ticket INC-2026-9090, got %+v (err=%v)", byTicket, err)
	}

	// Match by source client IP.
	byIP, err := logger.Query(ctx, audit.QueryFilter{Search: "203.0.113.45"}, false)
	if err != nil || len(byIP) != 1 || byIP[0].TicketRef != "CHG-2026-4411" {
		t.Fatalf("expected 1 match for IP 203.0.113.45, got %+v (err=%v)", byIP, err)
	}

	// Match inside JSON details with literal underscore escaping.
	byUnderscore, err := logger.Query(ctx, audit.QueryFilter{Search: "sydney_after_hours"}, false)
	if err != nil || len(byUnderscore) != 1 {
		t.Fatalf("expected 1 match for literal underscore detail, got %d (err=%v)", len(byUnderscore), err)
	}
	// Literal underscore must NOT act as wildcard matching "sydneyXafterXhours".
	noWildcard, err := logger.Query(ctx, audit.QueryFilter{Search: "sydney_not_matching"}, false)
	if err != nil || len(noWildcard) != 0 {
		t.Fatalf("expected 0 matches for non-matching literal underscore pattern, got %d", len(noWildcard))
	}

	// Combine Search with Since time filter.
	recentOnly, err := logger.Query(ctx, audit.QueryFilter{Since: base.Add(60 * time.Minute)}, false)
	if err != nil || len(recentOnly) != 1 || recentOnly[0].TicketRef != "INC-2026-9090" {
		t.Fatalf("expected 1 event after cutoff, got %+v (err=%v)", recentOnly, err)
	}

	// Verify Action and Actor filters escape SQL LIKE wildcards (% and _).
	_, _ = logger.Record(ctx, audit.Entry{
		Timestamp:  base.Add(100 * time.Minute),
		Action:     "access.break_glass_reviewed",
		ActorEmail: "ops_admin@acme.au",
	})
	if res, err := logger.Query(ctx, audit.QueryFilter{Action: "_"}, false); err != nil || len(res) != 0 {
		t.Fatalf("expected 0 events when Action is literal '_', got %d (err=%v)", len(res), err)
	}
	if res, err := logger.Query(ctx, audit.QueryFilter{Action: "%"}, false); err != nil || len(res) != 0 {
		t.Fatalf("expected 0 events when Action is literal '%%', got %d (err=%v)", len(res), err)
	}
	if res, err := logger.Query(ctx, audit.QueryFilter{Actor: "ops_admin"}, false); err != nil || len(res) != 1 || res[0].ActorEmail != "ops_admin@acme.au" {
		t.Fatalf("expected literal underscore match for ops_admin, got %+v (err=%v)", res, err)
	}
	if res, err := logger.Query(ctx, audit.QueryFilter{Actor: "a_ice"}, false); err != nil || len(res) != 0 {
		t.Fatalf("expected '_' in Actor filter not to wildcard-match 'alice', got %d (err=%v)", len(res), err)
	}
	if res, err := logger.Query(ctx, audit.QueryFilter{Actor: "%"}, false); err != nil || len(res) != 0 {
		t.Fatalf("expected '%%' in Actor filter not to wildcard-match all actors, got %d (err=%v)", len(res), err)
	}
}

func TestVerifyEventSubsetJSONLRejectsZeroSeqAndBadGenesis(t *testing.T) {
	// 1. Sequence 0 must be rejected even with a self-consistent EventHash.
	evZero := audit.Event{
		Seq:        0,
		EventID:    "ev-zero",
		Timestamp:  "2026-12-25T10:00:00Z",
		Action:     "access.requested",
		Outcome:    "success",
		Severity:   "info",
		ActorEmail: "alice@acme.au",
		PrevHash:   audit.GenesisPrevHash,
	}
	h0, err := audit.ComputeHash(evZero)
	if err != nil {
		t.Fatalf("compute hash: %v", err)
	}
	evZero.EventHash = h0
	rawZero, _ := json.Marshal(audit.ToSentinelRecord(evZero))
	verZero, err := audit.VerifyEventSubsetJSONL(strings.NewReader(string(rawZero)+"\n"), nil)
	if err != nil {
		t.Fatalf("unexpected parse error: %v", err)
	}
	if verZero.Valid {
		t.Fatalf("expected VerifyEventSubsetJSONL to reject seq=0")
	}

	// 2. Sequence 1 with non-genesis PrevHash must be rejected even with matching EventHash.
	evBadGen := audit.Event{
		Seq:        1,
		EventID:    "ev-bad-gen",
		Timestamp:  "2026-12-25T10:00:00Z",
		Action:     "access.requested",
		Outcome:    "success",
		Severity:   "info",
		ActorEmail: "alice@acme.au",
		PrevHash:   "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
	}
	h1, err := audit.ComputeHash(evBadGen)
	if err != nil {
		t.Fatalf("compute hash: %v", err)
	}
	evBadGen.EventHash = h1
	rawBadGen, _ := json.Marshal(audit.ToSentinelRecord(evBadGen))
	verBadGen, err := audit.VerifyEventSubsetJSONL(strings.NewReader(string(rawBadGen)+"\n"), nil)
	if err != nil {
		t.Fatalf("unexpected parse error: %v", err)
	}
	if verBadGen.Valid {
		t.Fatalf("expected VerifyEventSubsetJSONL to reject seq=1 with non-genesis prev_hash")
	}
}
