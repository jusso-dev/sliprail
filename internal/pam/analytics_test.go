package pam

import (
	"context"
	"path/filepath"
	"testing"
	"time"

	"github.com/jusso-dev/sliprail/internal/audit"
	"github.com/jusso-dev/sliprail/internal/store"
)

func TestAnalyticsBucketsBySydneyDay(t *testing.T) {
	ctx := context.Background()
	st, err := store.Open(filepath.Join(t.TempDir(), "analytics.db"))
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	defer st.Close()
	svc := NewService(st, audit.NewLogger(st, nil), false, make([]byte, 32))

	at := func(s string) time.Time {
		t.Helper()
		ts, err := time.ParseInLocation("2006-01-02 15:04", s, store.ReportZone)
		if err != nil {
			t.Fatalf("parse %s: %v", s, err)
		}
		return ts
	}
	if _, err := st.DB().Exec(`
		INSERT INTO users (id, email, display_name, role, auth_provider, created_at, updated_at) VALUES ('u', 'u@acme.au', 'U', 'operator', 'local', '', '');
		INSERT INTO targets (id, name, protocol, hostname, port, created_at, updated_at) VALUES ('t', 'syd-01', 'ssh', '10.0.0.1', 22, '', '');`); err != nil {
		t.Fatalf("seed: %v", err)
	}
	addRequest := func(id string, created time.Time) {
		t.Helper()
		if _, err := st.DB().Exec(`INSERT INTO access_requests (id, target_id, requester_id, requester_email, duration_minutes, reason, status, created_at)
			VALUES (?, 't', 'u', 'u@acme.au', 15, 'Patch', 'expired', ?)`, id, store.FormatTime(created)); err != nil {
			t.Fatalf("insert request %s: %v", id, err)
		}
	}
	daily := func(now time.Time, days int) map[string]int {
		t.Helper()
		svc.SetClock(func() time.Time { return now })
		got, err := svc.ComputeAnalytics(ctx, nil, days)
		if err != nil {
			t.Fatalf("compute analytics: %v", err)
		}
		if len(got.Daily) != days || got.Daily[days-1].Date != now.In(store.ReportZone).Format("2006-01-02") {
			t.Fatalf("expected %d days ending today, got %+v", days, got.Daily)
		}
		counts := map[string]int{}
		for _, d := range got.Daily {
			counts[d.Date] = d.Requests
		}
		return counts
	}

	addRequest("before-window", at("2026-12-19 23:59"))
	addRequest("window-start", at("2026-12-20 00:00"))
	addRequest("late-christmas", at("2026-12-25 23:59"))
	addRequest("boxing-day-morning", at("2026-12-26 08:00")) // still 25 December in UTC
	got := daily(at("2026-12-26 09:30"), 7)
	if got["2026-12-20"] != 1 || got["2026-12-25"] != 1 || got["2026-12-26"] != 1 {
		t.Fatalf("requests landed on the wrong day: %v", got)
	}

	// Daylight saving ends on Sunday 5 April 2026, so that day is 25 hours long.
	addRequest("dst-day", at("2026-04-05 23:30"))
	addRequest("after-dst", at("2026-04-06 00:30"))
	got = daily(at("2026-04-06 12:00"), 7)
	if got["2026-04-05"] != 1 || got["2026-04-06"] != 1 || len(got) != 7 {
		t.Fatalf("daylight saving change shifted a day: %v", got)
	}
}

func TestOldUnreviewedBreakGlassStaysAtTheTopOfALimitedList(t *testing.T) {
	ctx := context.Background()
	st, err := store.Open(filepath.Join(t.TempDir(), "limit.db"))
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	defer st.Close()
	svc := NewService(st, audit.NewLogger(st, nil), false, make([]byte, 32))
	if _, err := st.DB().Exec(`
		INSERT INTO users (id, email, display_name, role, auth_provider, created_at, updated_at) VALUES ('u', 'u@acme.au', 'U', 'operator', 'local', '', '');
		INSERT INTO targets (id, name, protocol, hostname, port, created_at, updated_at) VALUES ('t', 'syd-01', 'ssh', '10.0.0.1', 22, '', '');
		INSERT INTO access_requests (id, target_id, requester_id, requester_email, duration_minutes, reason, status, is_break_glass, created_at)
			VALUES ('old-emergency', 't', 'u', 'u@acme.au', 15, 'Outage', 'expired', 1, '2026-01-01T00:00:00.000Z');
		WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i + 1 FROM n WHERE i < 250)
		INSERT INTO access_requests (id, target_id, requester_id, requester_email, duration_minutes, reason, status, created_at)
			SELECT 'routine-' || i, 't', 'u', 'u@acme.au', 15, 'Patch', 'expired', '2026-06-01T00:00:00.000Z' FROM n;`); err != nil {
		t.Fatalf("seed: %v", err)
	}
	list, err := svc.ListRequests(ctx, nil, "")
	if err != nil || len(list) != 200 || list[0].ID != "old-emergency" {
		t.Fatalf("the outstanding review was hidden by newer requests (%d listed, first=%q, err=%v)", len(list), list[0].ID, err)
	}
	recent, err := svc.FindRequests(ctx, nil, RequestFilter{Since: time.Date(2026, 5, 1, 0, 0, 0, 0, time.UTC)})
	if err != nil || len(recent) != 250 {
		t.Fatalf("expected 250 requests since May, got %d (err=%v)", len(recent), err)
	}
}
