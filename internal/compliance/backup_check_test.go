package compliance

import (
	"context"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/jusso-dev/sliprail/internal/audit"
	"github.com/jusso-dev/sliprail/internal/store"
)

func TestBackupCheck(t *testing.T) {
	finished := func(ago time.Duration) audit.Entry {
		return audit.Entry{Action: BackupFinished, ActorEmail: "cli:backup", Timestamp: store.NowUTC().Add(-ago)}
	}
	failed := func(ago time.Duration) audit.Entry {
		return audit.Entry{Action: BackupFailed, Outcome: "failed", ActorEmail: "cli:backup", Reason: "the disk is full", Timestamp: store.NowUTC().Add(-ago)}
	}
	for name, c := range map[string]struct {
		events       []audit.Entry
		status, says string
	}{
		"none":                     {nil, "warn", "There is no backup yet"},
		"a moment ago":             {[]audit.Entry{finished(time.Minute)}, "pass", "less than an hour ago"},
		"last night":               {[]audit.Entry{finished(40 * time.Hour), finished(16*time.Hour + time.Minute)}, "pass", "was 16 hours ago"},
		"it no longer runs":        {[]audit.Entry{finished(9*24*time.Hour + time.Hour)}, "warn", "was 9 days ago"},
		"the last one failed":      {[]audit.Entry{finished(26 * time.Hour), failed(2 * time.Hour)}, "warn", "failed: the disk is full"},
		"it failed, and then went": {[]audit.Entry{failed(3 * time.Hour), finished(time.Hour + time.Minute)}, "pass", "was 1 hour ago"},
		"only failures":            {[]audit.Entry{failed(time.Hour)}, "warn", "failed: the disk is full"},
		// The clock was a year ahead for a while.
		"made with a wrong clock":           {[]audit.Entry{finished(-365 * 24 * time.Hour)}, "warn", "clock was ahead"},
		"a wrong clock, and then it failed": {[]audit.Entry{finished(-365 * 24 * time.Hour), failed(time.Hour)}, "warn", "failed: the disk is full"},
		"failed with a wrong clock":         {[]audit.Entry{failed(-365 * 24 * time.Hour), finished(time.Hour + time.Minute)}, "pass", "was 1 hour ago"},
	} {
		t.Run(name, func(t *testing.T) {
			st, err := store.Open(filepath.Join(t.TempDir(), "x.db"))
			if err != nil {
				t.Fatal(err)
			}
			defer st.Close()
			ledger := audit.NewLogger(st, nil)
			for _, entry := range c.events {
				if _, err := ledger.Record(context.Background(), entry); err != nil {
					t.Fatal(err)
				}
			}
			got := backupCheck(context.Background(), st)
			if got.Status != c.status || !strings.Contains(got.Summary, c.says) || (got.Recommendation == "") != (c.status == "pass") {
				t.Errorf("got %+v, want %s with %q", got, c.status, c.says)
			}
		})
	}
}
