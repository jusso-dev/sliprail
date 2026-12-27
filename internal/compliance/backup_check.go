package compliance

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"time"

	"github.com/jusso-dev/sliprail/internal/store"
)

// What "sliprail backup" writes to the audit log.
const (
	BackupFinished = "backup.finished"
	BackupFailed   = "backup.failed"
)

// backupMaxAge leaves room for a nightly backup that runs late.
const backupMaxAge = 48 * time.Hour

// backupCheck says when the last backup was. Without it, nobody notices a nightly backup that no longer runs until they need one.
func backupCheck(ctx context.Context, st *store.Store) PostureCheck {
	const id = "backup.recent"
	last := func(action string) (at time.Time, reason string, err error) {
		var text string
		err = st.DB().QueryRowContext(ctx, `SELECT timestamp, reason FROM audit_events WHERE action = ? ORDER BY seq DESC LIMIT 1`, action).Scan(&text, &reason)
		if errors.Is(err, sql.ErrNoRows) {
			return at, "", nil
		} else if err == nil {
			at, err = store.ParseTime(text)
		}
		return at, reason, err
	}
	finished, _, err := last(BackupFinished)
	failed, reason, failedErr := last(BackupFailed)
	if err = errors.Join(err, failedErr); err != nil {
		return PostureCheck{ID: id, Status: "fail", Summary: fmt.Sprintf("The time of the last backup could not be read: %v", err)}
	}
	age := store.NowUTC().Sub(finished)
	ago := "less than an hour ago"
	if hours := int(age.Hours()); hours >= 48 {
		ago = fmt.Sprintf("%d days ago", hours/24)
	} else if hours > 0 {
		ago = count(hours, "hour", "hours") + " ago"
	}
	switch {
	case failed.After(finished):
		return PostureCheck{ID: id, Status: "warn", Summary: fmt.Sprintf("The last backup failed: %s", reason),
			Recommendation: "Correct the problem, and run the backup again."}
	case finished.IsZero():
		return PostureCheck{ID: id, Status: "warn", Summary: "There is no backup yet, as far as Sliprail knows.",
			Recommendation: "Set up the nightly backup from the operations guide. Sliprail only knows about copies made with sliprail backup."}
	case age >= backupMaxAge:
		return PostureCheck{ID: id, Status: "warn", Summary: fmt.Sprintf("The last backup was %s.", ago),
			Recommendation: "Check why no other has finished since. With systemd, systemctl status sliprail-backup says why."}
	}
	return PostureCheck{ID: id, Status: "pass", Summary: fmt.Sprintf("The last backup was %s.", ago)}
}
