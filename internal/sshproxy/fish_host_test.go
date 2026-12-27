package sshproxy

import (
	"context"
	"database/sql"
	"strings"
	"testing"
	"time"

	"github.com/jusso-dev/sliprail/internal/pam"
)

func logOf(t *testing.T, svc *pam.Service, db *sql.DB) earlyLog {
	t.Helper()
	rows, err := svc.ListSessionCommands(context.Background(), "s")
	if err != nil {
		t.Fatal(err)
	}
	log := earlyLog{rows: rows}
	if err := db.QueryRow(`SELECT COALESCE(group_concat(details_json), '') FROM audit_events`).Scan(&log.siem); err != nil {
		t.Fatal(err)
	}
	return log
}

// fishHost is earlyHost with FISH: for keys whose Enter the terminal does not show by itself.
func fishHost(t *testing.T, steps ...string) earlyLog {
	t.Helper()
	db, svc, guard := guardWithDatabase(t)
	for _, step := range steps {
		if keys, ok := strings.CutPrefix(step, "KEYS:"); ok {
			for _, key := range keys {
				_, _ = guard.Input([]byte(string(key)), func(b []byte) error {
					guard.parser.ObserveOutput([]byte(strings.ReplaceAll(string(b), "\r", "\r\n")))
					return nil
				})
			}
		} else if keys, ok := strings.CutPrefix(step, "FISH:"); ok {
			for _, key := range keys {
				_, _ = guard.Input([]byte(string(key)), func(b []byte) error { guard.parser.ObserveOutput(b); return nil })
			}
			_, _ = guard.Input([]byte("\r"), func([]byte) error { return nil })
		} else if pause, ok := strings.CutPrefix(step, "WAIT:"); ok {
			d, _ := time.ParseDuration(pause)
			time.Sleep(d)
		} else {
			guard.ObserveOutput([]byte(step))
			time.Sleep(40 * time.Millisecond)
		}
	}
	guard.Finish()
	return logOf(t, svc, db)
}
