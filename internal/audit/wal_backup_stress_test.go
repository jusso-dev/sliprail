package audit_test

import (
	"context"
	"crypto/rand"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jusso-dev/sliprail/internal/audit"
	"github.com/jusso-dev/sliprail/internal/store"
)

// TestConcurrentWALAuditAppendsWithLiveHotBackupsAndReadOnlyStats proves that Sliprail's
// SQLite WAL configuration handles concurrent HMAC-signed audit writers, online VACUUM INTO
// hot backups, and external read-only diagnostic readers simultaneously without SQLITE_BUSY,
// race conditions, hash-chain breaks, or corrupt backup snapshots.
func TestConcurrentWALAuditAppendsWithLiveHotBackupsAndReadOnlyStats(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	dbPath := filepath.Join(dir, "wal-stress.db")

	st, err := store.Open(dbPath)
	if err != nil {
		t.Fatalf("open live store: %v", err)
	}
	defer st.Close()

	hmacKey := make([]byte, 32)
	_, _ = rand.Read(hmacKey)
	logger := audit.NewLogger(st, hmacKey)

	const (
		writerCount     = 8
		eventsPerWriter = 20
		totalExpected   = writerCount * eventsPerWriter
		backupSnapshots = 4
		roStatsSamples  = 6
	)

	var (
		wg          sync.WaitGroup
		writeErrors atomic.Int32
		backupPaths = make([]string, backupSnapshots)
		backupErrs  = make([]error, backupSnapshots)
		roErrs      = make([]error, roStatsSamples)
		doneWriting = make(chan struct{})
	)

	// 1. Hammer the tamper-evident hash chain with 8 concurrent HMAC writers (160 total events).
	for w := 0; w < writerCount; w++ {
		wg.Add(1)
		go func(workerID int) {
			defer wg.Done()
			for i := 0; i < eventsPerWriter; i++ {
				if _, rErr := logger.Record(ctx, audit.Entry{
					Action:     "session.command_executed",
					Outcome:    "success",
					ActorEmail: fmt.Sprintf("worker-%d@acme.au", workerID),
					ActorRole:  "operator",
					TargetName: fmt.Sprintf("syd-node-%02d", workerID),
					Details: map[string]any{
						"worker": workerID,
						"iter":   i,
					},
				}); rErr != nil {
					writeErrors.Add(1)
					t.Errorf("worker %d iter %d audit record failed: %v", workerID, i, rErr)
				}
			}
		}(w)
	}

	// 2. Simultaneously take online VACUUM INTO hot backups while WAL writes are active.
	var bgWG sync.WaitGroup
	bgWG.Add(1)
	go func() {
		defer bgWG.Done()
		for i := 0; i < backupSnapshots; i++ {
			dst := filepath.Join(dir, fmt.Sprintf("hot-backup-%d.db", i))
			backupPaths[i] = dst
			backupErrs[i] = st.BackupTo(ctx, dst)
			select {
			case <-doneWriting:
			case <-time.After(15 * time.Millisecond):
			}
		}
	}()

	// 3. Simultaneously run external read-only diagnostic readers (`OpenReadOnly` + `Stats`).
	bgWG.Add(1)
	go func() {
		defer bgWG.Done()
		for i := 0; i < roStatsSamples; i++ {
			ro, oErr := store.OpenReadOnly(dbPath)
			if oErr != nil {
				roErrs[i] = oErr
				continue
			}
			stats, sErr := ro.Stats(ctx, dbPath)
			_ = ro.Close()
			if sErr != nil {
				roErrs[i] = sErr
			} else if !stats.IntegrityOK {
				roErrs[i] = fmt.Errorf("read-only quick_check returned false on sample %d", i)
			}
			select {
			case <-doneWriting:
			case <-time.After(10 * time.Millisecond):
			}
		}
	}()

	wg.Wait()
	close(doneWriting)
	bgWG.Wait()

	if writeErrors.Load() != 0 {
		t.Fatalf("encountered %d concurrent audit write errors", writeErrors.Load())
	}

	// 4. Verify live database hash chain is 100% intact across all 160 events.
	liveRes, err := logger.VerifyChain(ctx)
	if err != nil || !liveRes.Valid || liveRes.TotalEvents != totalExpected || !liveRes.HMACChecked {
		t.Fatalf("expected valid %d-event HMAC live chain, got err=%v res=%+v", totalExpected, err, liveRes)
	}

	// 5. Verify every online hot backup snapshot has 0600 permissions, passes PRAGMA integrity_check,
	//    and holds a cryptographically unbroken prefix of the HMAC-signed audit chain!
	for i, bPath := range backupPaths {
		if backupErrs[i] != nil {
			t.Fatalf("concurrent hot backup %d failed: %v", i, backupErrs[i])
		}
		info, sErr := os.Stat(bPath)
		if sErr != nil {
			t.Fatalf("stat hot backup %d: %v", i, sErr)
		}
		if info.Mode().Perm() != 0o600 {
			t.Fatalf("expected backup %s mode 0600, got %04o", bPath, info.Mode().Perm())
		}
		snap, oErr := store.OpenSnapshotReadOnly(bPath)
		if oErr != nil {
			t.Fatalf("open backup snapshot %d: %v", i, oErr)
		}
		var integrity string
		if qErr := snap.DB().QueryRowContext(ctx, `PRAGMA integrity_check`).Scan(&integrity); qErr != nil || integrity != "ok" {
			_ = snap.Close()
			t.Fatalf("backup snapshot %d integrity_check failed: %q err=%v", i, integrity, qErr)
		}
		snapVer, vErr := audit.NewLogger(snap, hmacKey).VerifyChain(ctx)
		_ = snap.Close()
		if vErr != nil || !snapVer.Valid || !snapVer.HMACChecked {
			t.Fatalf("backup snapshot %d audit chain invalid: err=%v res=%+v", i, vErr, snapVer)
		}
	}

	// 6. Verify all concurrent read-only diagnostic readers succeeded cleanly.
	for i, rErr := range roErrs {
		if rErr != nil {
			t.Fatalf("concurrent read-only stats sample %d failed: %v", i, rErr)
		}
	}

	// 7. Verify BackupTo refuses to overwrite an existing backup file.
	if err := st.BackupTo(ctx, backupPaths[0]); err == nil {
		t.Fatalf("expected BackupTo to refuse overwriting existing file %s", backupPaths[0])
	}
}
