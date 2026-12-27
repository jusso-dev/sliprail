package pam_test

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"math/rand/v2"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/jusso-dev/sliprail/internal/audit"
	"github.com/jusso-dev/sliprail/internal/broker"
	"github.com/jusso-dev/sliprail/internal/pam"
	"github.com/jusso-dev/sliprail/internal/store"
)

func (e *recordingEnv) justEnded(id string) {
	e.Helper()
	if _, err := e.st.DB().Exec(`UPDATE pam_sessions SET ended_at = ? WHERE id = ?`, store.FormatTime(time.Now().UTC().Add(-time.Hour)), id); err != nil {
		e.Fatal(err)
	}
}

// The server gets SIGTERM while it encrypts what the last run left. The context of EncryptInterrupted ends then.
func TestStopDuringEncryptInterrupted(t *testing.T) {
	e := newRecordingEnv(t)
	bad, rounds, early, done := 0, 0, 0, 0
	usual := 5 * time.Millisecond // from the copy to the end of the encryption
	for deadline := time.Now().Add(6 * time.Second); time.Now().Before(deadline) && bad < 3; rounds++ {
		id := strings.ReplaceAll("s"+time.Now().Format("150405.000000000"), ".", "x")
		e.session(id, pam.SessionEnded)
		e.justEnded(id)
		ctx, cancel := context.WithCancel(context.Background())
		copied := make(chan time.Time, 1)
		wait, uncut := time.Duration(rand.Int64N(int64(usual)*3/2)), rounds%5 == 0
		go func() {
			for len(filesNamed(e.dir, id)) < 2 && ctx.Err() == nil {
				time.Sleep(20 * time.Microsecond)
			}
			at := time.Now()
			copied <- at
			if !uncut {
				time.Sleep(wait)
				cancel()
			}
		}()
		e.svc.EncryptInterrupted(ctx)
		if uncut {
			select {
			case at := <-copied:
				usual = (usual + time.Since(at)) / 2
			default:
			}
		}
		cancel()
		ses, err := e.svc.GetSession(context.Background(), id)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := os.Lstat(ses.RecordingPath); err == nil {
			if ses.RecordingKey == "" {
				early++
			} else {
				done++
			}
			continue
		}
		bad++
		// The next start.
		if _, err := e.svc.RecoverOrphanedSessions(context.Background()); err != nil {
			t.Fatal(err)
		}
		e.svc.EncryptInterrupted(context.Background())
		ses, _ = e.svc.GetSession(context.Background(), id)
		_, err = textOf(e.svc, ses)
		t.Errorf("round %d, after the next start: the database has %s with a key (%v), playback says %v; on the disk: %v", rounds, filepath.Base(ses.RecordingPath), ses.RecordingKey != "", err, base(filesNamed(e.dir, id)))
	}
	t.Logf("%d of %d rounds; %d stopped before the change, %d finished; usually %v", bad, rounds, early, done, usual)
}

func base(paths []string) (names []string) {
	for _, p := range paths {
		names = append(names, filepath.Base(p))
	}
	return names
}

// The plain file cannot be deleted, for example because it belongs to guacd and the folder has the sticky bit.
func TestPlainFileThatStaysIsReported(t *testing.T) {
	ctx, e := context.Background(), newRecordingEnv(t)
	original := e.session("s1", pam.SessionEnded).RecordingPath
	if out, err := exec.Command("chflags", "uchg", original).CombinedOutput(); err != nil {
		t.Skipf("needs macOS: %v %s", err, out)
	}
	defer exec.Command("chflags", "nouchg", original).Run()
	var got error
	if err := e.svc.EncryptEarlierRecordings(ctx, func(_ string, err error) { got = err }); err != nil {
		t.Fatal(err)
	}
	raw, _ := os.ReadFile(original)
	if got == nil && strings.Contains(string(raw), "payroll") {
		t.Errorf("encrypt-recordings reports success, but %s is still there in plain text", filepath.Base(original))
	}
	// Retention must not forget the plain file. It still deletes the others.
	e.session("s2", pam.SessionEnded)
	res, err := e.svc.PruneRecordings(ctx, 90, false, false, "")
	if err == nil || !strings.Contains(err.Error(), "session s1") || res.PrunedSessions != 1 {
		t.Errorf("retention says %d deleted, and %v, but the plain file is still there: %s", res.PrunedSessions, err, e.files())
	}
	// Once the file can be deleted, the next run does.
	_ = exec.Command("chflags", "nouchg", original).Run()
	if res, err := e.svc.PruneRecordings(ctx, 90, false, false, ""); err != nil || res.PrunedSessions != 1 || e.files() != "" {
		t.Errorf("the next run: %+v %v, on the disk: %s", res, err, e.files())
	}
}

// encrypt-recordings still runs in another window when the vault key is changed.
func TestKeyIsChangedDuringEncryptRecordings(t *testing.T) {
	ctx, e := context.Background(), newRecordingEnv(t)
	e.session("s1", pam.SessionEnded)
	e.session("s2", pam.SessionEnded)
	oldKey, newKey := make([]byte, 32), []byte(strings.Repeat("n", 32))
	first := true
	if err := e.svc.EncryptEarlierRecordings(ctx, func(id string, err error) {
		if err != nil {
			t.Logf("%s: %v", id, err)
		}
		if first {
			first = false
			if _, err := broker.RotateMasterKey(ctx, e.st, e.log, oldKey, newKey); err != nil {
				t.Fatal(err)
			}
		}
	}); err != nil {
		t.Fatal(err)
	}
	after := pam.NewService(e.st, e.log, false, newKey)
	after.SetRecordingsDir(e.dir)
	if err := broker.CheckVaultKey(ctx, e.st, newKey); err != nil {
		t.Logf("the server does not start: %v", err)
	}
	for _, id := range []string{"s1", "s2"} {
		ses, _ := after.GetSession(ctx, id)
		if text, err := textOf(after, ses); err != nil || text != recorded {
			t.Errorf("%s cannot be opened with the new vault key: %v; on the disk: %v", id, err, base(filesNamed(e.dir, id)))
		}
	}
}

// The server is started once with yesterday's database and yesterday's copy of the plain file, which was cut short because guacd
// was still writing it. Then the administrator goes back to today's database.
func TestOldDatabaseAndCutShortOriginal(t *testing.T) {
	ctx, e := context.Background(), newRecordingEnv(t)
	original := e.session("s1", pam.SessionEnded).RecordingPath
	yesterday := filepath.Join(t.TempDir(), "yesterday.db")
	if err := e.st.BackupTo(ctx, yesterday); err != nil {
		t.Fatal(err)
	}
	if err := e.svc.EncryptFinishedRecording(ctx, "s1"); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(original, []byte(recorded[:9]), 0o600); err != nil {
		t.Fatal(err)
	}
	st, err := store.Open(yesterday)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	old := pam.NewService(st, audit.NewLogger(st, nil), false, make([]byte, 32))
	old.SetRecordingsDir(e.dir)
	if _, err := old.RecoverOrphanedSessions(ctx); err != nil {
		t.Fatal(err)
	}
	ses, _ := e.svc.GetSession(ctx, "s1")
	if text, err := textOf(e.svc, ses); err != nil || text != recorded {
		t.Errorf("the only complete copy is gone: %v; on the disk: %s", err, e.files())
	}
}

// Another process prunes between the save of the key and the end of the encryption, or the server crashed there and prune runs
// before it starts again.
func TestPruneBeforeTheOriginalIsDeleted(t *testing.T) {
	ctx, e := context.Background(), newRecordingEnv(t)
	original := e.session("s1", pam.SessionEnded).RecordingPath
	if err := e.svc.EncryptFinishedRecording(ctx, "s1"); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(original, []byte(recorded), 0o600); err != nil { // the crash left it
		t.Fatal(err)
	}
	if _, err := e.svc.PruneRecordings(ctx, 90, false, false, ""); err != nil {
		t.Fatal(err)
	}
	if _, err := e.svc.RecoverOrphanedSessions(ctx); err != nil {
		t.Fatal(err)
	}
	if e.files() != "" {
		t.Errorf("deleted by retention, but still there in plain text: %s", e.files())
	}
}

// A folder that the server found the recordings in by chance has an older, shorter copy.
func TestMovedRecordingsPreferTheGoodOne(t *testing.T) {
	ctx, e := context.Background(), newRecordingEnv(t)
	path := e.session("s1", pam.SessionEnded).RecordingPath
	other := filepath.Join(t.TempDir(), "recordings")
	if err := os.MkdirAll(other, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(other, "s1.guac"), []byte(recorded[:9]), 0o600); err != nil {
		t.Fatal(err)
	}
	again := pam.NewService(e.st, e.log, false, make([]byte, 32))
	again.SetRecordingsDir(other)
	if _, err := again.RecoverOrphanedSessions(ctx); err != nil {
		t.Fatal(err)
	}
	ses, _ := again.GetSession(ctx, "s1")
	t.Logf("path before %s, now %s", path, ses.RecordingPath)
	if ses.RecordingPath != path {
		t.Errorf("the database forgot the good recording for one with another hash")
	}
}

// bigSession is a session with a recording of 1 MB, so that each step of the encryption takes a while.
func (e *recordingEnv) bigSession(id string) string {
	e.Helper()
	text := strings.Repeat(id+recorded, 1<<20/len(id+recorded))
	sum := sha256.Sum256([]byte(text))
	ses := e.session(id, pam.SessionEnded)
	if err := os.WriteFile(ses.RecordingPath, []byte(text), 0o600); err != nil {
		e.Fatal(err)
	}
	if _, err := e.st.DB().Exec(`UPDATE pam_sessions SET recording_sha256 = ? WHERE id = ?`, hex.EncodeToString(sum[:]), id); err != nil {
		e.Fatal(err)
	}
	return text
}

// The process is killed at any moment while it encrypts, again and again. In the end every recording is there, once, and encrypted.
func TestKilledAtAnyMoment(t *testing.T) {
	ctx := context.Background()
	if db := os.Getenv("SLIPRAIL_TEST_CHILD"); db != "" {
		st, err := store.Open(db)
		if err != nil {
			t.Fatal(err)
		}
		svc := pam.NewService(st, audit.NewLogger(st, nil), false, make([]byte, 32))
		svc.SetRecordingsDir(filepath.Join(filepath.Dir(db), "recordings"))
		if _, err := svc.RecoverOrphanedSessions(ctx); err != nil {
			t.Fatal(err)
		}
		fmt.Println("READY")
		_ = svc.EncryptEarlierRecordings(ctx, func(string, error) {})
		return
	}
	e := newRecordingEnv(t)
	want := map[string]string{}
	for i := range 60 {
		id := fmt.Sprintf("k%02d", i)
		want[id] = e.bigSession(id)
	}
	kills := 0
	for deadline := time.Now().Add(40 * time.Second); time.Now().Before(deadline); {
		cmd := exec.Command(os.Args[0], "-test.run", "TestKilledAtAnyMoment")
		cmd.Env = append(os.Environ(), "SLIPRAIL_TEST_CHILD="+filepath.Join(filepath.Dir(e.dir), "log.db"))
		out, _ := cmd.StdoutPipe()
		if err := cmd.Start(); err != nil {
			t.Fatal(err)
		}
		_, _ = out.Read(make([]byte, 6))
		time.Sleep(time.Duration(rand.IntN(250)) * time.Millisecond)
		_ = cmd.Process.Signal(syscall.SIGKILL)
		if cmd.Wait() == nil {
			break // it was done
		}
		kills++
	}
	if _, err := e.svc.RecoverOrphanedSessions(ctx); err != nil {
		t.Fatal(err)
	}
	if err := e.svc.EncryptEarlierRecordings(ctx, func(id string, err error) {
		if err != nil {
			t.Errorf("%s: %v", id, err)
		}
	}); err != nil {
		t.Fatal(err)
	}
	for id, text := range want {
		ses, err := e.svc.GetSession(ctx, id)
		if err != nil {
			t.Fatal(err)
		}
		if got, err := textOf(e.svc, ses); err != nil || got != text || ses.RecordingKey == "" || len(filesNamed(e.dir, id)) != 1 {
			t.Errorf("%s: %v, right %v, encrypted %v, files %v", id, err, got == text, ses.RecordingKey != "", base(filesNamed(e.dir, id)))
		}
	}
	t.Logf("killed %d times", kills)
}

// The disk is full, also for the database. The recording stays as it is.
func TestFullDisk(t *testing.T) {
	mount := os.Getenv("SLIPRAIL_TEST_SMALL") // docker run --tmpfs /small:size=12m
	if mount == "" {
		t.Skip("needs SLIPRAIL_TEST_SMALL")
	}
	ctx := context.Background()
	t.Setenv("TMPDIR", mount)
	e := newRecordingEnv(t)
	if !strings.HasPrefix(e.dir, mount) {
		t.Fatalf("INVALID: %s", e.dir)
	}
	text := e.bigSession("full")
	failed := 0
	for _, free := range []int{0, 4 << 10, 64 << 10, 500 << 10, 1000 << 10, 1030 << 10, 1060 << 10, 1200 << 10} {
		var fs syscall.Statfs_t
		if err := syscall.Statfs(mount, &fs); err != nil {
			t.Fatal(err)
		}
		filler := filepath.Join(mount, "filler")
		size := int(fs.Bavail)*int(fs.Bsize) - free
		for size > 0 && os.WriteFile(filler, make([]byte, size), 0o600) != nil {
			size -= 16 << 10
		}
		err := e.svc.EncryptFinishedRecording(ctx, "full")
		if e := os.Truncate(filler, 0); e != nil {
			t.Fatal(e)
		}
		ses, gerr := e.svc.GetSession(ctx, "full")
		if gerr != nil {
			t.Fatal(gerr)
		}
		if got, rerr := textOf(e.svc, ses); rerr != nil || got != text || len(filesNamed(e.dir, "full")) != 1 {
			t.Fatalf("%d bytes free: %v; playback %v, files %v", free, err, rerr, base(filesNamed(e.dir, "full")))
		}
		if err == nil {
			t.Logf("with %d bytes free it is encrypted, after %d refusals", free, failed)
			return
		}
		failed++
	}
	t.Logf("%d refusals, nothing lost", failed)
}
