package pam_test

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jusso-dev/sliprail/internal/audit"
	"github.com/jusso-dev/sliprail/internal/auth"
	"github.com/jusso-dev/sliprail/internal/config"
	"github.com/jusso-dev/sliprail/internal/pam"
	"github.com/jusso-dev/sliprail/internal/recfile"
	"github.com/jusso-dev/sliprail/internal/store"
)

const recorded = "4.sync,1.0;7.payroll;"

type recordingEnv struct {
	*testing.T
	st     *store.Store
	log    *audit.Logger
	svc    *pam.Service
	dir    string
	person *auth.User
	target pam.Target
	grant  pam.AccessRequest
}

func newRecordingEnv(t *testing.T) *recordingEnv {
	t.Helper()
	ctx, dir := context.Background(), t.TempDir()
	st, err := store.Open(filepath.Join(dir, "log.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	e := &recordingEnv{T: t, st: st, log: audit.NewLogger(st, nil), dir: filepath.Join(dir, "recordings")}
	if err := os.Mkdir(e.dir, 0o700); err != nil {
		t.Fatal(err)
	}
	accounts := auth.NewService(st, &config.Config{AuthMode: config.AuthModeLocal, DemoMode: true, SessionTTL: time.Hour}, e.log)
	if err := accounts.SeedDemoUsers(ctx); err != nil {
		t.Fatal(err)
	}
	all, err := accounts.ListUsers(ctx)
	if err != nil {
		t.Fatal(err)
	}
	for i := range all {
		if all[i].Role == auth.RoleAdmin {
			e.person = &all[i]
		}
	}
	e.svc = pam.NewService(st, e.log, false, make([]byte, 32))
	e.svc.SetRecordingsDir(e.dir)
	no := false
	if e.target, err = e.svc.CreateTarget(ctx, e.person, "", pam.TargetInput{Name: "syd-win-01", Protocol: pam.ProtocolRDP, Environment: pam.EnvDevelopment, Hostname: "10.0.0.1", Port: 3389,
		EAMTier: 2, MaxDurationMinutes: 60, RequireApproval: &no}); err != nil {
		t.Fatal(err)
	}
	if e.grant, err = e.svc.CreateRequest(ctx, e.person, "", pam.CreateRequestInput{TargetID: e.target.ID, DurationMinutes: 15, Reason: "Patch it"}); err != nil {
		t.Fatal(err)
	}
	return e
}

// session has a recording that guacd wrote, so it is not encrypted.
func (e *recordingEnv) session(id string, status pam.SessionStatus) pam.PAMSession {
	e.Helper()
	path := filepath.Join(e.dir, id+".guac")
	if err := os.WriteFile(path, []byte(recorded), 0o600); err != nil {
		e.Fatal(err)
	}
	sum := sha256.Sum256([]byte(recorded))
	now := time.Now().UTC()
	ses := pam.PAMSession{ID: id, GrantID: e.grant.ID, TargetID: e.target.ID, TargetName: e.target.Name, Protocol: pam.ProtocolRDP, UserID: e.person.ID, UserEmail: e.person.Email,
		Status: status, RecordingPath: path, StartedAt: store.FormatTime(now.AddDate(0, 0, -100)), ExpiresAt: store.FormatTime(now)}
	if status != pam.SessionActive {
		ses.EndedAt, ses.RecordingSHA256, ses.RecordingBytes = store.FormatTime(now.AddDate(0, 0, -100)), hex.EncodeToString(sum[:]), int64(len(recorded))
	}
	if _, err := e.svc.CreateSession(context.Background(), ses); err != nil {
		e.Fatal(err)
	}
	return ses
}

func (e *recordingEnv) files() string {
	e.Helper()
	files, err := filepath.Glob(filepath.Join(e.dir, "*"))
	if err != nil {
		e.Fatal(err)
	}
	for i := range files {
		files[i] = filepath.Base(files[i])
	}
	return strings.Join(files, " ")
}

// mustBeEncrypted checks that the recording of a session is the only one that is left, and is still the same.
func (e *recordingEnv) mustBeEncrypted(id string) {
	e.Helper()
	ses, err := e.svc.GetSession(context.Background(), id)
	if err != nil {
		e.Fatal(err)
	}
	raw, err := os.ReadFile(ses.RecordingPath)
	if err != nil || strings.Contains(string(raw), "payroll") || ses.RecordingKey == "" || e.files() != filepath.Base(ses.RecordingPath) {
		e.Fatalf("not encrypted: %v, key %q, files %s", err, ses.RecordingKey, e.files())
	}
	r, err := e.svc.OpenRecording(ses)
	if err != nil {
		e.Fatal(err)
	}
	defer r.Close()
	if text, err := io.ReadAll(r); err != nil || string(text) != recorded {
		e.Fatalf("the recording has changed: %v %q", err, text)
	}
}

func TestFinishedRecordingIsEncrypted(t *testing.T) {
	ctx, e := context.Background(), newRecordingEnv(t)
	e.session("s1", pam.SessionActive)
	if err := e.svc.EncryptFinishedRecording(ctx, "s1"); err == nil || e.files() != "s1.guac" {
		t.Fatalf("guacd is still writing it: %v, files %s", err, e.files())
	}
	if n, err := e.svc.RecoverOrphanedSessions(ctx); n != 1 || err != nil { // the server crashed
		t.Fatal(n, err)
	}
	e.mustBeEncrypted("s1")
	if err := e.svc.EncryptFinishedRecording(ctx, "s1"); err != nil { // nothing more to do
		t.Fatal(err)
	}
	e.mustBeEncrypted("s1")
}

func TestChangedRecordingIsNotEncrypted(t *testing.T) {
	ctx, e := context.Background(), newRecordingEnv(t)
	ses := e.session("s1", pam.SessionEnded)
	if err := os.WriteFile(ses.RecordingPath, []byte(recorded+"more"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := e.svc.EncryptFinishedRecording(ctx, "s1"); !errors.Is(err, recfile.ErrChanged) || e.files() != "s1.guac" { // or the change would look like ours
		t.Fatalf("%v, files %s", err, e.files())
	}
}

// The server can crash at any time while it encrypts a recording. There is always one that can be read.
func TestCrashWhileARecordingIsBeingEncrypted(t *testing.T) {
	ctx := context.Background()
	t.Run("before the database knows the key", func(t *testing.T) {
		e := newRecordingEnv(t)
		e.session("s1", pam.SessionEnded)
		if err := os.WriteFile(filepath.Join(e.dir, "s1.abcd2345.sealed.guac"), []byte("sliprail recording 1\nhalf"), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := e.svc.RecoverOrphanedSessions(ctx); err != nil || e.files() != "s1.guac" {
			t.Fatalf("%v, files %s", err, e.files())
		}
		if err := e.svc.EncryptEarlierRecordings(ctx, func(_ string, err error) {
			if err != nil {
				t.Error(err)
			}
		}); err != nil {
			t.Fatal(err)
		}
		e.mustBeEncrypted("s1")
	})
	t.Run("before the original is deleted", func(t *testing.T) {
		e := newRecordingEnv(t)
		original := e.session("s1", pam.SessionEnded).RecordingPath
		if err := e.svc.EncryptFinishedRecording(ctx, "s1"); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(original, []byte(recorded), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := e.svc.RecoverOrphanedSessions(ctx); err != nil {
			t.Fatal(err)
		}
		e.mustBeEncrypted("s1")
	})
}

func TestKeyIsDeletedWithTheRecording(t *testing.T) {
	ctx, e := context.Background(), newRecordingEnv(t)
	e.session("s1", pam.SessionEnded)
	if err := e.svc.EncryptFinishedRecording(ctx, "s1"); err != nil {
		t.Fatal(err)
	}
	if res, err := e.svc.PruneRecordings(ctx, 90, false, false, "admin@acme.au"); err != nil || res.PrunedSessions != 1 {
		t.Fatal(res, err)
	}
	if ses, err := e.svc.GetSession(ctx, "s1"); err != nil || ses.RecordingKey != "" || ses.RecordingPath != "" || ses.RecordingSHA256 == "" || e.files() != "" {
		t.Errorf("%v: key %q, path %q, files %s", err, ses.RecordingKey, ses.RecordingPath, e.files())
	}
}

// With another vault key, or the sealed key of another session, a recording cannot be opened.
func TestRecordingOpensOnlyWithItsOwnKey(t *testing.T) {
	ctx, e := context.Background(), newRecordingEnv(t)
	for _, id := range []string{"s1", "s2"} {
		e.session(id, pam.SessionEnded)
		if err := e.svc.EncryptFinishedRecording(ctx, id); err != nil {
			t.Fatal(err)
		}
	}
	s1, err1 := e.svc.GetSession(ctx, "s1")
	s2, err2 := e.svc.GetSession(ctx, "s2")
	if err := errors.Join(err1, err2); err != nil {
		t.Fatal(err)
	}
	other := pam.NewService(e.st, e.log, false, []byte(strings.Repeat("k", 32)))
	if _, err := other.OpenRecording(s1); err == nil {
		t.Error("it opens with another vault key")
	}
	swapped := s1
	swapped.RecordingPath, swapped.RecordingKey = s2.RecordingPath, s2.RecordingKey
	if _, err := e.svc.OpenRecording(swapped); err == nil {
		t.Error("the recording of one session opens as that of another")
	}
}

func textOf(svc *pam.Service, ses pam.PAMSession) (string, error) {
	r, err := svc.OpenRecording(ses)
	if err != nil {
		return "", err
	}
	defer r.Close()
	text, err := io.ReadAll(r)
	return string(text), err
}

// The server starts again with the same folder, written in another way.
func TestRestartWithTheFolderSpelledDifferently(t *testing.T) {
	ctx, e := context.Background(), newRecordingEnv(t)
	e.session("s1", pam.SessionEnded)
	if err := e.svc.EncryptFinishedRecording(ctx, "s1"); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(t.TempDir(), "data") // such as /var/lib/sliprail -> /mnt/big
	if err := os.Symlink(filepath.Dir(e.dir), link); err != nil {
		t.Fatal(err)
	}
	again := pam.NewService(e.st, e.log, false, make([]byte, 32))
	again.SetRecordingsDir(filepath.Join(link, "recordings"))
	if _, err := again.RecoverOrphanedSessions(ctx); err != nil {
		t.Fatal(err)
	}
	ses, _ := again.GetSession(ctx, "s1")
	if text, err := textOf(again, ses); err != nil || text != recorded {
		t.Errorf("LOST: %v; files left: %q", err, e.files())
	}
}

// The database and the recordings are restored on another machine, where the folder has another name.
func TestRestoreIntoAnotherFolderKeepsTheRecordings(t *testing.T) {
	ctx, e := context.Background(), newRecordingEnv(t)
	e.session("s1", pam.SessionEnded)
	if err := e.svc.EncryptFinishedRecording(ctx, "s1"); err != nil {
		t.Fatal(err)
	}
	moved := filepath.Join(t.TempDir(), "recordings")
	if err := os.CopyFS(moved, os.DirFS(e.dir)); err != nil {
		t.Fatal(err)
	}
	again := pam.NewService(e.st, e.log, false, make([]byte, 32))
	again.SetRecordingsDir(moved)
	if _, err := again.RecoverOrphanedSessions(ctx); err != nil {
		t.Fatal(err)
	}
	if left := filesNamed(moved, "s1"); len(left) != 1 {
		t.Errorf("LOST at the first start, files left: %q", left)
	}
	if err := os.RemoveAll(e.dir); err != nil { // the other server has only the new folder
		t.Fatal(err)
	}
	ses, err := again.GetSession(ctx, "s1")
	if err != nil {
		t.Fatal(err)
	}
	if text, err := textOf(again, ses); err != nil || text != recorded || filepath.Dir(ses.RecordingPath) != moved {
		t.Errorf("it cannot be played: %v, path %s", err, ses.RecordingPath)
	}
	// A path that somebody has put into the database is not taken for a moved recording.
	outside := filepath.Join(t.TempDir(), "passwd")
	if _, err := e.st.DB().Exec(`UPDATE pam_sessions SET recording_path = ? WHERE id = 's1'`, outside); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(moved, "passwd"), []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := again.RecoverOrphanedSessions(ctx); err != nil {
		t.Fatal(err)
	}
	if ses, err := again.GetSession(ctx, "s1"); err != nil || ses.RecordingPath != outside {
		t.Errorf("%v, path %s", err, ses.RecordingPath)
	}
}

// The server is started once with another database, such as an older backup or a wrong SLIPRAIL_DB_PATH.
func TestStartWithAnotherDatabaseKeepsTheRecordings(t *testing.T) {
	ctx, e := context.Background(), newRecordingEnv(t)
	e.session("s1", pam.SessionEnded)
	if err := e.svc.EncryptFinishedRecording(ctx, "s1"); err != nil {
		t.Fatal(err)
	}
	st, err := store.Open(filepath.Join(t.TempDir(), "other.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	wrong := pam.NewService(st, audit.NewLogger(st, nil), false, make([]byte, 32))
	wrong.SetRecordingsDir(e.dir)
	if _, err := wrong.RecoverOrphanedSessions(ctx); err != nil {
		t.Fatal(err)
	}
	ses, _ := e.svc.GetSession(ctx, "s1") // back to the right database
	if text, err := textOf(e.svc, ses); err != nil || text != recorded {
		t.Errorf("LOST: %v; files left: %q", err, e.files())
	}
}

// The server encrypts a recording that has just ended, while sliprail encrypt-recordings gets to the same one.
func TestTwoProcessesEncryptOneRecording(t *testing.T) {
	ctx, e := context.Background(), newRecordingEnv(t)
	path := filepath.Join(filepath.Dir(e.dir), "log.db")
	big := strings.Repeat(recorded, 200_000) // 4 MB
	sum := sha256.Sum256([]byte(big))
	lost := 0
	const rounds = 20
	for i := range rounds {
		id := "r" + string(rune('A'+i/26)) + string(rune('a'+i%26))
		ses := e.session(id, pam.SessionEnded)
		if err := os.WriteFile(ses.RecordingPath, []byte(big), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := e.st.DB().Exec(`UPDATE pam_sessions SET recording_sha256 = ? WHERE id = ?`, hex.EncodeToString(sum[:]), id); err != nil {
			t.Fatal(err)
		}
		var wg sync.WaitGroup
		for range 2 {
			st, err := store.Open(path)
			if err != nil {
				t.Fatal(err)
			}
			defer st.Close()
			svc := pam.NewService(st, audit.NewLogger(st, nil), false, make([]byte, 32))
			wg.Go(func() {
				if err := svc.EncryptFinishedRecording(ctx, id); err != nil {
					t.Errorf("%s: %v", id, err)
				}
			})
		}
		wg.Wait()
		after, err := e.svc.GetSession(ctx, id)
		if err != nil {
			t.Fatal(err)
		}
		if text, err := textOf(e.svc, after); err != nil || text != big {
			if lost++; lost == 1 {
				t.Errorf("round %d: LOST: %v; files of it: %v", i, err, filesNamed(e.dir, id))
			}
		}
	}
	t.Logf("%d of %d recordings lost", lost, rounds)
}

// Retention refuses a path outside the recordings folder, because a changed database could make it delete anything.
func TestEncryptingStaysInTheRecordingsFolder(t *testing.T) {
	ctx, e := context.Background(), newRecordingEnv(t)
	e.session("s1", pam.SessionEnded)
	outside := filepath.Join(t.TempDir(), "important.conf")
	if err := os.WriteFile(outside, []byte("keep me"), 0o600); err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256([]byte("keep me"))
	if _, err := e.st.DB().Exec(`UPDATE pam_sessions SET recording_path = ?, recording_sha256 = ? WHERE id = 's1'`, outside, hex.EncodeToString(sum[:])); err != nil {
		t.Fatal(err)
	}
	e.svc.SetRecordingsDir(e.dir)
	_ = e.svc.EncryptEarlierRecordings(ctx, func(string, error) {})
	if _, err := os.Stat(outside); err != nil {
		t.Errorf("a file outside %s was deleted: %v", e.dir, err)
	}
}

func filesNamed(dir, id string) []string {
	files, _ := filepath.Glob(filepath.Join(dir, id+".*"))
	return files
}

// The original is deleted only if the copy that the database knows really can be read.
func TestDamagedCopyDoesNotCostTheOriginal(t *testing.T) {
	ctx, e := context.Background(), newRecordingEnv(t)
	original := e.session("s1", pam.SessionEnded).RecordingPath
	if err := e.svc.EncryptFinishedRecording(ctx, "s1"); err != nil {
		t.Fatal(err)
	}
	ses, err := e.svc.GetSession(ctx, "s1")
	if err != nil {
		t.Fatal(err)
	}
	if err := errors.Join(os.WriteFile(original, []byte(recorded), 0o600), os.Truncate(ses.RecordingPath, 40)); err != nil {
		t.Fatal(err)
	}
	if _, err := e.svc.RecoverOrphanedSessions(ctx); err != nil || len(filesNamed(e.dir, "s1")) != 2 {
		t.Errorf("%v, files %s", err, e.files())
	}
}

// The server stopped before it had encrypted the recording of a remote desktop.
func TestInterruptedEncryptionIsDoneAtTheNextStart(t *testing.T) {
	ctx, e := context.Background(), newRecordingEnv(t)
	e.session("s1", pam.SessionEnded)
	e.svc.EncryptInterrupted(ctx) // it ended 100 days ago, so it is from an earlier version
	if e.files() != "s1.guac" {
		t.Fatalf("files %s", e.files())
	}
	if _, err := e.st.DB().Exec(`UPDATE pam_sessions SET ended_at = ?`, store.FormatTime(time.Now().UTC().Add(-time.Hour))); err != nil {
		t.Fatal(err)
	}
	e.svc.EncryptInterrupted(ctx)
	e.mustBeEncrypted("s1")
	var level int
	if err := e.st.DB().QueryRow(`PRAGMA synchronous`).Scan(&level); err != nil || level != 1 {
		t.Errorf("synchronous is %d afterwards, %v", level, err)
	}
}

// A server without rules or targets exports an empty list. Importing that changes nothing, but a file without the list is a mistake.
func TestImportOfAnEmptyExport(t *testing.T) {
	ctx, e := context.Background(), newRecordingEnv(t)
	bundle, err := e.svc.ExportCommandPoliciesBundle(ctx, "Example")
	if err != nil {
		t.Fatal(err)
	}
	if res, err := e.svc.ImportCommandPoliciesBundle(ctx, e.person, "", bundle.Policies, false); err != nil || len(res.Created)+len(res.Updated) != 0 {
		t.Errorf("rules: %+v %v", res, err)
	}
	if _, err := e.svc.ImportCommandPoliciesBundle(ctx, e.person, "", nil, false); err == nil {
		t.Error("a file without rules is accepted")
	}
	if res, err := e.svc.ImportTargetsBundle(ctx, e.person, "", []pam.TargetInput{}, false); err != nil || len(res.Created)+len(res.Updated) != 0 {
		t.Errorf("targets: %+v %v", res, err)
	}
	if _, err := e.svc.ImportTargetsBundle(ctx, e.person, "", nil, false); err == nil {
		t.Error("a file without targets is accepted")
	}
	if targets, err := e.svc.ListTargets(ctx); err != nil || len(targets) != 1 {
		t.Errorf("%d targets left, %v", len(targets), err)
	}
}
