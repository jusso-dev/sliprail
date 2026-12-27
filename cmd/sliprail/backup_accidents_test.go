package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/jusso-dev/sliprail/internal/audit"
	"github.com/jusso-dev/sliprail/internal/pam"
	"github.com/jusso-dev/sliprail/internal/store"
)

func change(t *testing.T, db, query string, args ...any) {
	t.Helper()
	st, err := store.Open(db)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	if _, err := st.DB().Exec(query, args...); err != nil {
		t.Fatal(err)
	}
}

func copiesIn(t *testing.T, folder string) []string {
	t.Helper()
	found, err := filepath.Glob(filepath.Join(folder, "sliprail-*Z.db"))
	if err != nil {
		t.Fatal(err)
	}
	return found
}

func restorable(database, recordings string) bool {
	return runRestoreCheck([]string{"--db", database, "--recordings-dir", recordings, "--require-vault-key"}) == 0
}

func vaultKeyInEnv(t *testing.T) []byte {
	key := make([]byte, 32)
	t.Setenv("SLIPRAIL_VAULT_KEY", base64.StdEncoding.EncodeToString(key))
	return key
}

// The clock was ahead for a while. The backup that was just made must not be the "oldest" one that gets deleted.
func TestBackupClockWentBack(t *testing.T) {
	db, _ := recordedSessions(t, vaultKeyInEnv(t))
	folder := t.TempDir()
	_, first, _ := backUp(t, db, folder, "--keep", "2")
	for _, name := range []string{"sliprail-2037-01-01T020000Z.db", "sliprail-2037-01-02T020000Z.db"} {
		raw, err := os.ReadFile(first.Database)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(folder, name), raw, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	code, res, stderr := backUp(t, db, folder, "--keep", "2")
	if _, err := os.Lstat(res.Database); err != nil {
		t.Errorf("exit %d, and the backup that it reports is gone: %v %s", code, err, stderr)
	}
}

// The folder of the earlier guide: "backup --out /backup/sliprail-<day>.db", with the recordings in /backup/recordings.
func TestBackupFolderOfTheEarlierGuide(t *testing.T) {
	key := vaultKeyInEnv(t)
	db, dir := recordedSessions(t, key)
	folder := t.TempDir()
	copies := filepath.Join(folder, "recordings")
	manual := filepath.Join(folder, "sliprail-2026-12-26.db")
	if out, err := exec.Command("cp", "-R", dir, copies).CombinedOutput(); err != nil {
		t.Fatalf("%v %s", err, out)
	}
	if code, text := outputOf(t, func() int { return runBackup([]string{"--db", db, "--out", manual}) }); code != 0 {
		t.Fatal(text)
	}
	foreign := filepath.Join(copies, "demo.cast") // of the customer
	if err := os.WriteFile(foreign, []byte("mine"), 0o600); err != nil {
		t.Fatal(err)
	}
	if !restorable(manual, copies) {
		t.Fatal("the manual backup is no good to begin with")
	}
	st, err := store.Open(db)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := st.DB().Exec(`UPDATE pam_sessions SET ended_at = ? WHERE id = 'encrypted'`, store.FormatTime(time.Now().AddDate(-1, 0, 0))); err != nil {
		t.Fatal(err)
	}
	svc := pam.NewService(st, nil, false, key)
	svc.SetRecordingsDir(dir)
	if res, err := svc.PruneRecordings(context.Background(), 90, false, false, ""); err != nil || res.PrunedSessions != 1 {
		t.Fatalf("%+v %v", res, err)
	}
	_ = st.Close()

	code, res, stderr := backUp(t, db, folder)
	t.Logf("exit %d, %d recordings deleted %s", code, res.RecordingsGone, stderr)
	if !restorable(manual, copies) {
		t.Error("the first run deleted a recording that the backup of the earlier guide needs")
	}
	if _, err := os.Lstat(foreign); err != nil {
		t.Errorf("the first run deleted a file of the customer: %v", err)
	}
}

// A recording on the server gets damaged. The good copy in the backup is the only one left.
func TestBackupKeepsTheGoodCopyOfADamagedRecording(t *testing.T) {
	for name, damage := range map[string]func([]byte) []byte{
		"empty after a crash": func([]byte) []byte { return nil },
		"cut off":             func(b []byte) []byte { return b[:len(b)/2] },
		"one byte changed":    func(b []byte) []byte { b[len(b)-1] ^= 1; return b },
	} {
		t.Run(name, func(t *testing.T) {
			db, dir := recordedSessions(t, vaultKeyInEnv(t))
			folder := t.TempDir()
			_, first, _ := backUp(t, db, folder)
			path := filepath.Join(dir, "encrypted.cast")
			raw, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(path, damage(raw), 0o600); err != nil {
				t.Fatal(err)
			}
			code, _, stderr := backUp(t, db, folder)
			t.Logf("exit %d %s", code, stderr)
			if !restorable(first.Database, filepath.Join(folder, "recordings")) {
				t.Error("the good copy in the backup is gone, for every copy of the database")
			}
		})
	}
}

// One recording that is not as the database says must not leave the customer without any backup of the database.
func TestBackupGoesOnAfterOneBadRecording(t *testing.T) {
	for name, spoil := range map[string]func(t *testing.T, db, dir string){
		"guacd wrote more after the session ended": func(t *testing.T, db, dir string) {
			f, err := os.OpenFile(filepath.Join(dir, "plain.cast"), os.O_APPEND|os.O_WRONLY, 0)
			if err != nil {
				t.Fatal(err)
			}
			defer f.Close()
			if _, err := f.WriteString("4.sync,1.0;"); err != nil {
				t.Fatal(err)
			}
		},
		"a file that cannot be read": func(t *testing.T, db, dir string) {
			if err := os.Chmod(filepath.Join(dir, "plain.cast"), 0); err != nil {
				t.Fatal(err)
			}
		},
		"an older database without its recordings": func(t *testing.T, db, dir string) {
			if err := os.Rename(filepath.Join(dir, "plain.cast"), filepath.Join(dir, "plain.abcdefgh.sealed.cast")); err != nil {
				t.Fatal(err)
			}
		},
	} {
		t.Run(name, func(t *testing.T) {
			db, dir := recordedSessions(t, vaultKeyInEnv(t))
			spoil(t, db, dir)
			folder := t.TempDir()
			code, _, stderr := backUp(t, db, folder)
			t.Logf("exit %d %s", code, stderr)
			if len(copiesIn(t, folder)) == 0 {
				t.Error("there is no copy of the database at all")
			}
			if code == 0 {
				t.Error("and nobody is told")
			}
		})
	}
}

// The data disk is not mounted, so the server made a new database. Or --db is wrong, or a second server uses the folder.
func TestBackupRefusesAnotherDatabase(t *testing.T) {
	key := vaultKeyInEnv(t)
	db, _ := recordedSessions(t, key)
	folder := t.TempDir()
	_, first, _ := backUp(t, db, folder, "--keep", "2")
	_, fresh, st := databaseWithEvents(t, 3)
	_ = st.Close()
	empty := t.TempDir()
	var codes []int
	for range 2 {
		code, _, _ := backUp(t, fresh, folder, "--keep", "2", "--recordings-dir", empty)
		codes = append(codes, code)
	}
	if _, err := os.Lstat(first.Database); err != nil {
		t.Errorf("exits %v, and the backup of the real server is gone. Left: %v", codes, namesIn(t, filepath.Join(folder, "recordings")))
	}
}

// The disk with the recordings is not mounted. The backup of that night has no recordings.
func TestBackupRecordingsNotMounted(t *testing.T) {
	db, _ := recordedSessions(t, vaultKeyInEnv(t))
	code, res, _ := backUp(t, db, t.TempDir(), "--recordings-dir", t.TempDir())
	if code == 0 {
		t.Errorf("exit 0 with %d recordings, so systemd and cron call it a success. Missing: %v", res.Recordings, res.Missing)
	}
}

// A desktop session ends between the copy of the database and the second copy of the recordings.
func TestBackupDesktopEndsDuringTheBackup(t *testing.T) {
	key := vaultKeyInEnv(t)
	db, dir := recordedSessions(t, key)
	st, err := store.Open(db)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	log := audit.NewLogger(st, nil)
	for range 15000 { // so that checking the copy takes a moment
		if _, err := log.Record(context.Background(), audit.Entry{Action: "test.event"}); err != nil {
			t.Fatal(err)
		}
	}
	path := filepath.Join(dir, "desk.guac")
	if err := os.WriteFile(path, []byte("4.size,1.0;"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := st.DB().Exec(`INSERT INTO pam_sessions (id, grant_id, target_id, target_name, protocol, user_id, user_email, status, started_at, expires_at, recording_path)
		SELECT 'desk', grant_id, target_id, target_name, 'rdp', user_id, user_email, 'active', started_at, expires_at, ? FROM pam_sessions WHERE id = 'plain'`, path); err != nil {
		t.Fatal(err)
	}
	svc := pam.NewService(st, nil, false, key)
	svc.SetRecordingsDir(dir)
	svc.EncryptRecordings(true)
	folder := t.TempDir()
	copies := filepath.Join(folder, "recordings")
	const all = "4.size,1.0;what the person did last;"
	ended := make(chan error, 1)
	go func() {
		for deadline := time.Now().Add(20 * time.Second); time.Now().Before(deadline); time.Sleep(100 * time.Microsecond) {
			staged, _ := filepath.Glob(filepath.Join(folder, ".sliprail-backup-*", "backup.db"))
			if len(staged) == 0 {
				continue
			}
			if info, err := os.Lstat(staged[0]); err != nil || info.Size() == 0 { // SQLite has begun to read by then
				continue
			}
			if err := os.WriteFile(path, []byte(all), 0o600); err != nil {
				ended <- err
				return
			}
			sum, n, err := svcHash(path)
			if err == nil {
				err = svc.FinalizeSession(context.Background(), "desk", pam.SessionEnded, path, sum, n, 0, "", "")
			}
			if err == nil {
				err = svc.EncryptFinishedRecording(context.Background(), "desk")
			}
			ended <- err
			return
		}
		ended <- context.DeadlineExceeded
	}()
	code, res, stderr := backUp(t, db, folder)
	if err := <-ended; err != nil {
		t.Fatal(err)
	}
	t.Logf("exit %d %s %v", code, stderr, namesIn(t, copies))

	// Restore it on another server.
	restored := filepath.Join(t.TempDir(), "sliprail.db")
	recordings := filepath.Join(filepath.Dir(restored), "recordings")
	raw, err := os.ReadFile(res.Database)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(restored, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	if out, err := exec.Command("cp", "-R", copies, recordings).CombinedOutput(); err != nil {
		t.Fatalf("%v %s", err, out)
	}
	again, err := store.Open(restored)
	if err != nil {
		t.Fatal(err)
	}
	defer again.Close()
	other := pam.NewService(again, nil, false, key)
	other.SetRecordingsDir(recordings)
	other.EncryptRecordings(true)
	if _, err := other.RecoverOrphanedSessions(context.Background()); err != nil {
		t.Fatal(err)
	}
	ses, err := other.GetSession(context.Background(), "desk")
	if err != nil {
		t.Fatal(err)
	}
	r, err := other.OpenRecording(ses)
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	var got bytes.Buffer
	_, _ = got.ReadFrom(r)
	if got.String() != all {
		t.Errorf("after the restore the recording ends early: %q, status %s, files %v", got.String(), ses.Status, namesIn(t, recordings))
	}
}

func svcHash(path string) (string, int64, error) {
	raw, err := os.ReadFile(path)
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:]), int64(len(raw)), err
}

// Nobody can open the recordings in the backup without the vault key. That of an open desktop is not encrypted yet.
func TestBackupLeavesOutAnOpenDesktop(t *testing.T) {
	db, dir := recordedSessions(t, vaultKeyInEnv(t))
	path := filepath.Join(dir, "desk.guac")
	if err := os.WriteFile(path, []byte("payroll on the screen"), 0o600); err != nil {
		t.Fatal(err)
	}
	change(t, db, `DELETE FROM pam_sessions WHERE id = 'plain'`)
	if err := os.Remove(filepath.Join(dir, "plain.cast")); err != nil {
		t.Fatal(err)
	}
	change(t, db, `INSERT INTO pam_sessions (id, grant_id, target_id, target_name, protocol, user_id, user_email, status, started_at, expires_at, recording_path)
		SELECT 'desk', grant_id, target_id, target_name, 'rdp', user_id, user_email, 'active', started_at, expires_at, ? FROM pam_sessions WHERE id = 'encrypted'`, path)
	folder := t.TempDir()
	if code, _, stderr := backUp(t, db, folder); code != 0 {
		t.Fatal(stderr)
	}
	if _, contents := filesOf(t, filepath.Join(folder, "recordings")); strings.Contains(contents, "payroll on the screen") {
		t.Error("a desktop session that is still open is in the backup without encryption")
	}
}

// The program was replaced, and the server still runs the version before it.
func TestBackupDatabaseOfAnEarlierVersion(t *testing.T) {
	db, _ := recordedSessions(t, vaultKeyInEnv(t))
	change(t, db, `DELETE FROM pam_sessions WHERE id = 'encrypted'; ALTER TABLE pam_sessions DROP COLUMN recording_key; DELETE FROM schema_migrations WHERE version >= 24`)
	raw, err := store.OpenForBackup(db)
	if err != nil {
		t.Fatal(err)
	}
	_ = raw.Close()
	st, err := store.OpenSnapshotReadOnly(db)
	if err != nil {
		t.Fatal(err)
	}
	_ = st.Close()
	if code, _, stderr := backUp(t, db, t.TempDir()); code != 0 {
		t.Errorf("exit %d %s", code, stderr)
	}
}

// The machine stopped while SQLite was writing the copy.
func TestBackupRemovesAnInterruptedCopy(t *testing.T) {
	db, _ := recordedSessions(t, vaultKeyInEnv(t))
	folder := t.TempDir()
	stage := filepath.Join(folder, ".sliprail-backup-1234567890") // as BackupTo names it
	if err := os.Mkdir(stage, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(stage, "backup.db"), []byte("half"), 0o600); err != nil {
		t.Fatal(err)
	}
	if code, _, stderr := backUp(t, db, folder); code != 0 {
		t.Fatal(stderr)
	}
	if _, err := os.Lstat(stage); err == nil {
		t.Error("the half copy of the database stays for good")
	}
}

// A file system with coarser times than the server, such as a Windows share.
func TestBackupCoarseTimes(t *testing.T) {
	db, _ := recordedSessions(t, vaultKeyInEnv(t))
	folder := t.TempDir()
	if code, _, stderr := backUp(t, db, folder); code != 0 {
		t.Fatal(stderr)
	}
	copies := filepath.Join(folder, "recordings")
	for _, name := range namesIn(t, copies) {
		info, err := os.Lstat(filepath.Join(copies, name))
		if err != nil {
			t.Fatal(err)
		}
		if err := os.Chtimes(filepath.Join(copies, name), time.Time{}, info.ModTime().Truncate(time.Second)); err != nil {
			t.Fatal(err)
		}
	}
	if _, res, _ := backUp(t, db, folder); res.RecordingsNew != 0 {
		t.Errorf("%d recordings are copied again, and will be each night", res.RecordingsNew)
	}
}

// The commands of the guide for Docker Compose, on a night when the container is not there.
func TestBackupComposeStepsKeepTheLastBackup(t *testing.T) {
	guide, err := os.ReadFile("../../docs/operations.md")
	if err != nil {
		t.Fatal(err)
	}
	_, rest, _ := strings.Cut(string(guide), "**With Docker Compose**, run this every night")
	_, rest, _ = strings.Cut(rest, "```sh\n")
	steps, _, _ := strings.Cut(rest, "```")
	if !strings.Contains(steps, "backup --to /data/backup") {
		t.Fatalf("these are not the steps: %s", steps)
	}
	for name, docker := range map[string]string{
		"the container is gone": "#!/bin/sh\necho 'service \"sliprail\" is not running' >&2\nexit 1\n",
		"a new, empty server":   "#!/bin/sh\ncase \"$*\" in *' cp '*) mkdir -p backup.new; echo new > backup.new/sliprail-2026-12-27T150312Z.db;; esac\n",
		"the disk fills up":     "#!/bin/sh\ncase \"$*\" in *' cp '*) mkdir -p backup.new; echo half > backup.new/half; echo 'no space left on device' >&2; exit 1;; esac\n",
	} {
		t.Run(name, func(t *testing.T) {
			dir, bin := t.TempDir(), t.TempDir()
			if err := os.WriteFile(filepath.Join(bin, "docker"), []byte(docker), 0o755); err != nil {
				t.Fatal(err)
			}
			if err := os.Mkdir(filepath.Join(dir, "backup"), 0o700); err != nil {
				t.Fatal(err)
			}
			last := filepath.Join(dir, "backup", "sliprail-2026-12-26T150312Z.db")
			if err := os.WriteFile(last, []byte("good"), 0o600); err != nil {
				t.Fatal(err)
			}
			cmd := exec.Command("sh", "-c", steps) // as cron runs a script
			cmd.Dir = dir
			cmd.Env = append(os.Environ(), "PATH="+bin+":"+os.Getenv("PATH"))
			out, err := cmd.CombinedOutput()
			t.Logf("%v: %s", err, out)
			if raw, err := os.ReadFile(last); err != nil || string(raw) != "good" {
				t.Errorf("the last good backup is gone: %v", err)
			}
		})
	}
}
