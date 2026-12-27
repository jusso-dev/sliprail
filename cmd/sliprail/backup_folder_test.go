package main

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/jusso-dev/sliprail/internal/pam"
	"github.com/jusso-dev/sliprail/internal/store"
)

// backUp runs the command as a scheduled job does, and returns what it says.
func backUp(t *testing.T, db, folder string, more ...string) (code int, res folderBackupResult, stderr string) {
	t.Helper()
	time.Sleep(time.Until(time.Now().Truncate(time.Second).Add(time.Second))) // each copy of the database has its own second
	out, errs := captureBoth(t, func() {
		code = runBackup(append([]string{"--db", db, "--to", folder, "--json"}, more...))
	})
	if code == 0 {
		if err := json.Unmarshal([]byte(out), &res); err != nil {
			t.Fatalf("%v: %s", err, out)
		}
	}
	return code, res, errs
}

func captureBoth(t *testing.T, do func()) (stdout, stderr string) {
	t.Helper()
	outR, outW, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	errR, errW, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	wasOut, wasErr := os.Stdout, os.Stderr
	os.Stdout, os.Stderr = outW, errW
	defer func() { os.Stdout, os.Stderr = wasOut, wasErr }()
	texts := make(chan string, 1)
	go func() { b, _ := io.ReadAll(errR); texts <- string(b) }()
	first := make(chan string, 1)
	go func() { b, _ := io.ReadAll(outR); first <- string(b) }()
	do()
	_ = outW.Close()
	_ = errW.Close()
	return <-first, <-texts
}

func namesIn(t *testing.T, dir string) (names []string) {
	t.Helper()
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range entries {
		names = append(names, e.Name())
	}
	return names
}

// Every copy of the database that is kept can be restored with the recordings beside it, whatever happened on the server since.
func TestBackupToAFolder(t *testing.T) {
	key := make([]byte, 32)
	db, dir := recordedSessions(t, key)
	t.Setenv("SLIPRAIL_VAULT_KEY", base64.StdEncoding.EncodeToString(key))
	folder := filepath.Join(t.TempDir(), "backup")
	copies := filepath.Join(folder, "recordings")
	restorable := func() {
		t.Helper()
		databases, _ := filepath.Glob(filepath.Join(folder, "*.db"))
		for _, database := range databases {
			if code := runRestoreCheck([]string{"--db", database, "--recordings-dir", copies, "--require-vault-key"}); code != 0 {
				t.Errorf("%s cannot be restored", filepath.Base(database))
			}
		}
	}

	code, res, _ := backUp(t, db, folder, "--keep", "2")
	if code != 0 || res.Recordings != 2 || res.RecordingsNew != 2 || res.CopiesKept != 1 || !res.Audit.Valid {
		t.Fatalf("first: %d %+v", code, res)
	}
	restorable()
	if info, err := os.Stat(res.Database); err != nil || info.Mode().Perm() != 0o600 {
		t.Errorf("the copy of the database: %v %v", info.Mode(), err)
	}

	// Nothing is new, so nothing is copied again.
	if code, res, _ := backUp(t, db, folder, "--keep", "2"); code != 0 || res.RecordingsNew != 0 || res.CopiesKept != 2 || res.CopiesDeleted != 0 {
		t.Errorf("second: %d %+v", code, res)
	}

	// A recording gets encrypted under a new name. The older copies of the database need the old one.
	if code := runEncryptRecordings([]string{"--db", db}); code != 0 {
		t.Fatal(code)
	}
	if code, res, _ := backUp(t, db, folder, "--keep", "2"); code != 0 || res.RecordingsNew != 1 || res.Recordings != 3 || res.CopiesDeleted != 1 || res.RecordingsGone != 0 {
		t.Errorf("after encrypting: %d %+v", code, res)
	}
	restorable()
	if code, res, _ := backUp(t, db, folder, "--keep", "2"); code != 0 || res.Recordings != 2 || res.RecordingsGone != 1 {
		t.Errorf("the recording without encryption is still there: %d %+v, %v", code, res, namesIn(t, copies))
	}
	restorable()

	// Retention deletes a recording on the server. It stays in the backup for as long as a copy of the database has it.
	st, err := store.Open(db)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := st.DB().Exec(`UPDATE pam_sessions SET ended_at = ? WHERE id = 'encrypted'`, store.FormatTime(time.Now().AddDate(-1, 0, 0))); err != nil {
		t.Fatal(err)
	}
	svc := pam.NewService(st, nil, false, key)
	svc.SetRecordingsDir(dir)
	if pruned, err := svc.PruneRecordings(context.Background(), 90, false, false, ""); err != nil || pruned.PrunedSessions != 1 {
		t.Fatalf("%+v %v", pruned, err)
	}
	st.Close()
	if code, res, _ := backUp(t, db, folder, "--keep", "2"); code != 0 || res.Recordings != 2 || res.RecordingsGone != 0 || len(res.Missing) != 0 {
		t.Errorf("after deleting, first: %d %+v", code, res)
	}
	restorable()
	if code, res, _ := backUp(t, db, folder, "--keep", "2"); code != 0 || res.Recordings != 1 || res.RecordingsGone != 1 {
		t.Errorf("after deleting, second: %d %+v, %v", code, res, namesIn(t, copies))
	}
	restorable()
}

// Whatever else is in the folder stays, and links are not followed.
func TestBackupLeavesOtherFilesAlone(t *testing.T) {
	db, dir := recordedSessions(t, make([]byte, 32))
	folder := t.TempDir()
	copies := filepath.Join(folder, "recordings")
	if err := os.Mkdir(copies, 0o700); err != nil {
		t.Fatal(err)
	}
	mine := []string{"notes.txt", "sliprail.db", "sliprail-2025-01-01.db", "sliprail-old.db", "recordings/notes.txt", "recordings/README"}
	for _, name := range mine {
		if err := os.WriteFile(filepath.Join(folder, name), []byte("mine"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	leftovers := []string{".sliprail-backup-ABCDEFGHIJKLMNOPQRSTUVWXYZ.tmp", "recordings/.sliprail-backup-ABCDEFGHIJKLMNOPQRSTUVWXYZ.tmp"}
	for _, name := range leftovers {
		if err := os.WriteFile(filepath.Join(folder, name), []byte("half"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	secret := filepath.Join(t.TempDir(), "secret")
	if err := errors.Join(os.WriteFile(secret, []byte("secret"), 0o600), os.Symlink(secret, filepath.Join(dir, "linked.cast"))); err != nil {
		t.Fatal(err)
	}
	for range 3 {
		if code, _, stderr := backUp(t, db, folder, "--keep", "1"); code != 0 {
			t.Fatal(stderr)
		}
	}
	for _, name := range mine {
		if text, err := os.ReadFile(filepath.Join(folder, name)); err != nil || string(text) != "mine" {
			t.Errorf("%s: %q %v", name, text, err)
		}
	}
	for _, name := range leftovers {
		if _, err := os.Lstat(filepath.Join(folder, name)); err == nil {
			t.Errorf("%s is still there", name)
		}
	}
	if names := namesIn(t, copies); slices.Contains(names, "linked.cast") {
		t.Errorf("a link was followed: %v", names)
	}
}

// A session is open, so its recording grows. The backup has it as far as it went, and all of it next time.
func TestBackupOfAnOpenSession(t *testing.T) {
	db, dir := recordedSessions(t, make([]byte, 32))
	st, err := store.Open(db)
	if err != nil {
		t.Fatal(err)
	}
	open := filepath.Join(dir, "open.cast")
	_, err = st.DB().Exec(`INSERT INTO pam_sessions (id, grant_id, target_id, target_name, protocol, user_id, user_email, status, started_at, expires_at, recording_path)
		SELECT 'open', grant_id, target_id, target_name, protocol, user_id, user_email, 'active', started_at, expires_at, ? FROM pam_sessions WHERE id = 'plain'`, open)
	if err != nil {
		t.Fatal(err)
	}
	st.Close()
	folder := t.TempDir()
	for _, text := range []string{"first", "first and second"} {
		if err := os.WriteFile(open, []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
		if code, res, stderr := backUp(t, db, folder); code != 0 || len(res.Missing) > 0 {
			t.Fatal(stderr, res)
		}
		if got, _ := os.ReadFile(filepath.Join(folder, "recordings", "open.cast")); string(got) != text {
			t.Errorf("the backup has %q, want %q", got, text)
		}
	}
}

func TestBackupToAFolderRefuses(t *testing.T) {
	db, dir := recordedSessions(t, make([]byte, 32))
	for name, c := range map[string]struct {
		args []string
		code int
		says string
	}{
		"no folder and no file":        {[]string{"--db", db}, 2, "--to"},
		"both":                         {[]string{"--db", db, "--to", t.TempDir(), "--out", filepath.Join(t.TempDir(), "x.db")}, 2, "--to"},
		"the folder of the server":     {[]string{"--db", db, "--recordings-dir", dir, "--to", filepath.Dir(dir)}, 1, "choose another folder"},
		"nothing to keep":              {[]string{"--db", db, "--to", t.TempDir(), "--keep", "0"}, 1, "at least 1"},
		"a file instead of a folder":   {[]string{"--db", db, "--to", db}, 1, "not a directory"},
		"recordings that do not exist": {[]string{"--db", db, "--recordings-dir", filepath.Join(dir, "none"), "--to", t.TempDir()}, 1, "no such file"},
	} {
		var code int
		_, stderr := captureBoth(t, func() { code = runBackup(c.args) })
		if code != c.code || !strings.Contains(stderr, c.says) {
			t.Errorf("%s: %d %q", name, code, stderr)
		}
	}
	names := namesIn(t, dir)
	if len(names) != 2 {
		t.Errorf("the recordings of the server changed: %v", names)
	}
}

// The server has lost a recording. The backup says so and still has everything else.
func TestBackupSaysWhatIsMissing(t *testing.T) {
	db, dir := recordedSessions(t, make([]byte, 32))
	if err := os.Remove(filepath.Join(dir, "plain.cast")); err != nil {
		t.Fatal(err)
	}
	code, res, stderr := backUp(t, db, t.TempDir())
	if code != 0 || !slices.Equal(res.Missing, []string{"plain"}) || !strings.Contains(stderr, "session plain is not on the server any more") || res.Recordings != 1 {
		t.Errorf("%d %+v %q", code, res, stderr)
	}
}

// Only one backup at a time writes to a folder.
func TestBackupToABusyFolder(t *testing.T) {
	db, _ := recordedSessions(t, make([]byte, 32))
	folder := t.TempDir()
	unlock, err := lockFolder(folder)
	if err != nil {
		t.Fatal(err)
	}
	if code, _, stderr := backUp(t, db, folder); code != 1 || !strings.Contains(stderr, "still running") {
		t.Errorf("%d %q", code, stderr)
	}
	unlock()
	if code, _, stderr := backUp(t, db, folder); code != 0 {
		t.Errorf("%d %q", code, stderr)
	}
}

// Recordings are encrypted all the time while backups are made. Each backup has to fit together.
func TestBackupsWhileRecordingsAreEncrypted(t *testing.T) {
	key := bytes.Repeat([]byte{3}, 32)
	db, dir := recordedSessions(t, key)
	t.Setenv("SLIPRAIL_VAULT_KEY", base64.StdEncoding.EncodeToString(key))
	st, err := store.Open(db)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	svc := pam.NewService(st, nil, false, key)
	svc.SetRecordingsDir(dir)
	svc.EncryptRecordings(true)
	text, err := os.ReadFile(filepath.Join(dir, "plain.cast"))
	if err != nil {
		t.Fatal(err)
	}
	const sessions = 60
	for i := range sessions {
		id := "s" + string(rune('a'+i/26)) + string(rune('a'+i%26))
		path := filepath.Join(dir, id+".cast")
		if err := os.WriteFile(path, text, 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := st.DB().Exec(`INSERT INTO pam_sessions (id, grant_id, target_id, target_name, protocol, user_id, user_email, status, started_at, expires_at, ended_at, recording_path, recording_sha256, recording_bytes)
			SELECT ?, grant_id, target_id, target_name, protocol, user_id, user_email, 'ended', started_at, expires_at, started_at, ?, recording_sha256, recording_bytes FROM pam_sessions WHERE id = 'plain'`, id, path); err != nil {
			t.Fatal(err)
		}
	}
	done := make(chan error, 1)
	go func() {
		done <- svc.EncryptEarlierRecordings(context.Background(), func(string, error) { time.Sleep(40 * time.Millisecond) })
	}()
	folder := t.TempDir()
	for range 3 {
		code, res, stderr := backUp(t, db, folder)
		if code != 0 || len(res.Missing) > 0 {
			t.Fatalf("%d %+v %s", code, res, stderr)
		}
	}
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	databases, _ := filepath.Glob(filepath.Join(folder, "*.db"))
	for _, database := range databases {
		if code := runRestoreCheck([]string{"--db", database, "--recordings-dir", filepath.Join(folder, "recordings"), "--require-vault-key"}); code != 0 {
			t.Errorf("%s cannot be restored", filepath.Base(database))
		}
	}
	if len(databases) != 3 {
		t.Errorf("%d copies", len(databases))
	}
}
