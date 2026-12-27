package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"maps"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"syscall"
	"time"

	"github.com/jusso-dev/sliprail/internal/audit"
	"github.com/jusso-dev/sliprail/internal/compliance"
	"github.com/jusso-dev/sliprail/internal/pam"
	"github.com/jusso-dev/sliprail/internal/store"
)

// folderBackup is a folder with copies of the database from several days, and all recordings that any of them needs.
type folderBackup struct {
	db         string // the database that the server uses
	recordings string // and its recordings
	folder     string
	keep       int
	hmacKey    []byte
}

// folderBackupResult is what a run has done.
type folderBackupResult struct {
	Database        string                   `json:"database"`
	SizeBytes       int64                    `json:"size_bytes"`
	Audit           audit.VerificationResult `json:"audit"`
	CopiesKept      int                      `json:"copies_kept"`
	CopiesDeleted   int                      `json:"copies_deleted"`
	Recordings      int                      `json:"recordings"`
	RecordingsNew   int                      `json:"recordings_new"`
	RecordingsBytes int64                    `json:"recordings_new_bytes"`
	RecordingsGone  int                      `json:"recordings_deleted"`
	Missing         []string                 `json:"missing,omitempty"`  // sessions whose recording is gone from the server too
	Problems        []string                 `json:"problems,omitempty"` // the backup is there, but someone has to look at these
}

var (
	// copyName matches the copies of the database in the folder. Everything else there stays as it is.
	copyName = regexp.MustCompile(`^sliprail-\d{4}-\d\d-\d\dT\d{6}Z\.db$`)
	// recordingName matches a recording, with the ID of its session.
	recordingName = regexp.MustCompile(`^([0-9A-Za-z-]+)(\.[0-9a-z]+\.sealed)?\.(cast|guac)$`)
	unfinished    = regexp.MustCompile(`^\.sliprail-backup-([0-9A-Z]+\.tmp|\d+)$`) // the second is a folder of store.BackupTo
)

func runBackupToFolder(db, recordings, folder string, keep int, hmacKey []byte, asJSON bool) int {
	b := folderBackup{db: db, recordings: recordings, folder: folder, keep: keep, hmacKey: hmacKey}
	res, err := b.run(context.Background())
	result := err
	if err == nil && len(res.Problems) > 0 { // the exit code says so too
		result = fmt.Errorf("the database was copied, but %s", strings.Join(res.Problems, "; "))
	}
	logBackup(db, res.Database, hmacKey, result)
	if err != nil {
		fmt.Fprintf(os.Stderr, "the backup failed: %v\n", err)
		return 1
	}
	for _, session := range res.Missing {
		fmt.Fprintf(os.Stderr, "warning: the recording of session %s is not on the server any more, so it is not in the backup either\n", session)
	}
	for _, problem := range res.Problems {
		fmt.Fprintf(os.Stderr, "problem: %s\n", problem)
	}
	if asJSON {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		_ = enc.Encode(res)
		return min(len(res.Problems), 1)
	}
	fmt.Printf("Backed up to %s: the database, with an intact audit log (%s), and %s, %d of them new or changed (%d bytes).\n",
		res.Database, count(res.Audit.TotalEvents, "event"), count(res.Recordings, "recording"), res.RecordingsNew, res.RecordingsBytes)
	copies := "copies"
	if res.CopiesKept == 1 {
		copies = "copy"
	}
	fmt.Printf("The folder has %d %s of the database now. Deleted: %d old, and %s that no copy needs any more.\n", res.CopiesKept, copies, res.CopiesDeleted, count(res.RecordingsGone, "recording"))
	return min(len(res.Problems), 1)
}

// logBackup adds the result of a backup to the audit log of the server, so that the server checks can say when the last one was. The
// backup is just as good without it, so a problem here is only a warning.
func logBackup(db, copied string, hmacKey []byte, failure error) {
	st, err := store.OpenAsItIs(db)
	if err == nil {
		defer st.Close()
		ledger := audit.NewLogger(st, hmacKey)
		if err = ledger.CheckSigningKey(context.Background()); err == nil {
			entry := audit.Entry{Action: compliance.BackupFinished, Outcome: "success", ActorEmail: "cli:backup", ActorRole: "system", Details: map[string]any{"copy": copied}}
			if failure != nil {
				entry = audit.Entry{Action: compliance.BackupFailed, Outcome: "failed", Severity: "medium", ActorEmail: "cli:backup", ActorRole: "system", Reason: failure.Error()}
			}
			_, err = ledger.Record(context.Background(), entry)
		}
	}
	if err != nil {
		fmt.Fprintf(os.Stderr, "warning: the audit log has no entry for this backup, so the server checks do not know about it: %v\n", err)
	}
}

// count writes a number with a word, such as "1 event" or "2 events".
func count[N int | int64](n N, word string) string {
	if n == 1 {
		return "1 " + word
	}
	return fmt.Sprintf("%d %ss", n, word)
}

func (b folderBackup) run(ctx context.Context) (res folderBackupResult, err error) {
	if b.keep < 1 {
		return res, errors.New("--keep must be at least 1")
	}
	if b.folder, err = filepath.Abs(b.folder); err != nil {
		return res, err
	}
	copies := filepath.Join(b.folder, "recordings")
	if err := os.MkdirAll(copies, 0o700); err != nil {
		return res, err
	}
	if same, err := sameFolder(copies, b.recordings); err != nil {
		return res, err
	} else if same {
		return res, fmt.Errorf("%s is where the server keeps its recordings, so choose another folder", b.folder)
	}
	unlock, err := lockFolder(b.folder)
	if err != nil {
		return res, err
	}
	defer unlock()
	for _, dir := range []string{b.folder, copies} { // what an earlier run left behind when it was interrupted
		entries, err := os.ReadDir(dir)
		if err != nil {
			return res, err
		}
		for _, entry := range entries {
			if unfinished.MatchString(entry.Name()) {
				if err := os.RemoveAll(filepath.Join(dir, entry.Name())); err != nil {
					return res, err
				}
			}
		}
	}
	if err := b.sameServer(ctx); err != nil {
		return res, err
	}

	// A recording can be encrypted while this runs. Then the original is gone, and only the copy from before fits to the database, or
	// the database that comes next. So the recordings come first and last, and the database once more if it does not fit.
	newOnes, problems, onServer := map[string]int64{}, map[string]string{}, 0
	var open map[string]bool
	copyRecordings := func() error {
		var err error
		if open, err = b.openDesktops(ctx); err != nil {
			return err
		}
		onServer = 0
		return eachFile(b.recordings, func(name string, info fs.FileInfo) error {
			if !recordingName.MatchString(name) {
				return nil
			}
			onServer++
			if open[name] {
				return nil
			}
			size, err := copyIfChanged(filepath.Join(b.recordings, name), filepath.Join(copies, name), info)
			if size >= 0 {
				newOnes[name] = size
			}
			var bad recordingError
			if errors.As(err, &bad) { // one bad recording must not stop the backup of all the rest
				problems[name] = bad.Error()
				return nil
			}
			return err
		})
	}
	if err := copyRecordings(); err != nil {
		return res, err
	}
	for try := 1; ; try++ {
		started := time.Now().UTC()
		res.Database = filepath.Join(b.folder, "sliprail-"+started.Format("2006-01-02T150405Z")+".db")
		if res.Audit, res.SizeBytes, err = backupDatabase(ctx, b.db, res.Database, true, b.hmacKey); err != nil {
			return res, err
		}
		if err := copyRecordings(); err != nil {
			return res, err
		}
		var changed []string
		if changed, res.Missing, err = b.unfit(ctx, res.Database, copies, open); err != nil {
			return res, err
		}
		if try == 5 { // trying again does not help, and a copy of the database is worth more than none
			for _, id := range changed {
				problems[id] = "the recording of session " + id + " is not the one that the database describes"
			}
		}
		if len(changed) == 0 || try == 5 {
			break
		}
		if err := os.Remove(res.Database); err != nil {
			return res, err
		}
		time.Sleep(time.Until(started.Add(time.Second))) // for another name
	}
	for _, size := range newOnes {
		res.RecordingsBytes += size
	}
	res.RecordingsNew = len(newOnes)
	if onServer == 0 && len(res.Missing) > 0 {
		problems[""] = b.recordings + " has no recordings. Is its disk mounted?"
	}
	for _, name := range slices.Sorted(maps.Keys(problems)) {
		res.Problems = append(res.Problems, problems[name])
	}
	return b.cleanUp(ctx, copies, res)
}

// openDesktops returns the recordings of remote desktops that are still open, or were until a moment ago, so that they have no hash
// yet. guacd writes them without encryption, and Sliprail
// encrypts them at the end. So the next backup has them, and nobody can read them in this one.
func (b folderBackup) openDesktops(ctx context.Context) (map[string]bool, error) {
	st, err := store.OpenForBackup(b.db)
	if err != nil {
		return nil, err
	}
	defer st.Close()
	rows, err := st.DB().QueryContext(ctx, `SELECT recording_path FROM pam_sessions WHERE protocol = ? AND recording_path != ''
		AND (status = ? OR recording_sha256 = '' AND ended_at >= ?)`, pam.ProtocolRDP, pam.SessionActive, store.FormatTime(time.Now().Add(-5*time.Minute)))
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	names := map[string]bool{}
	for rows.Next() {
		var path string
		if err := rows.Scan(&path); err != nil {
			return nil, err
		}
		names[filepath.Base(path)] = true
	}
	return names, rows.Err()
}

// unfit compares the recordings with a copy of the database. A recording that has changed since belongs to a later one.
func (b folderBackup) unfit(ctx context.Context, database, copies string, open map[string]bool) (changed, missing []string, err error) {
	st, err := store.OpenSnapshotReadOnly(database)
	if err != nil {
		return nil, nil, err
	}
	defer st.Close()
	var version int // the server can still run the version before this one
	if err := st.DB().QueryRowContext(ctx, `SELECT COALESCE(MAX(version), 0) FROM schema_migrations`).Scan(&version); err != nil {
		return nil, nil, err
	}
	rows, err := st.DB().QueryContext(ctx, `SELECT id, status, recording_path, `+recordingKeyColumn(version)+`, recording_bytes FROM pam_sessions WHERE recording_path != ''`)
	if err != nil {
		return nil, nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var id, status, path, key string
		var size int64
		if err := rows.Scan(&id, &status, &path, &key, &size); err != nil {
			return nil, nil, err
		}
		name := filepath.Base(path)
		info, err := os.Lstat(filepath.Join(copies, name))
		_, original := os.Lstat(filepath.Join(b.recordings, name))
		switch {
		case status == string(pam.SessionActive) || open[name]: // it grows, but if it was encrypted since, the copy can end too early
			if original != nil && b.hasAnother(id, name) {
				changed = append(changed, id)
			}
		case err == nil && (key != "" || size == 0 || info.Size() == size):
		case err != nil && original != nil && !b.hasAnother(id, name):
			missing = append(missing, id)
		default:
			changed = append(changed, id)
		}
	}
	return changed, missing, rows.Err()
}

// hasAnother reports whether the server has the recording of a session under another name by now.
func (b folderBackup) hasAnother(session, name string) bool {
	found := false
	_ = eachFile(b.recordings, func(other string, _ fs.FileInfo) error {
		m := recordingName.FindStringSubmatch(other)
		found = found || m != nil && m[1] == session && other != name
		return nil
	})
	return found
}

// cleanUp deletes the oldest copies of the database, and the recordings that none of the others needs. So a recording that was
// deleted on the server for good leaves the backup together with the last copy of the database that still had it.
func (b folderBackup) cleanUp(ctx context.Context, copies string, res folderBackupResult) (folderBackupResult, error) {
	var databases, others []string
	needed, known := map[string]bool{}, map[string]bool{}
	if err := eachFile(b.folder, func(name string, _ fs.FileInfo) error {
		switch {
		case copyName.MatchString(name) && name <= filepath.Base(res.Database):
			databases = append(databases, name)
		case strings.HasSuffix(name, ".db"): // made by hand, or with a clock that was ahead. They stay, with their recordings
			others = append(others, name)
		}
		return nil
	}); err != nil {
		return res, err
	}
	for _, name := range others {
		_ = recordingsOf(ctx, filepath.Join(b.folder, name), needed, map[string]bool{}) // it can be anything
	}
	slices.Sort(databases) // the names begin with the time
	for ; len(databases) > b.keep; databases = databases[1:] {
		_ = recordingsOf(ctx, filepath.Join(b.folder, databases[0]), map[string]bool{}, known)
		if err := os.Remove(filepath.Join(b.folder, databases[0])); err != nil {
			return res, err
		}
		res.CopiesDeleted++
	}
	res.CopiesKept = len(databases)

	for _, name := range databases {
		if err := recordingsOf(ctx, filepath.Join(b.folder, name), needed, known); err != nil {
			return res, fmt.Errorf("%s cannot be read, so no recording is deleted: %w", name, err)
		}
	}
	err := eachFile(copies, func(name string, _ fs.FileInfo) error {
		m := recordingName.FindStringSubmatch(name)
		if m == nil || !known[m[1]] { // not of this server
			return nil
		}
		if _, err := os.Lstat(filepath.Join(b.recordings, name)); needed[name] || !errors.Is(err, os.ErrNotExist) {
			res.Recordings++
			return nil
		}
		res.RecordingsGone++
		return os.Remove(filepath.Join(copies, name))
	})
	return res, err
}

// sameServer refuses a folder with the backups of another database, because they would push each other out. That can also be a new,
// empty database, which the server makes if its disk is not mounted. The first event of the audit log never changes.
func (b folderBackup) sameServer(ctx context.Context) error {
	var newest string
	if err := eachFile(b.folder, func(name string, _ fs.FileInfo) error {
		if copyName.MatchString(name) {
			newest = max(newest, name)
		}
		return nil
	}); err != nil || newest == "" {
		return err
	}
	first := func(open func(string) (*store.Store, error), path string) (hash string, err error) {
		st, err := open(path)
		if err != nil {
			return "", err
		}
		defer st.Close()
		err = st.DB().QueryRowContext(ctx, `SELECT COALESCE((SELECT event_hash FROM audit_events ORDER BY seq LIMIT 1), '')`).Scan(&hash)
		return hash, err
	}
	theirs, err := first(store.OpenSnapshotReadOnly, filepath.Join(b.folder, newest))
	if err != nil || theirs == "" {
		return nil // cleanUp says so if it cannot be read
	}
	ours, err := first(store.OpenForBackup, b.db)
	if err == nil && ours != theirs {
		err = fmt.Errorf("%s has the backups of another database. Is the disk of the server mounted? If this is another server, choose another folder", b.folder)
	}
	return err
}

// recordingsOf adds the names of the recordings that a copy of the database has, and the IDs of all its sessions.
func recordingsOf(ctx context.Context, database string, names, sessions map[string]bool) error {
	st, err := store.OpenSnapshotReadOnly(database)
	if err != nil {
		return err
	}
	defer st.Close()
	rows, err := st.DB().QueryContext(ctx, `SELECT id, recording_path FROM pam_sessions`)
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		var id, path string
		if err := rows.Scan(&id, &path); err != nil {
			return err
		}
		sessions[id] = true
		if path != "" {
			names[filepath.Base(path)] = true
		}
	}
	return rows.Err()
}

// eachFile calls do for every regular file in a folder. A file that disappears meanwhile is left out.
func eachFile(dir string, do func(name string, info fs.FileInfo) error) error {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return err
	}
	for _, entry := range entries {
		info, err := entry.Info()
		if errors.Is(err, os.ErrNotExist) || err == nil && !info.Mode().IsRegular() {
			continue
		}
		if err != nil {
			return err
		}
		if err := do(entry.Name(), info); err != nil {
			return err
		}
	}
	return nil
}

// recordingError is about one recording on the server, and not about the backup folder.
type recordingError struct{ error }

// source remembers that reading failed, and not writing.
type source struct {
	io.Reader
	err error
}

func (s *source) Read(p []byte) (int, error) {
	n, err := s.Reader.Read(p)
	if err != nil && err != io.EOF {
		s.err = err
	}
	return n, err
}

// copyIfChanged copies a file if the copy has another size or time. It returns the size, or -1 if there was nothing to copy.
// Recordings only ever grow. So a copy that the file does not begin with stays, because the file was damaged since.
func copyIfChanged(from, to string, info fs.FileInfo) (int64, error) {
	there, err := os.Lstat(to)
	exists := err == nil && there.Mode().IsRegular()
	if exists && there.Size() == info.Size() && there.ModTime().Sub(info.ModTime()).Abs() < 2*time.Second { // some file systems keep only that
		return -1, nil
	}
	in, err := os.Open(from)
	if errors.Is(err, os.ErrNotExist) { // deleted, or encrypted under another name
		return -1, nil
	}
	if err != nil {
		return -1, recordingError{err}
	}
	defer in.Close()
	if exists {
		if same, err := beginsWith(in, to); err != nil {
			return -1, err
		} else if !same {
			return -1, recordingError{fmt.Errorf("%s is damaged, or was changed. The backup still has the copy from before", from)}
		}
		if there.Size() == info.Size() {
			return -1, os.Chtimes(to, time.Time{}, info.ModTime())
		}
		if _, err := in.Seek(0, io.SeekStart); err != nil {
			return -1, recordingError{err}
		}
	}
	tmp := filepath.Join(filepath.Dir(to), ".sliprail-backup-"+rand.Text()+".tmp")
	out, err := os.OpenFile(tmp, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		return -1, err
	}
	defer os.Remove(tmp)
	text := &source{Reader: io.LimitReader(in, info.Size())} // a recording in progress grows meanwhile
	size, err := io.Copy(out, text)
	if err = errors.Join(err, out.Sync(), out.Close()); text.err != nil {
		return -1, recordingError{fmt.Errorf("%s: %w", from, text.err)}
	} else if err != nil {
		return -1, err
	}
	if size == info.Size() { // otherwise the next run copies it again
		if err := os.Chtimes(tmp, time.Time{}, info.ModTime()); err != nil {
			return -1, err
		}
	}
	return size, os.Rename(tmp, to)
}

// beginsWith reports whether a file on the server begins with all of its copy.
func beginsWith(in io.Reader, copied string) (bool, error) {
	f, err := os.Open(copied)
	if err != nil {
		return false, err
	}
	defer f.Close()
	a, b := make([]byte, 256<<10), make([]byte, 256<<10)
	for {
		n, err := io.ReadFull(f, a)
		if n > 0 {
			if _, inErr := io.ReadFull(in, b[:n]); inErr != nil || !bytes.Equal(a[:n], b[:n]) {
				return false, nil
			}
		}
		if err == io.EOF || err == io.ErrUnexpectedEOF {
			return true, nil
		}
		if err != nil {
			return false, err
		}
	}
}

func sameFolder(a, b string) (bool, error) {
	x, err := os.Stat(a)
	if err != nil {
		return false, err
	}
	y, err := os.Stat(b)
	if err != nil {
		return false, err
	}
	return os.SameFile(x, y), nil
}

// lockFolder makes sure that only one backup at a time writes to a folder.
func lockFolder(dir string) (unlock func(), err error) {
	f, err := os.Open(dir)
	if err != nil {
		return nil, err
	}
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		_ = f.Close()
		return nil, fmt.Errorf("another backup to %s is still running", dir)
	}
	return func() { _ = f.Close() }, nil
}
