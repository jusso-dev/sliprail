package pam

import (
	"context"
	"crypto/rand"
	"database/sql"
	"errors"
	"fmt"
	"io"
	"log"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/jusso-dev/sliprail/internal/broker"
	"github.com/jusso-dev/sliprail/internal/recfile"
	"github.com/jusso-dev/sliprail/internal/store"
)

// EncryptRecordings turns the encryption of new recordings on or off. It is on if there is a vault key. Each recording has a key
// of its own, which only the vault key opens. Earlier recordings stay as they are, and both kinds can be read.
func (s *Service) EncryptRecordings(on bool) { s.encryptRecordings = on }

// NewRecordingKey returns a key for the recording of a session, and what the database keeps of it. Both are empty if
// recordings are not encrypted.
func (s *Service) NewRecordingKey(session string) (key []byte, sealed string, err error) {
	if !s.encryptRecordings {
		return nil, "", nil
	}
	if s.recordingKeys == nil {
		return nil, "", errors.New("there is no vault key to encrypt recordings with")
	}
	return s.recordingKeys.New(session)
}

// OpenRecording opens the recording of a session. Close it afterwards.
func (s *Service) OpenRecording(ses PAMSession) (*recfile.Reader, error) {
	r, err := s.openRecording(ses.RecordingPath, ses.ID, ses.RecordingKey)
	if errors.Is(err, os.ErrNotExist) { // it may have been encrypted since the session was read
		if now, e := s.GetSession(context.Background(), ses.ID); e == nil && now.RecordingPath != "" && now.RecordingPath != ses.RecordingPath && (s.recordingsDir == "" || recordingPathWithinDir(s.recordingsDir, now.RecordingPath)) {
			return s.openRecording(now.RecordingPath, now.ID, now.RecordingKey)
		}
	}
	return r, err
}

func (s *Service) openRecording(path, session, sealed string) (*recfile.Reader, error) {
	if sealed == "" {
		return recfile.Open(path, nil)
	}
	if s.recordingKeys == nil {
		return nil, recfile.ErrNoKey
	}
	key, err := s.recordingKeys.Open(session, sealed)
	if err != nil {
		return nil, err
	}
	return recfile.Open(path, key)
}

// sealedSuffix marks the encrypted copy of a recording that was not encrypted at first.
const sealedSuffix = ".sealed"

// sealedPath names a copy that no other process writes to.
func sealedPath(path string) string {
	ext := filepath.Ext(path)
	return strings.TrimSuffix(path, ext) + "." + strings.ToLower(rand.Text()[:8]) + sealedSuffix + ext
}

// EncryptFinishedRecording encrypts a recording that something else wrote, such as guacd for a remote desktop, or an earlier
// version. The session must have ended. The file without encryption is deleted only once the copy has been read again and the
// database knows its key. Another process can do the same at the same time, and then one of them has nothing to do.
func (s *Service) EncryptFinishedRecording(ctx context.Context, sessionID string) error {
	err := s.encryptFinishedRecording(ctx, sessionID)
	if err != nil && !errors.Is(err, errPlainFileStays) {
		if now, e := s.GetSession(ctx, sessionID); e == nil && now.RecordingKey != "" {
			return nil
		}
	}
	return err
}

// errPlainFileStays means that a recording is encrypted, but can still be read without a key.
var errPlainFileStays = errors.New("the recording is encrypted, but the file without encryption is still there")

func (s *Service) encryptFinishedRecording(ctx context.Context, sessionID string) error {
	ses, err := s.GetSession(ctx, sessionID)
	if err != nil {
		return err
	}
	if !s.encryptRecordings || ses.RecordingPath == "" || ses.RecordingKey != "" {
		return nil
	}
	if ses.Status == SessionActive {
		return errors.New("the session is still open")
	}
	if s.recordingsDir != "" && !recordingPathWithinDir(s.recordingsDir, ses.RecordingPath) {
		return errors.New("the recording is outside the recordings folder")
	}
	want, _, err := s.hashRecording(ses.RecordingPath, ses.ID, "")
	if err != nil {
		return fmt.Errorf("read the recording: %w", err)
	}
	if ses.RecordingSHA256 != "" && want != ses.RecordingSHA256 {
		return fmt.Errorf("%w, so it stays as it is", recfile.ErrChanged)
	}
	key, sealed, err := s.NewRecordingKey(ses.ID)
	if err != nil {
		return err
	}
	path := sealedPath(ses.RecordingPath)
	if err := encryptInto(path, ses.RecordingPath, key); err != nil {
		return fmt.Errorf("encrypt the recording: %w", err)
	}
	if got, _, err := s.hashRecording(path, ses.ID, sealed); err != nil || got != want {
		_ = os.Remove(path)
		return fmt.Errorf("the encrypted copy cannot be read again: %w", errors.Join(err, recfile.ErrChanged))
	}
	err = s.saveForGood(ctx, func(ctx context.Context, conn *sql.Conn) error {
		// If the vault key was changed meanwhile, this key is sealed with the old one, and nobody could open the recording again.
		if err := broker.CheckVaultKeyIn(ctx, conn, s.ticketSecret); err != nil {
			return err
		}
		return changeOne(conn.ExecContext(ctx, `UPDATE pam_sessions SET recording_path = ?, recording_key = ? WHERE id = ? AND recording_path = ? AND recording_key = ''`,
			path, sealed, ses.ID, ses.RecordingPath))
	})
	if err != nil {
		_ = os.Remove(path)
		return fmt.Errorf("save the key of the recording: %w", err)
	}
	if _, err := os.Lstat(path); err != nil { // a server that has just started took it for a leftover
		undo := s.saveForGood(ctx, func(ctx context.Context, conn *sql.Conn) error {
			return changeOne(conn.ExecContext(ctx, `UPDATE pam_sessions SET recording_path = ?, recording_key = '' WHERE id = ? AND recording_path = ?`, ses.RecordingPath, ses.ID, path))
		})
		return errors.Join(errors.New("the encrypted copy has gone, so the recording stays as it is"), undo)
	}
	if err := os.Remove(ses.RecordingPath); err != nil && !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("%w: %w", errPlainFileStays, err)
	}
	return nil
}

// changeOne reports an error if a change did not find its session as expected.
func changeOne(res sql.Result, err error) error {
	if err != nil {
		return err
	}
	if n, err := res.RowsAffected(); err != nil || n != 1 {
		return errors.Join(errors.New("the session has changed meanwhile"), err)
	}
	return nil
}

// saveForGood makes a change that is on the disk when it returns. Otherwise a power cut could undo it after the plain file is gone.
// Nobody else can change the database while it runs.
func (s *Service) saveForGood(ctx context.Context, change func(ctx context.Context, conn *sql.Conn) error) error {
	ctx = context.WithoutCancel(ctx) // the driver can report that a change was cancelled which is already on the disk
	conn, err := s.db.Conn(ctx)
	if err != nil {
		return err
	}
	defer conn.Close()
	if _, err := conn.ExecContext(ctx, `PRAGMA synchronous = FULL`); err != nil {
		return err
	}
	defer func() { _, _ = conn.ExecContext(ctx, `PRAGMA synchronous = NORMAL`) }()
	if _, err := conn.ExecContext(ctx, `BEGIN IMMEDIATE`); err != nil {
		return err
	}
	if err := change(ctx, conn); err != nil {
		_, _ = conn.ExecContext(ctx, `ROLLBACK`)
		return err
	}
	if _, err := conn.ExecContext(ctx, `COMMIT`); err != nil {
		_, _ = conn.ExecContext(ctx, `ROLLBACK`)
		return err
	}
	return nil
}

func encryptInto(path, from string, key []byte) error {
	r, err := recfile.Open(from, nil)
	if err != nil {
		return err
	}
	defer r.Close()
	w, err := recfile.Create(path, key)
	if err != nil {
		return err
	}
	_, err = io.CopyBuffer(w, r, make([]byte, 256<<10))
	if err = errors.Join(err, w.Close(), syncDir(filepath.Dir(path))); err != nil {
		_ = os.Remove(path)
	}
	return err
}

// syncDir makes sure that a new file is still there after a power cut.
func syncDir(dir string) error {
	d, err := os.Open(dir)
	if err != nil {
		return err
	}
	return errors.Join(d.Sync(), d.Close())
}

// EncryptInterrupted encrypts the remote desktop recordings of the last days that are not encrypted yet, because the server stopped
// before it was done with them. Recordings from earlier versions are left to EncryptEarlierRecordings.
func (s *Service) EncryptInterrupted(ctx context.Context) {
	if !s.encryptRecordings {
		return
	}
	const lookBack = 7 * 24 * time.Hour
	ids, err := s.notEncrypted(ctx, `AND recording_path LIKE '%.guac' AND ended_at >= '`+store.FormatTime(s.nowUTC().Add(-lookBack))+`'`)
	if err != nil {
		log.Printf("recordings that are not encrypted yet: %v", err)
		return
	}
	for _, id := range ids {
		if ctx.Err() != nil {
			return
		}
		if err := s.EncryptFinishedRecording(ctx, id); err != nil {
			log.Printf("session %s: the recording is not encrypted: %v", id, err)
		}
	}
}

// EncryptEarlierRecordings encrypts the recordings that are not yet, one after the other. It calls done after each.
func (s *Service) EncryptEarlierRecordings(ctx context.Context, done func(session string, err error)) error {
	ids, err := s.notEncrypted(ctx, "")
	if err != nil {
		return err
	}
	for _, id := range ids {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		done(id, s.EncryptFinishedRecording(ctx, id))
	}
	return nil
}

// notEncrypted lists the finished sessions with a recording that is not encrypted.
func (s *Service) notEncrypted(ctx context.Context, and string) (ids []string, err error) {
	rows, err := s.db.QueryContext(ctx, `SELECT id FROM pam_sessions WHERE status != 'active' AND recording_path != '' AND recording_key = '' `+and+` ORDER BY started_at`)
	if err != nil {
		return nil, fmt.Errorf("find recordings that are not encrypted: %w", err)
	}
	defer rows.Close()
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		ids = append(ids, id)
	}
	return ids, rows.Err()
}

// findMovedRecordings corrects the path of recordings that are now in the recordings folder, for example after a restore on another
// server. Any other path outside the folder stays, and is refused when somebody wants to open it.
func (s *Service) findMovedRecordings(ctx context.Context) {
	rows, err := s.db.QueryContext(ctx, `SELECT id, recording_path, recording_key, recording_sha256 FROM pam_sessions WHERE recording_path != ''`)
	if err != nil {
		log.Printf("recordings that were moved: %v", err)
		return
	}
	type found struct{ path, now, key, sha string }
	moved := map[string]found{}
	for rows.Next() {
		var id, path, key, sha string
		if err := rows.Scan(&id, &path, &key, &sha); err != nil {
			break
		}
		now := filepath.Join(s.recordingsDir, filepath.Base(path))
		if filepath.Dir(path) == filepath.Clean(s.recordingsDir) || !strings.HasPrefix(filepath.Base(path), id+".") {
			continue
		}
		if info, err := os.Lstat(now); err == nil && info.Mode().IsRegular() {
			moved[id] = found{path, now, key, sha}
		}
	}
	rows.Close()
	changed := 0
	for id, f := range moved {
		if _, err := os.Lstat(f.path); err == nil && f.sha != "" { // it is still there too, so this can be an older or a damaged copy
			if got, _, err := s.hashRecording(f.now, id, f.key); err != nil || got != f.sha {
				log.Printf("%s is not the recording of session %s, so %s is still used", f.now, id, f.path)
				continue
			}
		}
		if _, err := s.db.ExecContext(ctx, `UPDATE pam_sessions SET recording_path = ? WHERE id = ? AND recording_path = ?`, f.now, id, f.path); err != nil {
			log.Printf("recordings that were moved: %v", err)
			return
		}
		changed++
	}
	if changed > 0 {
		log.Printf("%d recordings were moved to %s, and are found there now", changed, s.recordingsDir)
	}
}

// removeLeftovers deletes files that a crash left behind while a recording was being encrypted: the original, if the database
// already has the encrypted copy, and otherwise the copy. It deletes one of the two only if the other is there, and never a file
// of a session that this database does not know, because the database can be the wrong one, or an older one.
func (s *Service) removeLeftovers(ctx context.Context) {
	copies, _ := filepath.Glob(filepath.Join(s.recordingsDir, "*"+sealedSuffix+".*"))
	for _, path := range copies {
		if err := s.removeLeftover(ctx, path); err != nil {
			log.Printf("recordings that a crash left behind: %v", err)
		}
	}
}

func (s *Service) removeLeftover(ctx context.Context, path string) error {
	ext := filepath.Ext(path)
	session, _, _ := strings.Cut(filepath.Base(path), ".")
	original := filepath.Join(filepath.Dir(path), session+ext)
	if _, err := os.Lstat(original); err != nil {
		return nil
	}
	ses, err := s.GetSession(ctx, session)
	if errors.Is(err, ErrSessionNotFound) {
		return nil
	}
	if err != nil {
		return err
	}
	name := filepath.Base(path)
	switch base := filepath.Base(ses.RecordingPath); base { // the folder can have another name by now
	case name: // the copy is in use. The original goes only if the copy really is the same recording
		got, _, err := s.hashRecording(path, ses.ID, ses.RecordingKey)
		if err != nil || got != ses.RecordingSHA256 {
			return fmt.Errorf("%s cannot be read, so %s stays: %w", name, filepath.Base(original), errors.Join(err, recfile.ErrChanged))
		}
		log.Printf("deleting %s, because %s is the same recording, encrypted", filepath.Base(original), name)
		return os.Remove(original)
	case filepath.Base(original):
		if got, _, err := s.hashRecording(original, ses.ID, ""); ses.RecordingSHA256 != "" && (err != nil || got != ses.RecordingSHA256) {
			return fmt.Errorf("%s is not what was recorded, so %s stays: %w", base, name, errors.Join(err, recfile.ErrChanged))
		}
		return s.removeUnusedCopy(ctx, path, ses)
	}
	return nil
}

// removeUnusedCopy deletes a copy that nobody has saved the key of. Another process can be about to do that, so it waits for the
// database, and that process looks for its copy afterwards.
func (s *Service) removeUnusedCopy(ctx context.Context, path string, ses PAMSession) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	var key string
	if err := tx.QueryRowContext(ctx, `SELECT recording_key FROM pam_sessions WHERE id = ?`, ses.ID).Scan(&key); err != nil || key != "" {
		return err
	}
	log.Printf("deleting %s, an encrypted copy that was not finished", filepath.Base(path))
	return os.Remove(path)
}
