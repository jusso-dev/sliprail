package pam

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/jusso-dev/sliprail/internal/audit"
	"github.com/jusso-dev/sliprail/internal/store"
)

// PruneResult summarises a governed recording retention cleanup run.
type PruneResult struct {
	OlderThanDays    int    `json:"older_than_days"`
	CutoffTimestamp  string `json:"cutoff_timestamp"`
	DryRun           bool   `json:"dry_run"`
	EligibleSessions int    `json:"eligible_sessions"`
	PrunedSessions   int    `json:"pruned_sessions"`
	SkippedUnsafe    int    `json:"skipped_unsafe,omitempty"`
	BytesReclaimed   int64  `json:"bytes_reclaimed"`
}

// PruneRecordings removes expired .cast session recording files older than olderThanDays for closed sessions
// while retaining each session's historical SHA-256 digest and audit trail in SQLite.
// Refuses retention windows shorter than 7 days unless force is true, and never touches active sessions.
func (s *Service) PruneRecordings(ctx context.Context, olderThanDays int, dryRun, force bool, actorEmail string) (PruneResult, error) {
	if olderThanDays < 1 {
		return PruneResult{}, errors.New("older_than_days must be at least 1")
	}
	if olderThanDays < 7 && !force {
		return PruneResult{}, errors.New("retention window under 7 days requires explicit force override (ISM safeguard)")
	}
	if actorEmail == "" {
		actorEmail = "cli:prune-recordings"
	}

	cutoff := s.nowUTC().Add(-time.Duration(olderThanDays) * 24 * time.Hour)
	cutoffStr := store.FormatTime(cutoff)

	rows, err := s.db.QueryContext(ctx, `
		SELECT id, recording_path, recording_bytes
		FROM pam_sessions
		WHERE status != 'active'
		  AND recording_path != ''
		  AND ended_at != ''
		  AND ended_at <= ?
		ORDER BY ended_at ASC`, cutoffStr)
	if err != nil {
		return PruneResult{}, fmt.Errorf("query prunable recordings: %w", err)
	}

	type candidate struct {
		id    string
		path  string
		bytes int64
	}
	var candidates []candidate
	for rows.Next() {
		var c candidate
		if scanErr := rows.Scan(&c.id, &c.path, &c.bytes); scanErr != nil {
			rows.Close()
			return PruneResult{}, fmt.Errorf("scan prunable recording: %w", scanErr)
		}
		candidates = append(candidates, c)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return PruneResult{}, err
	}

	res := PruneResult{
		OlderThanDays:    olderThanDays,
		CutoffTimestamp:  cutoffStr,
		DryRun:           dryRun,
		EligibleSessions: len(candidates),
	}

	if !dryRun && len(candidates) > 0 {
		if err := s.canSave(ctx); err != nil {
			return res, fmt.Errorf("nothing was deleted, because the log could not say so: %w", err)
		}
	}
	var problems []error
	for _, c := range candidates {
		if s.recordingsDir != "" && !recordingPathWithinDir(s.recordingsDir, c.path) {
			res.SkippedUnsafe++
			if !dryRun && s.audit != nil {
				_, _ = s.audit.Record(ctx, audit.Entry{
					Action:     "recordings.prune_path_rejected",
					Outcome:    "refused",
					Severity:   "high",
					ActorEmail: actorEmail,
					ActorRole:  "system",
					SessionID:  c.id,
					Reason:     "Refused to prune session recording path outside configured recordings storage root",
					Details: map[string]any{
						"recording_path": c.path,
					},
				})
			}
			continue
		}

		var fileSize int64
		if info, statErr := os.Lstat(c.path); statErr == nil {
			if !info.Mode().IsRegular() {
				res.SkippedUnsafe++
				if !dryRun && s.audit != nil {
					_, _ = s.audit.Record(ctx, audit.Entry{
						Action:     "recordings.prune_path_rejected",
						Outcome:    "refused",
						Severity:   "high",
						ActorEmail: actorEmail,
						ActorRole:  "system",
						SessionID:  c.id,
						Reason:     "Refused to prune non-regular session recording path",
						Details: map[string]any{
							"recording_path": c.path,
						},
					})
				}
				continue
			}
			fileSize = info.Size()
		} else if !errors.Is(statErr, os.ErrNotExist) {
			res.SkippedUnsafe++
			continue
		} else if c.bytes > 0 {
			fileSize = c.bytes
		}

		if dryRun {
			res.BytesReclaimed += fileSize
			continue
		}

		files := []string{c.path}
		if ext := filepath.Ext(c.path); strings.HasSuffix(strings.TrimSuffix(c.path, ext), sealedSuffix) { // a crash can have left the plain file
			files = append(files, filepath.Join(filepath.Dir(c.path), c.id+ext))
		}
		var stays error
		for _, file := range files {
			if err := os.Remove(file); err != nil && !errors.Is(err, os.ErrNotExist) {
				stays = errors.Join(stays, err)
			}
		}
		if stays != nil { // the session keeps its path, so that the next run tries again
			problems = append(problems, fmt.Errorf("the recording of session %s could not be deleted: %w", c.id, stays))
			continue
		}
		if _, updErr := s.db.ExecContext(ctx, `UPDATE pam_sessions SET recording_path = '', recording_key = '' WHERE id = ?`, c.id); updErr != nil {
			problems = append(problems, fmt.Errorf("clear recording_path for session %s: %w", c.id, updErr))
			break // the log must still say what was deleted before
		}
		res.PrunedSessions++
		res.BytesReclaimed += fileSize
	}

	if !dryRun && res.PrunedSessions > 0 && s.audit != nil {
		_, _ = s.audit.Record(ctx, audit.Entry{
			Action:     "recordings.pruned",
			Outcome:    "success",
			Severity:   "medium",
			ActorEmail: actorEmail,
			ActorRole:  "system",
			Reason:     fmt.Sprintf("Pruned %d session recording(s) older than %d days", res.PrunedSessions, olderThanDays),
			Details: map[string]any{
				"older_than_days":  olderThanDays,
				"cutoff_timestamp": cutoffStr,
				"pruned_sessions":  res.PrunedSessions,
				"skipped_unsafe":   res.SkippedUnsafe,
				"bytes_reclaimed":  res.BytesReclaimed,
			},
		})
	}

	return res, errors.Join(problems...)
}

// recordingPathWithinDir enforces symlink-aware storage containment before deleting any recording file.
// Sliprail never creates symlinked recordings or symlinked storage roots, so any symlink entry or
// unresolvable/escaping path is refused fail-closed.
func recordingPathWithinDir(dir, filePath string) bool {
	if strings.TrimSpace(dir) == "" || strings.TrimSpace(filePath) == "" {
		return false
	}
	absDir, err1 := filepath.Abs(dir)
	absFile, err2 := filepath.Abs(filePath)
	if err1 != nil || err2 != nil {
		return false
	}
	dirInfo, dirErr := os.Lstat(absDir)
	if dirErr != nil || dirInfo.Mode()&os.ModeSymlink != 0 || !dirInfo.IsDir() {
		return false
	}
	if linfo, lerr := os.Lstat(absFile); lerr == nil {
		if !linfo.Mode().IsRegular() {
			return false
		}
	} else if !errors.Is(lerr, os.ErrNotExist) {
		return false
	}
	realDir, err := filepath.EvalSymlinks(absDir)
	if err != nil {
		return false
	}
	realFile, err := filepath.EvalSymlinks(absFile)
	if err != nil {
		if !errors.Is(err, os.ErrNotExist) {
			return false
		}
		realParent, pErr := filepath.EvalSymlinks(filepath.Dir(absFile))
		if pErr != nil {
			return false
		}
		realFile = filepath.Join(realParent, filepath.Base(absFile))
	}
	rel, err := filepath.Rel(realDir, realFile)
	if err != nil {
		return false
	}
	return rel != "." && rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator)) && !filepath.IsAbs(rel)
}

// canSave tries to save something small and removes it again. A recording must not be deleted if the log cannot say so.
func (s *Service) canSave(ctx context.Context) error {
	const key = "disk_check"
	_, err := s.db.ExecContext(ctx, `INSERT INTO system_settings (key, value_json, updated_by, updated_at) VALUES (?, ?, 'system', '')
		ON CONFLICT(key) DO UPDATE SET value_json = excluded.value_json`, key, `"`+strings.Repeat("0", 128<<10)+`"`)
	if err == nil {
		_, err = s.db.ExecContext(ctx, `DELETE FROM system_settings WHERE key = ?`, key)
	}
	return err
}
