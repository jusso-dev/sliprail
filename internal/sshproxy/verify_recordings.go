package sshproxy

import (
	"errors"
	"net/http"
	"os"
	"strings"

	"github.com/jusso-dev/sliprail/internal/api"
	"github.com/jusso-dev/sliprail/internal/audit"
	"github.com/jusso-dev/sliprail/internal/auth"
	"github.com/jusso-dev/sliprail/internal/pam"
	"github.com/jusso-dev/sliprail/internal/store"
)

// RecordingSweepFinding describes one missing, corrupted, or path-escaped recording detected during a sweep.
type RecordingSweepFinding struct {
	SessionID      string `json:"session_id"`
	TargetName     string `json:"target_name"`
	UserEmail      string `json:"user_email"`
	StartedAt      string `json:"started_at"`
	Status         string `json:"status"` // missing | corrupted | path_rejected
	ExpectedSHA256 string `json:"expected_sha256,omitempty"`
	ActualSHA256   string `json:"actual_sha256,omitempty"`
	Detail         string `json:"detail"`
}

// RecordingSweepReport summarises an on-demand cryptographic SHA-256 verification sweep across all recorded sessions.
type RecordingSweepReport struct {
	CheckedAt       string                  `json:"checked_at"`
	TotalWithDigest int                     `json:"total_with_digest"`
	Verified        int                     `json:"verified"`
	Pruned          int                     `json:"pruned"`
	Missing         int                     `json:"missing"`
	Corrupted       int                     `json:"corrupted"`
	AllIntact       bool                    `json:"all_intact"`
	Findings        []RecordingSweepFinding `json:"findings"`
}

func (g *Gateway) handleVerifyAllRecordings(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	user := auth.UserFromContext(ctx)

	const maxFindingsReturned = 500
	report := RecordingSweepReport{
		CheckedAt: store.FormatTime(store.NowUTC()),
		Findings:  make([]RecordingSweepFinding, 0),
	}
	appendFinding := func(f RecordingSweepFinding) {
		if len(report.Findings) < maxFindingsReturned {
			report.Findings = append(report.Findings, f)
		}
	}

	err := g.pam.ForEachClosedRecordedSession(ctx, func(ses pam.PAMSession) error {
		expected := strings.TrimSpace(ses.RecordingSHA256)
		if expected == "" {
			return nil
		}
		report.TotalWithDigest++

		recPath := strings.TrimSpace(ses.RecordingPath)
		if recPath == "" {
			// Deliberately pruned under retention policy (digest kept in ledger for historical audit).
			report.Pruned++
			return nil
		}
		if !pathWithinDir(g.cfg.RecordingsDir, recPath) {
			report.Corrupted++
			appendFinding(RecordingSweepFinding{
				SessionID:      ses.ID,
				TargetName:     ses.TargetName,
				UserEmail:      ses.UserEmail,
				StartedAt:      ses.StartedAt,
				Status:         "path_rejected",
				ExpectedSHA256: expected,
				Detail:         "Recording path escapes configured SLIPRAIL_RECORDINGS_DIR containment boundary",
			})
			return nil
		}

		ok, actual, verifyErr := g.verifyRecording(ses)
		if verifyErr != nil {
			if errors.Is(verifyErr, os.ErrNotExist) {
				report.Missing++
				appendFinding(RecordingSweepFinding{
					SessionID:      ses.ID,
					TargetName:     ses.TargetName,
					UserEmail:      ses.UserEmail,
					StartedAt:      ses.StartedAt,
					Status:         "missing",
					ExpectedSHA256: expected,
					Detail:         "Recording file is missing from onshore storage",
				})
				return nil
			}
			report.Corrupted++
			appendFinding(RecordingSweepFinding{
				SessionID:      ses.ID,
				TargetName:     ses.TargetName,
				UserEmail:      ses.UserEmail,
				StartedAt:      ses.StartedAt,
				Status:         "corrupted",
				ExpectedSHA256: expected,
				Detail:         "Failed reading recording file: " + verifyErr.Error(),
			})
			return nil
		}
		if !ok {
			report.Corrupted++
			appendFinding(RecordingSweepFinding{
				SessionID:      ses.ID,
				TargetName:     ses.TargetName,
				UserEmail:      ses.UserEmail,
				StartedAt:      ses.StartedAt,
				Status:         "corrupted",
				ExpectedSHA256: expected,
				ActualSHA256:   actual,
				Detail:         "SHA-256 digest mismatch against immutable session ledger (potential tampering)",
			})
			return nil
		}
		report.Verified++
		return nil
	})
	if err != nil {
		if ctx.Err() != nil {
			return
		}
		api.WriteError(w, http.StatusInternalServerError, err.Error())
		return
	}

	report.AllIntact = report.Missing == 0 && report.Corrupted == 0

	if g.audit != nil {
		outcome := "success"
		severity := "info"
		if !report.AllIntact {
			outcome = "failed"
			severity = "critical"
		}
		_, _ = g.audit.Record(ctx, audit.Entry{
			Action:     "sessions.recordings_verified",
			Outcome:    outcome,
			Severity:   severity,
			ActorID:    user.ID,
			ActorEmail: user.Email,
			ActorRole:  string(user.Role),
			ClientIP:   auth.ClientIP(r),
			Details: map[string]any{
				"total_with_digest": report.TotalWithDigest,
				"verified":          report.Verified,
				"pruned":            report.Pruned,
				"missing":           report.Missing,
				"corrupted":         report.Corrupted,
				"all_intact":        report.AllIntact,
			},
		})
	}

	api.WriteJSON(w, http.StatusOK, map[string]any{"report": report})
}

func (g *Gateway) verifyRecording(ses pam.PAMSession) (bool, string, error) {
	r, err := g.pam.OpenRecording(ses)
	return VerifyRecording(r, err, ses.RecordingSHA256)
}
