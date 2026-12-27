package sshproxy

import (
	"archive/zip"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/jusso-dev/sliprail/internal/api"
	"github.com/jusso-dev/sliprail/internal/audit"
	"github.com/jusso-dev/sliprail/internal/auth"
	"github.com/jusso-dev/sliprail/internal/config"
	"github.com/jusso-dev/sliprail/internal/pam"
	"github.com/jusso-dev/sliprail/internal/recfile"
	"github.com/jusso-dev/sliprail/internal/store"
)

// allEvents returns every audit event that matches, however many there are. A long session has more than one query returns.
func (g *Gateway) allEvents(ctx context.Context, filter audit.QueryFilter) (all []audit.Event, err error) {
	for filter.Limit = 10_000; ; filter.Offset += filter.Limit {
		events, err := g.audit.Query(ctx, filter, true)
		if err != nil {
			return nil, err
		}
		if all = append(all, events...); len(events) < filter.Limit {
			return all, nil
		}
	}
}

func (g *Gateway) handleDownloadEvidenceBundle(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	user := auth.UserFromContext(ctx)
	sessionID := r.PathValue("id")

	ses, err := g.pam.GetSession(ctx, sessionID)
	if err != nil {
		if errors.Is(err, pam.ErrSessionNotFound) {
			api.WriteError(w, http.StatusNotFound, err.Error())
			return
		}
		api.WriteError(w, http.StatusInternalServerError, err.Error())
		return
	}

	asOf := time.Now()
	grant, _ := g.pam.GetRequest(ctx, ses.GrantID)
	target, _ := g.pam.GetTarget(ctx, ses.TargetID)
	cmds, err := g.pam.ListSessionCommands(ctx, ses.ID)
	if err != nil {
		api.WriteError(w, http.StatusInternalServerError, "failed to load session commands: "+err.Error())
		return
	}
	notes, err := g.pam.ListSessionNotes(ctx, ses.ID)
	if err != nil {
		api.WriteError(w, http.StatusInternalServerError, "failed to load session notes: "+err.Error())
		return
	}

	// Collect and deduplicate all hash-chained audit events related to this session or its parent JIT grant.
	var sessionEvents, grantEvents []audit.Event
	if g.audit != nil {
		var qErr error
		sessionEvents, qErr = g.allEvents(ctx, audit.QueryFilter{SessionID: ses.ID})
		if qErr != nil {
			api.WriteError(w, http.StatusInternalServerError, "failed to load session audit events: "+qErr.Error())
			return
		}
		grantEvents, qErr = g.allEvents(ctx, audit.QueryFilter{GrantID: ses.GrantID})
		if qErr != nil {
			api.WriteError(w, http.StatusInternalServerError, "failed to load grant audit events: "+qErr.Error())
			return
		}
	}
	seenSeq := make(map[int64]audit.Event, len(sessionEvents)+len(grantEvents))
	for _, ev := range grantEvents {
		seenSeq[ev.Seq] = ev
	}
	for _, ev := range sessionEvents {
		seenSeq[ev.Seq] = ev
	}
	mergedEvents := make([]audit.Event, 0, len(seenSeq))
	for _, ev := range seenSeq {
		mergedEvents = append(mergedEvents, ev)
	}
	sort.Slice(mergedEvents, func(i, j int) bool { return mergedEvents[i].Seq < mergedEvents[j].Seq })
	mergedEvents, cmds, notes = upTo(asOf, mergedEvents, cmds, notes, ses.Status == pam.SessionActive)

	var (
		recordingBytes    []byte
		hasRecordingFile  bool
		recordingVerified bool
		recordingActual   string
		damaged           bool
		tooLarge          bool // people can download it on its own
	)
	if ses.RecordingPath != "" {
		if !pathWithinDir(g.cfg.RecordingsDir, ses.RecordingPath) {
			if g.audit != nil {
				_, _ = g.audit.Record(ctx, audit.Entry{
					Action:     "session.recording_path_rejected",
					Outcome:    "refused",
					Severity:   "high",
					ActorID:    user.ID,
					ActorEmail: user.Email,
					ActorRole:  string(user.Role),
					TargetID:   ses.TargetID,
					TargetName: ses.TargetName,
					SessionID:  ses.ID,
					GrantID:    ses.GrantID,
					ClientIP:   auth.ClientIP(r),
					Reason:     "Recording path escaped SLIPRAIL_RECORDINGS_DIR containment boundary during evidence export",
				})
			}
			api.WriteError(w, http.StatusForbidden, "session recording path rejected by storage containment policy")
			return
		}
		raw, verified, readErr := g.readRecordingOf(ses)
		if readErr != nil {
			if errors.Is(readErr, errRecordingNotRegular) {
				api.WriteError(w, http.StatusForbidden, "session recording path rejected by storage containment policy")
				return
			}
			if tooLarge = errors.Is(readErr, errRecordingTooLarge); tooLarge {
				recordingVerified, recordingActual, readErr = g.verifyRecording(ses)
			}
			damaged = errors.Is(readErr, recfile.ErrChanged) // the rest of the evidence can still be exported
			if readErr != nil && !damaged && !errors.Is(readErr, os.ErrNotExist) {
				api.WriteError(w, http.StatusInternalServerError, "failed to read recording for evidence bundle: "+readErr.Error())
				return
			}
		} else {
			recordingBytes = raw
			hasRecordingFile = true
			sum := sha256.Sum256(raw)
			recordingActual = hex.EncodeToString(sum[:])
			recordingVerified = verified
		}
	}

	metaDoc := map[string]any{
		"exported_at":             store.FormatTime(store.NowUTC()),
		"exported_by":             user.Email,
		"organisation":            g.cfg.OrgName,
		"data_residency":          g.cfg.DataResidency,
		"sliprail_version":        config.Version,
		"recording_file_included": hasRecordingFile,
		"recording_too_large":     tooLarge,
		"recording_verified":      recordingVerified,
		"recording_actual_sha256": recordingActual,
		"notes_count":             len(notes),
		"session":                 ses,
		"grant":                   grant,
		"target":                  target,
	}
	metaJSON, err := json.MarshalIndent(metaDoc, "", "  ")
	if err != nil {
		api.WriteError(w, http.StatusInternalServerError, "marshal session metadata: "+err.Error())
		return
	}
	metaJSON = append(metaJSON, '\n')

	cmdsJSON, err := json.MarshalIndent(cmds, "", "  ")
	if err != nil {
		api.WriteError(w, http.StatusInternalServerError, "marshal session commands: "+err.Error())
		return
	}
	cmdsJSON = append(cmdsJSON, '\n')

	notesJSON, err := json.MarshalIndent(notes, "", "  ")
	if err != nil {
		api.WriteError(w, http.StatusInternalServerError, "marshal session notes: "+err.Error())
		return
	}
	notesJSON = append(notesJSON, '\n')

	type bundleFile struct {
		name string
		data []byte
	}
	files := []bundleFile{
		{name: "session-metadata.json", data: metaJSON},
		{name: "commands.json", data: cmdsJSON},
		{name: "session-notes.json", data: notesJSON},
	}
	if hasRecordingFile {
		isGuac := strings.HasSuffix(strings.ToLower(ses.RecordingPath), ".guac")
		if isGuac {
			files = append(files, bundleFile{name: "recording.guac", data: recordingBytes})
		} else {
			files = append(files, bundleFile{name: "recording.cast", data: recordingBytes})
			if txt, tErr := RenderAsciicastTranscript(bytes.NewReader(recordingBytes), TranscriptMeta{
				SessionID:         ses.ID,
				TargetName:        ses.TargetName,
				Operator:          ses.UserEmail,
				StartedAt:         ses.StartedAt,
				EndedAt:           ses.EndedAt,
				RecordingSHA256:   recordingActual,
				RecordingVerified: recordingVerified,
			}); tErr == nil {
				files = append(files, bundleFile{name: "transcript.txt", data: []byte(txt)})
			}
		}
	}

	facts := bundleFacts{organisation: g.cfg.OrgName, exportedBy: user.Email, session: ses, grant: grant, target: target, recording: hasRecordingFile, unchanged: recordingVerified, damaged: damaged, tooLarge: tooLarge, notes: len(notes),
		files: []string{"README.txt"}}
	for _, f := range files {
		facts.files = append(facts.files, f.name)
	}
	facts.files = append(facts.files, "audit-events.jsonl", "MANIFEST.sha256")
	files = append([]bundleFile{{name: "README.txt", data: []byte(facts.readme())}}, files...)

	// The event about this export goes into the bundle too. It has the hash of every other file, and it is signed, so that
	// nobody can change one of them later.
	if g.audit != nil {
		hashes := map[string]string{}
		for _, f := range files {
			sum := sha256.Sum256(f.data)
			hashes[f.name] = hex.EncodeToString(sum[:])
		}
		chain := sha256.New() // or somebody could put an event of another session in the place of one of these
		for _, ev := range mergedEvents {
			fmt.Fprintln(chain, ev.EventHash)
		}
		exported, err := g.audit.Record(ctx, audit.Entry{
			Action:     "session.evidence_exported",
			Outcome:    "success",
			Severity:   "info",
			ActorID:    user.ID,
			ActorEmail: user.Email,
			ActorRole:  string(user.Role),
			TargetID:   ses.TargetID,
			TargetName: ses.TargetName,
			SessionID:  ses.ID,
			GrantID:    ses.GrantID,
			ClientIP:   auth.ClientIP(r),
			Details: map[string]any{
				"files":               hashes,
				"file_count":          len(files) + 2, // and the audit events, and the manifest
				"recording_included":  hasRecordingFile,
				"recording_verified":  recordingVerified,
				"audit_event_count":   len(mergedEvents),
				"audit_events_sha256": hex.EncodeToString(chain.Sum(nil)),
				"notes_count":         len(notes),
			},
		})
		if err != nil {
			api.WriteError(w, http.StatusInternalServerError, "the export could not be logged, so there is nothing to check the bundle against: "+err.Error())
			return
		}
		mergedEvents = append(mergedEvents, exported)
	}
	var auditJSONL bytes.Buffer
	if err := audit.ExportJSONL(&auditJSONL, mergedEvents); err != nil {
		api.WriteError(w, http.StatusInternalServerError, "export audit jsonl: "+err.Error())
		return
	}
	files = append(files, bundleFile{name: "audit-events.jsonl", data: auditJSONL.Bytes()})

	var manifest bytes.Buffer
	for _, f := range files {
		sum := sha256.Sum256(f.data)
		fmt.Fprintf(&manifest, "%s  %s\n", hex.EncodeToString(sum[:]), f.name)
	}
	files = append(files, bundleFile{name: "MANIFEST.sha256", data: manifest.Bytes()})

	var zipBuf bytes.Buffer
	zw := zip.NewWriter(&zipBuf)
	for _, f := range files {
		fw, zErr := zw.Create(f.name)
		if zErr != nil {
			api.WriteError(w, http.StatusInternalServerError, "create zip entry: "+zErr.Error())
			return
		}
		if _, wErr := fw.Write(f.data); wErr != nil {
			api.WriteError(w, http.StatusInternalServerError, "write zip entry: "+wErr.Error())
			return
		}
	}
	if err := zw.Close(); err != nil {
		api.WriteError(w, http.StatusInternalServerError, "finalise evidence bundle zip: "+err.Error())
		return
	}

	safeID := strings.Map(func(r rune) rune {
		if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '-' || r == '_' {
			return r
		}
		return -1
	}, ses.ID)
	if safeID == "" {
		safeID = "session"
	}
	w.Header().Set("Content-Type", "application/zip")
	w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="sliprail-evidence-%s.zip"`, safeID))
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Pragma", "no-cache")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("X-Sliprail-Recording-Verified", fmt.Sprintf("%t", recordingVerified))
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(zipBuf.Bytes())
}

// upTo leaves out what has happened since the export began, so that the files of a bundle fit together. A command is in the list a
// moment before it is in the audit log. So in a session that is still open, the very last one can have no event yet. Any other command
// without an event stays in the bundle, because then something is wrong, and verify-bundle says so.
func upTo(moment time.Time, events []audit.Event, commands []pam.SessionCommand, notes []pam.SessionNote, open bool) ([]audit.Event, []pam.SessionCommand, []pam.SessionNote) {
	later := func(timestamp string) bool {
		t, err := store.ParseTime(timestamp)
		return err == nil && t.After(moment)
	}
	for len(events) > 0 && later(events[len(events)-1].Timestamp) { // only at the end, because the clock can have been ahead earlier
		events = events[:len(events)-1]
	}
	notes = slices.DeleteFunc(notes, func(n pam.SessionNote) bool { return later(n.CreatedAt) })
	if open {
		last := 0
		for _, ev := range events {
			if n, ok := ev.Details["seq"].(float64); ok && ev.Action == "session.command" {
				last = max(last, int(n))
			}
		}
		commands = slices.DeleteFunc(commands, func(c pam.SessionCommand) bool { return c.Seq > last && later(c.RecordedAt) })
		if n := len(commands); n > 0 && commands[n-1].Seq > last {
			if at, err := store.ParseTime(commands[n-1].RecordedAt); err == nil && moment.Sub(at) < 10*time.Second {
				commands = commands[:n-1]
			}
		}
	}
	return events, commands, notes
}
