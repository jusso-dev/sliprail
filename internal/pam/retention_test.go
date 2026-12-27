package pam_test

import (
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/jusso-dev/sliprail/internal/audit"
	"github.com/jusso-dev/sliprail/internal/auth"
	"github.com/jusso-dev/sliprail/internal/config"
	"github.com/jusso-dev/sliprail/internal/pam"
	"github.com/jusso-dev/sliprail/internal/store"
)

func TestPruneRecordingsSafeguardsAndAuditTrail(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	st, err := store.Open(filepath.Join(dir, "retention.db"))
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	defer st.Close()

	auditLog := audit.NewLogger(st, nil)
	cfg := &config.Config{
		AuthMode:      config.AuthModeLocal,
		DemoMode:      true,
		SessionTTL:    time.Hour,
		RecordingsDir: filepath.Join(dir, "recordings"),
		BaseURL:       "http://127.0.0.1:8080",
	}
	authSvc := auth.NewService(st, cfg, auditLog)
	_ = authSvc.SeedDemoUsers(ctx)
	users, _ := authSvc.ListUsers(ctx)
	byEmail := map[string]*auth.User{}
	for i := range users {
		u := users[i]
		byEmail[u.Email] = &u
	}

	pamSvc := pam.NewService(st, auditLog, false, make([]byte, 32))
	reqApp := true
	target, err := pamSvc.CreateTarget(ctx, byEmail["carol.admin@acme.demo"], "127.0.0.1", pam.TargetInput{
		Name:            "syd-ret-01",
		Protocol:        pam.ProtocolSSH,
		Hostname:        "127.0.0.1",
		Port:            2222,
		Environment:     pam.EnvProduction,
		EAMTier:         1,
		RequireApproval: &reqApp,
	})
	if err != nil {
		t.Fatalf("create target: %v", err)
	}
	req, _ := pamSvc.CreateRequest(ctx, byEmail["alice.operator@acme.demo"], "127.0.0.1", pam.CreateRequestInput{
		TargetID:        target.ID,
		DurationMinutes: 15,
		Reason:          "Retention policy test",
	})
	grant, _ := pamSvc.ApproveRequest(ctx, byEmail["bob.approver@acme.demo"], "127.0.0.1", req.ID, "OK")

	_ = os.MkdirAll(cfg.RecordingsDir, 0o700)
	oldCast := filepath.Join(cfg.RecordingsDir, "old.cast")
	recentCast := filepath.Join(cfg.RecordingsDir, "recent.cast")
	activeCast := filepath.Join(cfg.RecordingsDir, "active.cast")
	_ = os.WriteFile(oldCast, []byte(`{"version":2}`+"\n"), 0o600)
	_ = os.WriteFile(recentCast, []byte(`{"version":2}`+"\n"), 0o600)
	_ = os.WriteFile(activeCast, []byte(`{"version":2}`+"\n"), 0o600)

	now := store.NowUTC()
	oldID := uuid.NewString()
	recentID := uuid.NewString()
	activeID := uuid.NewString()

	_, _ = pamSvc.CreateSession(ctx, pam.PAMSession{
		ID: oldID, GrantID: grant.ID, TargetID: target.ID, TargetName: target.Name, Protocol: pam.ProtocolSSH,
		UserID: grant.RequesterID, UserEmail: grant.RequesterEmail, Status: pam.SessionEnded,
		RecordingPath: oldCast, RecordingSHA256: "old-digest-preserved", RecordingBytes: 14,
		StartedAt: store.FormatTime(now.Add(-120 * 24 * time.Hour)),
		EndedAt:   store.FormatTime(now.Add(-120 * 24 * time.Hour)),
		ExpiresAt: store.FormatTime(now.Add(-119 * 24 * time.Hour)),
	})
	_, _ = pamSvc.CreateSession(ctx, pam.PAMSession{
		ID: recentID, GrantID: grant.ID, TargetID: target.ID, TargetName: target.Name, Protocol: pam.ProtocolSSH,
		UserID: grant.RequesterID, UserEmail: grant.RequesterEmail, Status: pam.SessionEnded,
		RecordingPath: recentCast, RecordingSHA256: "recent-digest", RecordingBytes: 14,
		StartedAt: store.FormatTime(now.Add(-2 * 24 * time.Hour)),
		EndedAt:   store.FormatTime(now.Add(-2 * 24 * time.Hour)),
		ExpiresAt: store.FormatTime(now.Add(-1 * 24 * time.Hour)),
	})
	_, _ = pamSvc.CreateSession(ctx, pam.PAMSession{
		ID: activeID, GrantID: grant.ID, TargetID: target.ID, TargetName: target.Name, Protocol: pam.ProtocolSSH,
		UserID: grant.RequesterID, UserEmail: grant.RequesterEmail, Status: pam.SessionActive,
		RecordingPath: activeCast,
		StartedAt:     store.FormatTime(now.Add(-120 * 24 * time.Hour)),
		ExpiresAt:     store.FormatTime(now.Add(time.Hour)),
	})

	// 1. Sub-7-day retention must be refused without force safeguard.
	if _, err := pamSvc.PruneRecordings(ctx, 3, false, false, "cli:test"); err == nil {
		t.Fatalf("expected ISM safeguard error for < 7 day retention without force")
	}

	// 2. Dry run identifies only the 120-day closed session without deleting anything.
	dryRes, err := pamSvc.PruneRecordings(ctx, 90, true, false, "cli:test")
	if err != nil {
		t.Fatalf("dry-run prune: %v", err)
	}
	if dryRes.EligibleSessions != 1 || dryRes.PrunedSessions != 0 || dryRes.BytesReclaimed != 14 {
		t.Fatalf("unexpected dry-run result: %+v", dryRes)
	}
	if _, err := os.Stat(oldCast); err != nil {
		t.Fatalf("dry-run unexpectedly deleted file")
	}

	// 3. Real prune deletes ONLY oldCast, preserves SHA-256 history, and keeps recentCast & activeCast.
	res, err := pamSvc.PruneRecordings(ctx, 90, false, false, "cli:test")
	if err != nil {
		t.Fatalf("real prune: %v", err)
	}
	if res.PrunedSessions != 1 || res.BytesReclaimed != 14 {
		t.Fatalf("unexpected prune result: %+v", res)
	}
	if _, err := os.Stat(oldCast); !os.IsNotExist(err) {
		t.Fatalf("expected oldCast to be deleted")
	}
	if _, err := os.Stat(recentCast); err != nil {
		t.Fatalf("expected recentCast to remain intact")
	}
	if _, err := os.Stat(activeCast); err != nil {
		t.Fatalf("expected activeCast to remain intact")
	}

	oldSes, _ := pamSvc.GetSession(ctx, oldID)
	if oldSes.HasRecording || oldSes.RecordingSHA256 != "old-digest-preserved" {
		t.Fatalf("expected recording_path cleared while preserving historical sha256: %+v", oldSes)
	}

	// Audit chain must record recordings.pruned and stay valid.
	evts, _ := auditLog.Query(ctx, audit.QueryFilter{Action: "recordings.pruned", Limit: 10}, false)
	if len(evts) != 1 {
		t.Fatalf("expected 1 recordings.pruned audit event, got %d", len(evts))
	}
	ver, err := auditLog.VerifyChain(ctx)
	if err != nil || !ver.Valid {
		t.Fatalf("audit chain invalid after prune: err=%v ver=%+v", err, ver)
	}
}

func TestPruneRecordingsRejectsTraversalAndSymlinkEscape(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	recDir := filepath.Join(dir, "recordings")
	if err := os.MkdirAll(recDir, 0o700); err != nil {
		t.Fatalf("mkdir recordings: %v", err)
	}

	st, err := store.Open(filepath.Join(dir, "retention-sec.db"))
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	defer st.Close()

	auditLog := audit.NewLogger(st, nil)
	cfg := &config.Config{
		AuthMode:      config.AuthModeLocal,
		DemoMode:      true,
		SessionTTL:    time.Hour,
		RecordingsDir: recDir,
		BaseURL:       "http://127.0.0.1:8080",
	}
	authSvc := auth.NewService(st, cfg, auditLog)
	_ = authSvc.SeedDemoUsers(ctx)
	users, _ := authSvc.ListUsers(ctx)
	byEmail := map[string]*auth.User{}
	for i := range users {
		u := users[i]
		byEmail[u.Email] = &u
	}

	pamSvc := pam.NewService(st, auditLog, false, make([]byte, 32))
	pamSvc.SetRecordingsDir(recDir)
	reqApp := true
	target, err := pamSvc.CreateTarget(ctx, byEmail["carol.admin@acme.demo"], "127.0.0.1", pam.TargetInput{
		Name:            "syd-ret-sec-01",
		Protocol:        pam.ProtocolSSH,
		Hostname:        "127.0.0.1",
		Port:            2222,
		Environment:     pam.EnvProduction,
		EAMTier:         1,
		RequireApproval: &reqApp,
	})
	if err != nil {
		t.Fatalf("create target: %v", err)
	}
	req, _ := pamSvc.CreateRequest(ctx, byEmail["alice.operator@acme.demo"], "127.0.0.1", pam.CreateRequestInput{
		TargetID:        target.ID,
		DurationMinutes: 15,
		Reason:          "Containment prune test",
	})
	grant, _ := pamSvc.ApproveRequest(ctx, byEmail["bob.approver@acme.demo"], "127.0.0.1", req.ID, "OK")

	// Create a sensitive outside file and a symlink inside recDir pointing to it, plus a legitimate old recording.
	outsideFile := filepath.Join(dir, "sensitive-outside.txt")
	if err := os.WriteFile(outsideFile, []byte("DO NOT DELETE"), 0o600); err != nil {
		t.Fatalf("write outside file: %v", err)
	}
	symlinkCast := filepath.Join(recDir, "escape-link.cast")
	if err := os.Symlink(outsideFile, symlinkCast); err != nil {
		t.Fatalf("create symlink: %v", err)
	}
	legitCast := filepath.Join(recDir, "legit-old.cast")
	if err := os.WriteFile(legitCast, []byte(`{"version":2}`+"\n"), 0o600); err != nil {
		t.Fatalf("write legit cast: %v", err)
	}

	oldTime := store.FormatTime(store.NowUTC().Add(-120 * 24 * time.Hour))
	travID := uuid.NewString()
	symID := uuid.NewString()
	legitID := uuid.NewString()

	for _, ses := range []pam.PAMSession{
		{
			ID: travID, GrantID: grant.ID, TargetID: target.ID, TargetName: target.Name, Protocol: pam.ProtocolSSH,
			UserID: grant.RequesterID, UserEmail: grant.RequesterEmail, Status: pam.SessionEnded,
			RecordingPath: outsideFile, RecordingSHA256: "trav-digest", RecordingBytes: 13,
			StartedAt: oldTime, EndedAt: oldTime, ExpiresAt: oldTime,
		},
		{
			ID: symID, GrantID: grant.ID, TargetID: target.ID, TargetName: target.Name, Protocol: pam.ProtocolSSH,
			UserID: grant.RequesterID, UserEmail: grant.RequesterEmail, Status: pam.SessionEnded,
			RecordingPath: symlinkCast, RecordingSHA256: "sym-digest", RecordingBytes: 13,
			StartedAt: oldTime, EndedAt: oldTime, ExpiresAt: oldTime,
		},
		{
			ID: legitID, GrantID: grant.ID, TargetID: target.ID, TargetName: target.Name, Protocol: pam.ProtocolSSH,
			UserID: grant.RequesterID, UserEmail: grant.RequesterEmail, Status: pam.SessionEnded,
			RecordingPath: legitCast, RecordingSHA256: "legit-digest", RecordingBytes: 14,
			StartedAt: oldTime, EndedAt: oldTime, ExpiresAt: oldTime,
		},
	} {
		if _, err := pamSvc.CreateSession(ctx, ses); err != nil {
			t.Fatalf("create session %s: %v", ses.ID, err)
		}
	}

	// Dry-run must count 2 unsafe paths and only reclaim the 14 bytes of legitCast without mutating audit.
	dryRes, err := pamSvc.PruneRecordings(ctx, 90, true, false, "cli:test")
	if err != nil {
		t.Fatalf("dry-run prune: %v", err)
	}
	if dryRes.EligibleSessions != 3 || dryRes.SkippedUnsafe != 2 || dryRes.BytesReclaimed != 14 {
		t.Fatalf("unexpected dry-run containment result: %+v", dryRes)
	}

	// Real prune deletes ONLY legitCast, leaves outsideFile and symlinkCast untouched, and emits 2 refused audit events.
	res, err := pamSvc.PruneRecordings(ctx, 90, false, false, "cli:test")
	if err != nil {
		t.Fatalf("real prune: %v", err)
	}
	if res.PrunedSessions != 1 || res.SkippedUnsafe != 2 || res.BytesReclaimed != 14 {
		t.Fatalf("unexpected real prune containment result: %+v", res)
	}
	if _, err := os.Stat(legitCast); !os.IsNotExist(err) {
		t.Fatalf("expected legitimate old recording to be deleted")
	}
	if raw, err := os.ReadFile(outsideFile); err != nil || string(raw) != "DO NOT DELETE" {
		t.Fatalf("outside file was tampered or deleted: err=%v raw=%q", err, string(raw))
	}
	if _, err := os.Lstat(symlinkCast); err != nil {
		t.Fatalf("expected refused symlink entry to remain untouched for forensics: %v", err)
	}
	// Verify tampered rows retained their recording_path for forensics while legitID was cleared.
	if s, _ := pamSvc.GetSession(ctx, travID); !s.HasRecording {
		t.Fatalf("expected traversal row recording_path to remain preserved for forensic investigation")
	}
	if s, _ := pamSvc.GetSession(ctx, symID); !s.HasRecording {
		t.Fatalf("expected symlink row recording_path to remain preserved for forensic investigation")
	}
	if s, _ := pamSvc.GetSession(ctx, legitID); s.HasRecording {
		t.Fatalf("expected legit pruned row recording_path to be cleared")
	}

	rejected, _ := auditLog.Query(ctx, audit.QueryFilter{Action: "recordings.prune_path_rejected", Limit: 10}, false)
	if len(rejected) != 2 {
		t.Fatalf("expected 2 recordings.prune_path_rejected audit events, got %d", len(rejected))
	}
	for _, ev := range rejected {
		if ev.Outcome != "refused" || ev.Severity != "high" {
			t.Fatalf("unexpected audit outcome/severity on prune rejection: %+v", ev)
		}
	}
	if ver, err := auditLog.VerifyChain(ctx); err != nil || !ver.Valid {
		t.Fatalf("audit chain invalid after containment prune: err=%v ver=%+v", err, ver)
	}

	// Symlinked RecordingsDir root must fail closed and refuse deleting any files inside it.
	symRoot := filepath.Join(dir, "recordings-symlink-root")
	if err := os.Symlink(recDir, symRoot); err != nil {
		t.Fatalf("symlink recordings root: %v", err)
	}
	victimCast := filepath.Join(recDir, "victim-via-symroot.cast")
	if err := os.WriteFile(victimCast, []byte(`{"version":2}`+"\n"), 0o600); err != nil {
		t.Fatalf("write victimCast: %v", err)
	}
	symRootSesID := uuid.NewString()
	if _, err := pamSvc.CreateSession(ctx, pam.PAMSession{
		ID: symRootSesID, GrantID: grant.ID, TargetID: target.ID, TargetName: target.Name, Protocol: pam.ProtocolSSH,
		UserID: grant.RequesterID, UserEmail: grant.RequesterEmail, Status: pam.SessionEnded,
		RecordingPath: filepath.Join(symRoot, "victim-via-symroot.cast"), RecordingSHA256: "v-digest", RecordingBytes: 14,
		StartedAt: oldTime, EndedAt: oldTime, ExpiresAt: oldTime,
	}); err != nil {
		t.Fatalf("create symRoot session: %v", err)
	}
	pamSvc.SetRecordingsDir(symRoot)
	symRootRes, err := pamSvc.PruneRecordings(ctx, 90, false, false, "cli:test")
	if err != nil {
		t.Fatalf("prune with symlink root: %v", err)
	}
	if symRootRes.PrunedSessions != 0 || symRootRes.SkippedUnsafe < 1 {
		t.Fatalf("expected symlinked recordingsDir to refuse all prunes fail-closed, got %+v", symRootRes)
	}
	if _, err := os.Stat(victimCast); err != nil {
		t.Fatalf("victimCast was deleted despite symlinked recordingsDir root: %v", err)
	}
}
