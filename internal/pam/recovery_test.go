package pam_test

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/jusso-dev/sliprail/internal/audit"
	"github.com/jusso-dev/sliprail/internal/auth"
	"github.com/jusso-dev/sliprail/internal/config"
	"github.com/jusso-dev/sliprail/internal/pam"
	"github.com/jusso-dev/sliprail/internal/store"
)

func TestRecoverOrphanedSessionsSealsPartialRecordings(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	st, err := store.Open(filepath.Join(dir, "recovery.db"))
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
		DataResidency: "Australia (Sydney)",
		CookieSecure:  false,
		BaseURL:       "http://127.0.0.1:8080",
	}
	authSvc := auth.NewService(st, cfg, auditLog)
	if err := authSvc.SeedDemoUsers(ctx); err != nil {
		t.Fatalf("seed users: %v", err)
	}
	users, err := authSvc.ListUsers(ctx)
	if err != nil {
		t.Fatalf("list users: %v", err)
	}
	byEmail := map[string]*auth.User{}
	for i := range users {
		u := users[i]
		byEmail[u.Email] = &u
	}
	admin := byEmail["carol.admin@acme.demo"]
	operator := byEmail["alice.operator@acme.demo"]
	approver := byEmail["bob.approver@acme.demo"]
	if admin == nil || operator == nil || approver == nil {
		t.Fatalf("missing seeded demo users")
	}

	reqApproval := true
	pamSvc := pam.NewService(st, auditLog, false, make([]byte, 32))
	target, err := pamSvc.CreateTarget(ctx, admin, "127.0.0.1", pam.TargetInput{
		Name:               "syd-crash-test-01",
		Protocol:           pam.ProtocolSSH,
		Hostname:           "127.0.0.1",
		Port:               2222,
		Environment:        pam.EnvProduction,
		EAMTier:            1,
		NetworkPath:        pam.NetworkPathDirect,
		MaxDurationMinutes: 60,
		RequireApproval:    &reqApproval,
		ApprovalsRequired:  1,
	})
	if err != nil {
		t.Fatalf("create target: %v", err)
	}
	req, err := pamSvc.CreateRequest(ctx, operator, "127.0.0.1", pam.CreateRequestInput{
		TargetID:        target.ID,
		DurationMinutes: 30,
		Reason:          "Test orphan recovery after abrupt server restart",
	})
	if err != nil {
		t.Fatalf("create request: %v", err)
	}
	grant, err := pamSvc.ApproveRequest(ctx, approver, "127.0.0.1", req.ID, "Approved for test")
	if err != nil {
		t.Fatalf("approve request: %v", err)
	}

	// Simulate an unsealed partial .cast recording left behind on disk after SIGKILL.
	if err := os.MkdirAll(cfg.RecordingsDir, 0o700); err != nil {
		t.Fatalf("mkdir recordings: %v", err)
	}
	sshSessionID := uuid.NewString()
	castPath := filepath.Join(cfg.RecordingsDir, sshSessionID+".cast")
	partialCast := []byte("{\"version\":2,\"width\":120,\"height\":34,\"timestamp\":1798170000}\n[0.1,\"o\",\"opsadmin@syd-crash-test-01:~$ \"]\n")
	if err := os.WriteFile(castPath, partialCast, 0o600); err != nil {
		t.Fatalf("write partial cast: %v", err)
	}
	expectedSum := sha256.Sum256(partialCast)
	expectedHex := hex.EncodeToString(expectedSum[:])

	if _, err := pamSvc.CreateSession(ctx, pam.PAMSession{
		ID:            sshSessionID,
		GrantID:       grant.ID,
		TargetID:      target.ID,
		TargetName:    target.Name,
		Protocol:      pam.ProtocolSSH,
		UserID:        operator.ID,
		UserEmail:     operator.Email,
		Status:        pam.SessionActive,
		RecordingPath: castPath,
		ExpiresAt:     grant.ExpiresAt,
	}); err != nil {
		t.Fatalf("create orphaned ssh session: %v", err)
	}

	// Second orphaned session without a recording file (e.g. RDP).
	rdpSessionID := uuid.NewString()
	if _, err := pamSvc.CreateSession(ctx, pam.PAMSession{
		ID:         rdpSessionID,
		GrantID:    grant.ID,
		TargetID:   target.ID,
		TargetName: target.Name,
		Protocol:   pam.ProtocolRDP,
		UserID:     operator.ID,
		UserEmail:  operator.Email,
		Status:     pam.SessionActive,
		ExpiresAt:  grant.ExpiresAt,
	}); err != nil {
		t.Fatalf("create orphaned rdp session: %v", err)
	}

	// Already completed session must not be touched by crash recovery.
	endedSessionID := uuid.NewString()
	if _, err := pamSvc.CreateSession(ctx, pam.PAMSession{
		ID:              endedSessionID,
		GrantID:         grant.ID,
		TargetID:        target.ID,
		TargetName:      target.Name,
		Protocol:        pam.ProtocolSSH,
		UserID:          operator.ID,
		UserEmail:       operator.Email,
		Status:          pam.SessionEnded,
		RecordingPath:   castPath,
		RecordingSHA256: "already-sealed",
		RecordingBytes:  10,
		EndedAt:         store.FormatTime(store.NowUTC()),
		ExpiresAt:       grant.ExpiresAt,
	}); err != nil {
		t.Fatalf("create ended session: %v", err)
	}

	recovered, err := pamSvc.RecoverOrphanedSessions(ctx)
	if err != nil {
		t.Fatalf("recover orphaned sessions: %v", err)
	}
	if recovered != 2 {
		t.Fatalf("expected 2 recovered sessions, got %d", recovered)
	}

	// Verify SSH orphan is marked failed, sealed with exact SHA-256 and byte count, and file untouched.
	sshSes, err := pamSvc.GetSession(ctx, sshSessionID)
	if err != nil {
		t.Fatalf("get ssh session: %v", err)
	}
	if sshSes.Status != pam.SessionFailed {
		t.Fatalf("expected status=failed, got %s", sshSes.Status)
	}
	if sshSes.TerminatedBy != "system:recovery" {
		t.Fatalf("expected terminated_by=system:recovery, got %q", sshSes.TerminatedBy)
	}
	if sshSes.RecordingSHA256 != expectedHex {
		t.Fatalf("expected recording_sha256=%s, got %s", expectedHex, sshSes.RecordingSHA256)
	}
	if sshSes.RecordingBytes != int64(len(partialCast)) {
		t.Fatalf("expected recording_bytes=%d, got %d", len(partialCast), sshSes.RecordingBytes)
	}
	if sshSes.EndedAt == "" {
		t.Fatalf("expected ended_at to be populated")
	}
	afterBytes, err := os.ReadFile(castPath)
	if err != nil || string(afterBytes) != string(partialCast) {
		t.Fatalf("partial .cast evidence file was mutated during recovery")
	}

	// Verify RDP orphan is marked failed cleanly.
	rdpSes, err := pamSvc.GetSession(ctx, rdpSessionID)
	if err != nil {
		t.Fatalf("get rdp session: %v", err)
	}
	if rdpSes.Status != pam.SessionFailed || rdpSes.RecordingSHA256 != "" {
		t.Fatalf("unexpected rdp recovered state: %+v", rdpSes)
	}

	// Verify completed session was untouched.
	endedSes, err := pamSvc.GetSession(ctx, endedSessionID)
	if err != nil {
		t.Fatalf("get ended session: %v", err)
	}
	if endedSes.Status != pam.SessionEnded || endedSes.RecordingSHA256 != "already-sealed" {
		t.Fatalf("ended session was modified: %+v", endedSes)
	}

	// Running recovery a second time is idempotent.
	recoveredAgain, err := pamSvc.RecoverOrphanedSessions(ctx)
	if err != nil {
		t.Fatalf("second recovery: %v", err)
	}
	if recoveredAgain != 0 {
		t.Fatalf("expected 0 recovered sessions on second call, got %d", recoveredAgain)
	}

	// Verify crash recovery refuses to hash recording paths pointing outside recordingsDir!
	pamSvc.SetRecordingsDir(cfg.RecordingsDir)
	outsideSecret := filepath.Join(dir, "outside-secret.txt")
	if err := os.WriteFile(outsideSecret, []byte("SECRET_BYTES"), 0o600); err != nil {
		t.Fatalf("write outside secret: %v", err)
	}
	tamperedID := uuid.NewString()
	if _, err := pamSvc.CreateSession(ctx, pam.PAMSession{
		ID:            tamperedID,
		GrantID:       grant.ID,
		TargetID:      target.ID,
		TargetName:    target.Name,
		Protocol:      pam.ProtocolSSH,
		UserID:        operator.ID,
		UserEmail:     operator.Email,
		Status:        pam.SessionActive,
		RecordingPath: outsideSecret,
		ExpiresAt:     grant.ExpiresAt,
	}); err != nil {
		t.Fatalf("create tampered orphan session: %v", err)
	}
	recCount, err := pamSvc.RecoverOrphanedSessions(ctx)
	if err != nil || recCount != 1 {
		t.Fatalf("recover tampered orphan: count=%d err=%v", recCount, err)
	}
	tampSes, _ := pamSvc.GetSession(ctx, tamperedID)
	if tampSes.Status != pam.SessionFailed || tampSes.RecordingSHA256 != "" {
		t.Fatalf("expected outside recording path NOT hashed during recovery, got %+v", tampSes)
	}
	rejEvts, _ := auditLog.Query(ctx, audit.QueryFilter{Action: "session.recording_path_rejected", Limit: 10}, false)
	if len(rejEvts) != 1 || rejEvts[0].Outcome != "refused" {
		t.Fatalf("expected 1 refused session.recording_path_rejected event, got %+v", rejEvts)
	}

	// Verify session.recovered audit events exist and chain is intact.
	events, err := auditLog.Query(ctx, audit.QueryFilter{Action: "session.recovered", Limit: 10}, false)
	if err != nil {
		t.Fatalf("query recovered events: %v", err)
	}
	if len(events) != 3 {
		t.Fatalf("expected 3 session.recovered audit events, got %d", len(events))
	}
	verifyRes, err := auditLog.VerifyChain(ctx)
	if err != nil || !verifyRes.Valid {
		t.Fatalf("audit chain invalid after recovery: err=%v res=%+v", err, verifyRes)
	}
}

type fakeSessionTerminator struct {
	mu            sync.Mutex
	killedIDs     []string
	killedByGrant []string
	killAllCount  int
}

func (f *fakeSessionTerminator) KillSession(sessionID, _, _ string, _ bool) bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.killedIDs = append(f.killedIDs, sessionID)
	return true
}

func (f *fakeSessionTerminator) KillByGrant(grantID, _, _ string, _ bool) int {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.killedByGrant = append(f.killedByGrant, grantID)
	return 0
}

func (f *fakeSessionTerminator) KillAll(_, _ string) int {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.killAllCount++
	return 1
}

func TestEmergencyFreezeCertRevocationOffboardSessionKillAndSymlinkRecoveryGuard(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	st, err := store.Open(filepath.Join(dir, "freeze-offboard.db"))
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
		DataResidency: "Australia (Sydney)",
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
	admin := byEmail["carol.admin@acme.demo"]
	operator := byEmail["alice.operator@acme.demo"]
	approver := byEmail["bob.approver@acme.demo"]

	pamSvc := pam.NewService(st, auditLog, false, make([]byte, 32))
	term := &fakeSessionTerminator{}
	pamSvc.SetSessionTerminator(term)

	var (
		revMu      sync.Mutex
		revokedIDs []string
	)
	pamSvc.SetCertRevocationHook(func(_ context.Context, _ *auth.User, _, sessionID, grantID, _ string) {
		revMu.Lock()
		defer revMu.Unlock()
		if sessionID != "" {
			revokedIDs = append(revokedIDs, "ses:"+sessionID)
		} else if grantID != "" {
			revokedIDs = append(revokedIDs, "grant:"+grantID)
		}
	})

	reqApp := true
	tgt, err := pamSvc.CreateTarget(ctx, admin, "127.0.0.1", pam.TargetInput{
		Name: "syd-freeze-01", Protocol: pam.ProtocolSSH, Hostname: "127.0.0.1", Port: 2222,
		Environment: pam.EnvProduction, EAMTier: 1, NetworkPath: pam.NetworkPathDirect,
		MaxDurationMinutes: 60, RequireApproval: &reqApp, ApprovalsRequired: 1,
	})
	if err != nil {
		t.Fatalf("create target: %v", err)
	}
	req, err := pamSvc.CreateRequest(ctx, operator, "127.0.0.1", pam.CreateRequestInput{
		TargetID: tgt.ID, DurationMinutes: 30, Reason: "Freeze and offboarding revocation test",
	})
	if err != nil {
		t.Fatalf("create request: %v", err)
	}
	grant, err := pamSvc.ApproveRequest(ctx, approver, "127.0.0.1", req.ID, "Approved")
	if err != nil {
		t.Fatalf("approve: %v", err)
	}

	// 1. Freeze with kill_active_sessions=true must revoke SSH CA certs for active sessions and reject >500 rune reasons.
	if _, _, err := pamSvc.EnableFreeze(ctx, admin, "127.0.0.1", strings.Repeat("x", 501), false, false); err == nil {
		t.Fatalf("expected >500 rune freeze reason to be rejected")
	}
	freezeSesID := uuid.NewString()
	_, _ = pamSvc.CreateSession(ctx, pam.PAMSession{
		ID: freezeSesID, GrantID: grant.ID, TargetID: tgt.ID, TargetName: tgt.Name,
		Protocol: pam.ProtocolSSH, UserID: operator.ID, UserEmail: operator.Email,
		Status: pam.SessionActive, ExpiresAt: grant.ExpiresAt,
	})
	if _, killed, err := pamSvc.EnableFreeze(ctx, admin, "127.0.0.1", "Active incident containment", true, true); err != nil || killed < 1 {
		t.Fatalf("EnableFreeze failed: killed=%d err=%v", killed, err)
	}
	revMu.Lock()
	foundFreezeRevoke := false
	for _, r := range revokedIDs {
		if r == "ses:"+freezeSesID {
			foundFreezeRevoke = true
		}
	}
	revMu.Unlock()
	if !foundFreezeRevoke {
		t.Fatalf("expected emergency freeze to invoke certRevokeHook for active session %s, got %+v", freezeSesID, revokedIDs)
	}
	if _, err := pamSvc.LiftFreeze(ctx, admin, "127.0.0.1", "Incident resolved"); err != nil {
		t.Fatalf("LiftFreeze failed: %v", err)
	}

	// 2. RevokeAllForUser must still kill + revoke certs for an active session whose parent grant already expired.
	if _, err := st.DB().Exec(`UPDATE access_requests SET status = 'expired' WHERE id = ?`, grant.ID); err != nil {
		t.Fatalf("mark grant expired: %v", err)
	}
	lingeringSesID := uuid.NewString()
	_, _ = pamSvc.CreateSession(ctx, pam.PAMSession{
		ID: lingeringSesID, GrantID: grant.ID, TargetID: tgt.ID, TargetName: tgt.Name,
		Protocol: pam.ProtocolSSH, UserID: operator.ID, UserEmail: operator.Email,
		Status: pam.SessionActive, ExpiresAt: grant.ExpiresAt,
	})
	_, killed := pamSvc.RevokeAllForUser(ctx, operator.ID, admin.Email, "Offboarded immediately")
	if killed < 1 {
		t.Fatalf("expected RevokeAllForUser to kill lingering active session, got killed=%d", killed)
	}
	term.mu.Lock()
	foundKill := false
	for _, id := range term.killedIDs {
		if id == lingeringSesID {
			foundKill = true
		}
	}
	term.mu.Unlock()
	if !foundKill {
		t.Fatalf("expected terminator.KillSession on lingering session %s, got %+v", lingeringSesID, term.killedIDs)
	}

	// 3. RecoverOrphanedSessions must refuse to hash a symlinked recording file even when recordingsDir is unset.
	realFile := filepath.Join(dir, "real.cast")
	_ = os.WriteFile(realFile, []byte("secret-cast"), 0o600)
	symFile := filepath.Join(dir, "sym.cast")
	_ = os.Symlink(realFile, symFile)
	symSesID := uuid.NewString()
	_, _ = pamSvc.CreateSession(ctx, pam.PAMSession{
		ID: symSesID, GrantID: grant.ID, TargetID: tgt.ID, TargetName: tgt.Name,
		Protocol: pam.ProtocolSSH, UserID: operator.ID, UserEmail: operator.Email,
		Status: pam.SessionActive, RecordingPath: symFile, ExpiresAt: grant.ExpiresAt,
	})
	if n, err := pamSvc.RecoverOrphanedSessions(ctx); err != nil || n != 1 {
		t.Fatalf("recover symlink orphan: n=%d err=%v", n, err)
	}
	symSes, _ := pamSvc.GetSession(ctx, symSesID)
	if symSes.RecordingSHA256 != "" {
		t.Fatalf("hashRecordingFile must not hash symlinked recording, got sha=%q", symSes.RecordingSHA256)
	}
}
