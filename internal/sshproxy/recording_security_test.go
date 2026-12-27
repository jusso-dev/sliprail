package sshproxy_test

import (
	"archive/zip"
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/jusso-dev/sliprail/internal/api"
	"github.com/jusso-dev/sliprail/internal/audit"
	"github.com/jusso-dev/sliprail/internal/auth"
	"github.com/jusso-dev/sliprail/internal/broker"
	"github.com/jusso-dev/sliprail/internal/config"
	"github.com/jusso-dev/sliprail/internal/pam"
	"github.com/jusso-dev/sliprail/internal/recfile"
	"github.com/jusso-dev/sliprail/internal/sshproxy"
	"github.com/jusso-dev/sliprail/internal/store"
	"github.com/jusso-dev/sliprail/internal/vault"
)

func TestRecordingContainmentSymlinkEscapeBlockedAndGuacServingParity(t *testing.T) {
	ctx := context.Background()
	tmpDir := t.TempDir()
	recDir := filepath.Join(tmpDir, "recordings")
	if err := os.MkdirAll(recDir, 0o700); err != nil {
		t.Fatalf("mkdir recordings: %v", err)
	}
	outsideSecret := filepath.Join(tmpDir, "vault.key")
	if err := os.WriteFile(outsideSecret, []byte("TOP-SECRET-MASTER-KEY-DO-NOT-LEAK"), 0o600); err != nil {
		t.Fatalf("write secret file: %v", err)
	}
	symlinkEscape := filepath.Join(recDir, "escaped.cast")
	if err := os.Symlink(outsideSecret, symlinkEscape); err != nil {
		t.Fatalf("create symlink: %v", err)
	}

	st, err := store.Open(filepath.Join(tmpDir, "containment.db"))
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	defer st.Close()

	key := make([]byte, 32)
	_, _ = rand.Read(key)
	cfg := &config.Config{
		BaseURL:       "http://127.0.0.1",
		OrgName:       "Acme IT AU",
		DataResidency: "Australia (Sydney)",
		RecordingsDir: recDir,
		AuthMode:      config.AuthModeLocal,
		DemoMode:      true,
		SessionTTL:    time.Hour,
		VaultKey:      key,
	}

	auditLog := audit.NewLogger(st, nil)
	authSvc := auth.NewService(st, cfg, auditLog)
	_ = authSvc.SeedDemoUsers(ctx)
	c, _ := vault.NewCipher(key)
	br := broker.NewBroker(st, c, auditLog)
	pamSvc := pam.NewService(st, auditLog, false, key)
	reg := sshproxy.NewSessionRegistry()
	gw := sshproxy.NewGateway(cfg, auditLog, br, pamSvc, reg)
	srv := api.NewServer(cfg, st, auditLog, authSvc, br, pamSvc, gw.RegisterRoutes)

	admin, _, _, _ := authSvc.AuthenticateDemoPersona(ctx, "carol.admin@acme.demo", "127.0.0.1", "test")
	_, audTok, _, _ := authSvc.AuthenticateDemoPersona(ctx, "dave.auditor@acme.demo", "127.0.0.1", "test")
	audCk := &http.Cookie{Name: auth.SessionCookieName, Value: audTok}

	tgt, err := pamSvc.CreateTarget(ctx, admin, "127.0.0.1", pam.TargetInput{
		Name: "syd-contain-01", Protocol: pam.ProtocolSSH, Hostname: "127.0.0.1", Port: 22,
		Environment: pam.EnvProduction, EAMTier: 1,
	})
	if err != nil {
		t.Fatalf("create target: %v", err)
	}
	req, err := pamSvc.CreateRequest(ctx, admin, "127.0.0.1", pam.CreateRequestInput{
		TargetID: tgt.ID, DurationMinutes: 15, Reason: "Containment security verification test",
	})
	if err != nil {
		t.Fatalf("create request: %v", err)
	}

	nowStr := store.FormatTime(time.Now().UTC())
	expStr := store.FormatTime(time.Now().UTC().Add(15 * time.Minute))

	// Session 1: symlink pointing outside SLIPRAIL_RECORDINGS_DIR.
	_, _ = pamSvc.CreateSession(ctx, pam.PAMSession{
		ID: "ses-symlink-escape", GrantID: req.ID, TargetID: tgt.ID, TargetName: tgt.Name,
		Protocol: pam.ProtocolSSH, UserID: admin.ID, UserEmail: admin.Email,
		Status: pam.SessionEnded, RecordingPath: symlinkEscape, RecordingSHA256: "abc",
		StartedAt: nowStr, ExpiresAt: expStr,
	})
	// Session 2: direct traversal path outside SLIPRAIL_RECORDINGS_DIR.
	_, _ = pamSvc.CreateSession(ctx, pam.PAMSession{
		ID: "ses-direct-escape", GrantID: req.ID, TargetID: tgt.ID, TargetName: tgt.Name,
		Protocol: pam.ProtocolSSH, UserID: admin.ID, UserEmail: admin.Email,
		Status: pam.SessionEnded, RecordingPath: outsideSecret, RecordingSHA256: "abc",
		StartedAt: nowStr, ExpiresAt: expStr,
	})
	// Session 3: legitimate .guac RDP recording inside SLIPRAIL_RECORDINGS_DIR.
	guacBytes := []byte("4.size,1.0,4.1280,3.800;4.sync,4.1000;")
	guacPath := filepath.Join(recDir, "ses-rdp-valid.guac")
	if err := os.WriteFile(guacPath, guacBytes, 0o600); err != nil {
		t.Fatalf("write guac file: %v", err)
	}
	guacSum := sha256.Sum256(guacBytes)
	guacHex := hex.EncodeToString(guacSum[:])
	_, _ = pamSvc.CreateSession(ctx, pam.PAMSession{
		ID: "ses-rdp-valid", GrantID: req.ID, TargetID: tgt.ID, TargetName: tgt.Name,
		Protocol: pam.ProtocolRDP, UserID: admin.ID, UserEmail: admin.Email,
		Status: pam.SessionEnded, RecordingPath: guacPath, RecordingSHA256: guacHex,
		RecordingBytes: int64(len(guacBytes)), StartedAt: nowStr, ExpiresAt: expStr,
	})

	doGet := func(path string) *httptest.ResponseRecorder {
		r := httptest.NewRequest(http.MethodGet, path, nil)
		r.AddCookie(audCk)
		rec := httptest.NewRecorder()
		srv.ServeHTTP(rec, r)
		return rec
	}

	// 1. Both symlink escape AND direct outside path MUST return 403 Forbidden across recording, transcript, and evidence-bundle!
	for _, sid := range []string{"ses-symlink-escape", "ses-direct-escape"} {
		for _, suffix := range []string{"/recording", "/transcript", "/evidence-bundle"} {
			rec := doGet("/api/v1/sessions/" + sid + suffix)
			if rec.Code != http.StatusForbidden {
				t.Fatalf("expected 403 on %s%s, got %d (body=%s)", sid, suffix, rec.Code, rec.Body.String())
			}
			if strings.Contains(rec.Body.String(), "TOP-SECRET-MASTER-KEY") {
				t.Fatalf("secret file content leaked on %s%s!", sid, suffix)
			}
		}
	}

	// 2. Verify high-severity session.recording_path_rejected audit events were appended.
	rejEvents, _ := auditLog.Query(ctx, audit.QueryFilter{Action: "session.recording_path_rejected", Limit: 20}, false)
	if len(rejEvents) < 6 {
		t.Fatalf("expected >=6 session.recording_path_rejected audit events, got %d", len(rejEvents))
	}

	// 3. Verify recording sweep flags BOTH escaped paths as path_rejected!
	sweepReq := httptest.NewRequest(http.MethodPost, "/api/v1/sessions/verify-recordings", nil)
	sweepReq.AddCookie(audCk)
	sweepRec := httptest.NewRecorder()
	srv.ServeHTTP(sweepRec, sweepReq)
	if sweepRec.Code != http.StatusOK {
		t.Fatalf("verify-recordings failed: %d %s", sweepRec.Code, sweepRec.Body.String())
	}
	var sweepOut struct {
		Report sshproxy.RecordingSweepReport `json:"report"`
	}
	_ = json.Unmarshal(sweepRec.Body.Bytes(), &sweepOut)
	if sweepOut.Report.AllIntact || sweepOut.Report.Verified != 1 || sweepOut.Report.Corrupted != 2 {
		t.Fatalf("expected 1 verified (.guac) and 2 path_rejected findings, got %+v", sweepOut.Report)
	}

	// 4. Verify legitimate .guac RDP recording downloads with octet-stream + .guac filename,
	//    returns clean 400 on /transcript, and bundles as recording.guac inside /evidence-bundle!
	guacRec := doGet("/api/v1/sessions/ses-rdp-valid/recording?download=1")
	if guacRec.Code != http.StatusOK ||
		guacRec.Header().Get("Content-Type") != "application/octet-stream" ||
		guacRec.Header().Get("X-Sliprail-Recording-Verified") != "true" ||
		!strings.Contains(guacRec.Header().Get("Content-Disposition"), "sliprail-session-ses-rdp-valid.guac") {
		t.Fatalf("unexpected .guac recording download response: code=%d headers=%+v", guacRec.Code, guacRec.Header())
	}

	if trRec := doGet("/api/v1/sessions/ses-rdp-valid/transcript"); trRec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 Bad Request for plain-text transcript of .guac RDP recording, got %d", trRec.Code)
	}

	evRec := doGet("/api/v1/sessions/ses-rdp-valid/evidence-bundle")
	if evRec.Code != http.StatusOK {
		t.Fatalf("expected 200 for .guac evidence bundle, got %d", evRec.Code)
	}
	zr, err := zip.NewReader(bytes.NewReader(evRec.Body.Bytes()), int64(evRec.Body.Len()))
	if err != nil {
		t.Fatalf("open .guac evidence bundle zip: %v", err)
	}
	foundGuac := false
	for _, f := range zr.File {
		if f.Name == "recording.guac" {
			foundGuac = true
		}
		if f.Name == "recording.cast" {
			t.Fatalf("RDP evidence bundle wrongly named recording as recording.cast")
		}
	}
	if !foundGuac {
		t.Fatalf("RDP evidence bundle missing recording.guac")
	}

	// 5. Intra-directory symlink (even pointing to another file INSIDE SLIPRAIL_RECORDINGS_DIR)
	//    must still be rejected by os.Lstat regular-file checks across VerifyRecording,
	//    /recording, /transcript, /evidence-bundle, /verify-recordings, and skipped by /search-transcripts!
	realCast := filepath.Join(recDir, "ses-real-cast.cast")
	realCastBytes := []byte("{\"version\":2,\"width\":80,\"height\":24,\"timestamp\":1766610000}\n[0.1,\"o\",\"SYMLINK-CANARY-TOKEN\\r\\n\"]\n")
	if err := os.WriteFile(realCast, realCastBytes, 0o600); err != nil {
		t.Fatalf("write real cast: %v", err)
	}
	realCastSum := sha256.Sum256(realCastBytes)
	realCastHex := hex.EncodeToString(realCastSum[:])

	intraLink := filepath.Join(recDir, "ses-intra-symlink.cast")
	if err := os.Symlink(realCast, intraLink); err != nil {
		t.Fatalf("create intra-dir symlink: %v", err)
	}
	link, err := recfile.Open(intraLink, nil)
	if ok, _, err := sshproxy.VerifyRecording(link, err, realCastHex); ok || err == nil {
		t.Fatalf("VerifyRecording must reject a symlink even inside the recordings folder: ok=%v err=%v", ok, err)
	}
	_, _ = pamSvc.CreateSession(ctx, pam.PAMSession{
		ID: "ses-intra-symlink", GrantID: req.ID, TargetID: tgt.ID, TargetName: tgt.Name,
		Protocol: pam.ProtocolSSH, UserID: admin.ID, UserEmail: admin.Email,
		Status: pam.SessionEnded, RecordingPath: intraLink, RecordingSHA256: realCastHex,
		RecordingBytes: int64(len(realCastBytes)), StartedAt: nowStr, ExpiresAt: expStr,
	})
	for _, suffix := range []string{"/recording", "/transcript", "/evidence-bundle"} {
		rec := doGet("/api/v1/sessions/ses-intra-symlink" + suffix)
		if rec.Code != http.StatusForbidden {
			t.Fatalf("expected 403 for intra-dir symlink on %s, got %d (body=%s)", suffix, rec.Code, rec.Body.String())
		}
	}
	searchRec := doGet("/api/v1/sessions/search-transcripts?q=SYMLINK-CANARY-TOKEN")
	if searchRec.Code != http.StatusOK {
		t.Fatalf("search-transcripts returned %d: %s", searchRec.Code, searchRec.Body.String())
	}
	if body := searchRec.Body.String(); !strings.Contains(body, `"results":[]`) || !strings.Contains(body, `"unreadable":["ses-intra-symlink"]`) {
		t.Fatalf("search-transcripts must not follow a link inside the folder, and must say that it could not read it: %s", body)
	}
}
