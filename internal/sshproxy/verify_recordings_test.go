package sshproxy_test

import (
	"context"
	"crypto/rand"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/jusso-dev/sliprail/internal/api"
	"github.com/jusso-dev/sliprail/internal/audit"
	"github.com/jusso-dev/sliprail/internal/auth"
	"github.com/jusso-dev/sliprail/internal/broker"
	"github.com/jusso-dev/sliprail/internal/config"
	"github.com/jusso-dev/sliprail/internal/pam"
	"github.com/jusso-dev/sliprail/internal/sshproxy"
	"github.com/jusso-dev/sliprail/internal/store"
	"github.com/jusso-dev/sliprail/internal/vault"
)

func TestSessionRecordingIntegritySweepDetectsTamperingAndMissingFiles(t *testing.T) {
	ctx := context.Background()
	tmpDir := t.TempDir()
	st, err := store.Open(filepath.Join(tmpDir, "sweep.db"))
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	defer st.Close()

	key := make([]byte, 32)
	_, _ = rand.Read(key)
	cfg := &config.Config{
		BaseURL:       "http://127.0.0.1",
		RecordingsDir: filepath.Join(tmpDir, "recordings"),
		AuthMode:      config.AuthModeLocal,
		DemoMode:      true,
		SessionTTL:    time.Hour,
		VaultKey:      key,
	}

	auditLog := audit.NewLogger(st, nil)
	authSvc := auth.NewService(st, cfg, auditLog)
	_ = authSvc.SeedDemoUsers(ctx)
	c, _ := vault.NewCipher(key)
	credBroker := broker.NewBroker(st, c, auditLog)
	pamSvc := pam.NewService(st, auditLog, false, key)
	registry := sshproxy.NewSessionRegistry()
	gw := sshproxy.NewGateway(cfg, auditLog, credBroker, pamSvc, registry)
	srv := httptest.NewServer(api.NewServer(cfg, st, auditLog, authSvc, credBroker, pamSvc, gw.RegisterRoutes))
	defer srv.Close()

	adminCk := demoSignIn(t, srv.URL, "carol.admin@acme.demo")
	opCk := demoSignIn(t, srv.URL, "alice.operator@acme.demo")
	audCk := demoSignIn(t, srv.URL, "dave.auditor@acme.demo")

	// 1. Operator must be denied (403).
	httpJSON(t, http.MethodPost, srv.URL+"/api/v1/sessions/verify-recordings", opCk, nil, http.StatusForbidden, nil)

	// Seed a target, request, and 3 sessions: valid, pruned, and one we'll tamper/delete.
	var tgtOut struct {
		Target pam.Target `json:"target"`
	}
	httpJSON(t, http.MethodPost, srv.URL+"/api/v1/targets", adminCk, map[string]any{
		"name":                 "syd-sweep-01",
		"protocol":             "ssh",
		"hostname":             "10.10.0.9",
		"port":                 22,
		"environment":          "production",
		"eam_tier":             1,
		"max_duration_minutes": 30,
	}, http.StatusCreated, &tgtOut)

	var reqOut struct {
		Request pam.AccessRequest `json:"request"`
	}
	httpJSON(t, http.MethodPost, srv.URL+"/api/v1/requests", opCk, map[string]any{
		"target_id":        tgtOut.Target.ID,
		"duration_minutes": 15,
		"reason":           "Recording integrity sweep fixture",
	}, http.StatusCreated, &reqOut)

	makeSealed := func(id, content string) (string, string, int64) {
		rec, rErr := sshproxy.NewRecorder(cfg.RecordingsDir, id, "sweep", 80, 24)
		if rErr != nil {
			t.Fatalf("new recorder %s: %v", id, rErr)
		}
		_ = rec.WriteOutput([]byte(content))
		p, sha, sz, cErr := rec.Close()
		if cErr != nil {
			t.Fatalf("close recorder %s: %v", id, cErr)
		}
		return p, sha, sz
	}

	p1, sha1, sz1 := makeSealed("ses-intact", "whoami\r\nopsadmin\r\n")
	p2, sha2, sz2 := makeSealed("ses-tamper", "id\r\nuid=1000\r\n")

	nowStr := store.FormatTime(store.NowUTC())
	expStr := store.FormatTime(store.NowUTC().Add(15 * time.Minute))

	for _, s := range []pam.PAMSession{
		{
			ID: "ses-intact", GrantID: reqOut.Request.ID, TargetID: tgtOut.Target.ID, TargetName: tgtOut.Target.Name,
			Protocol: pam.ProtocolSSH, UserID: reqOut.Request.RequesterID, UserEmail: reqOut.Request.RequesterEmail,
			Status: pam.SessionEnded, RecordingPath: p1, RecordingSHA256: sha1, RecordingBytes: sz1,
			StartedAt: nowStr, EndedAt: nowStr, ExpiresAt: expStr,
		},
		{
			ID: "ses-tamper", GrantID: reqOut.Request.ID, TargetID: tgtOut.Target.ID, TargetName: tgtOut.Target.Name,
			Protocol: pam.ProtocolSSH, UserID: reqOut.Request.RequesterID, UserEmail: reqOut.Request.RequesterEmail,
			Status: pam.SessionEnded, RecordingPath: p2, RecordingSHA256: sha2, RecordingBytes: sz2,
			StartedAt: nowStr, EndedAt: nowStr, ExpiresAt: expStr,
		},
		{
			ID: "ses-pruned", GrantID: reqOut.Request.ID, TargetID: tgtOut.Target.ID, TargetName: tgtOut.Target.Name,
			Protocol: pam.ProtocolSSH, UserID: reqOut.Request.RequesterID, UserEmail: reqOut.Request.RequesterEmail,
			Status: pam.SessionEnded, RecordingPath: "", RecordingSHA256: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
			StartedAt: nowStr, EndedAt: nowStr, ExpiresAt: expStr,
		},
	} {
		if _, err := pamSvc.CreateSession(ctx, s); err != nil {
			t.Fatalf("create session %s: %v", s.ID, err)
		}
	}

	// 2. Initial sweep: 2 verified, 1 pruned, 0 missing/corrupted -> AllIntact=true.
	var rep1 struct {
		Report sshproxy.RecordingSweepReport `json:"report"`
	}
	httpJSON(t, http.MethodPost, srv.URL+"/api/v1/sessions/verify-recordings", audCk, nil, http.StatusOK, &rep1)
	if !rep1.Report.AllIntact || rep1.Report.Verified != 2 || rep1.Report.Pruned != 1 || rep1.Report.Corrupted != 0 || rep1.Report.Missing != 0 {
		t.Fatalf("expected clean initial sweep, got %+v", rep1.Report)
	}

	// 3. Tamper 1 byte in ses-tamper and delete ses-intact -> sweep MUST flag both with critical audit event!
	orig, _ := os.ReadFile(p2)
	if err := os.WriteFile(p2, append(orig, ' '), 0o600); err != nil {
		t.Fatalf("tamper file: %v", err)
	}
	if err := os.Remove(p1); err != nil {
		t.Fatalf("delete file: %v", err)
	}

	var rep2 struct {
		Report sshproxy.RecordingSweepReport `json:"report"`
	}
	httpJSON(t, http.MethodPost, srv.URL+"/api/v1/sessions/verify-recordings", audCk, nil, http.StatusOK, &rep2)
	if rep2.Report.AllIntact || rep2.Report.Corrupted != 1 || rep2.Report.Missing != 1 || len(rep2.Report.Findings) != 2 {
		t.Fatalf("expected 1 corrupted + 1 missing finding, got %+v", rep2.Report)
	}

	events, err := auditLog.Query(ctx, audit.QueryFilter{Action: "sessions.recordings_verified", Severity: "critical"}, false)
	if err != nil || len(events) != 1 || events[0].Outcome != "failed" {
		t.Fatalf("expected 1 critical failed sessions.recordings_verified audit event, got len=%d err=%v", len(events), err)
	}

	// 4. Verify sweep covers ALL historical sessions past the UI 200-row ListSessions limit!
	olderTS := store.FormatTime(store.NowUTC().Add(-48 * time.Hour))
	pOld, shaOld, szOld := makeSealed("ses-older-than-200", "cat /etc/hostname\r\n")
	if _, err := pamSvc.CreateSession(ctx, pam.PAMSession{
		ID: "ses-older-than-200", GrantID: reqOut.Request.ID, TargetID: tgtOut.Target.ID, TargetName: tgtOut.Target.Name,
		Protocol: pam.ProtocolSSH, UserID: reqOut.Request.RequesterID, UserEmail: reqOut.Request.RequesterEmail,
		Status: pam.SessionEnded, RecordingPath: pOld, RecordingSHA256: shaOld, RecordingBytes: szOld,
		StartedAt: olderTS, EndedAt: olderTS, ExpiresAt: expStr,
	}); err != nil {
		t.Fatalf("create old session: %v", err)
	}
	for i := 0; i < 205; i++ {
		ts := store.FormatTime(store.NowUTC().Add(time.Duration(i+1) * time.Second))
		if _, err := pamSvc.CreateSession(ctx, pam.PAMSession{
			ID: fmt.Sprintf("ses-filler-%03d", i), GrantID: reqOut.Request.ID, TargetID: tgtOut.Target.ID, TargetName: tgtOut.Target.Name,
			Protocol: pam.ProtocolSSH, UserID: reqOut.Request.RequesterID, UserEmail: reqOut.Request.RequesterEmail,
			Status: pam.SessionEnded, RecordingPath: "", RecordingSHA256: "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
			StartedAt: ts, EndedAt: ts, ExpiresAt: expStr,
		}); err != nil {
			t.Fatalf("create filler session %d: %v", i, err)
		}
	}
	// Tamper the oldest session (#209) and verify the streaming sweep STILL detects it!
	if err := os.WriteFile(pOld, []byte("corrupted-beyond-200"), 0o600); err != nil {
		t.Fatalf("tamper old recording: %v", err)
	}
	var rep3 struct {
		Report sshproxy.RecordingSweepReport `json:"report"`
	}
	httpJSON(t, http.MethodPost, srv.URL+"/api/v1/sessions/verify-recordings", audCk, nil, http.StatusOK, &rep3)
	if rep3.Report.TotalWithDigest != 209 || rep3.Report.Corrupted != 2 || rep3.Report.Missing != 1 || rep3.Report.Pruned != 206 {
		t.Fatalf("expected streaming sweep to verify all 209 sessions (corrupted=2, missing=1, pruned=206), got %+v", rep3.Report)
	}
}
