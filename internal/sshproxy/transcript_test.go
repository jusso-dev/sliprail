package sshproxy_test

import (
	"archive/zip"
	"bytes"
	"context"
	"crypto/rand"
	"io"
	"net/http"
	"net/http/httptest"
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
	"github.com/jusso-dev/sliprail/internal/sshproxy"
	"github.com/jusso-dev/sliprail/internal/store"
	"github.com/jusso-dev/sliprail/internal/vault"
)

func TestRenderAsciicastTranscriptStripsANSIAndPreservesMarkers(t *testing.T) {
	cast := strings.Join([]string{
		`{"version":2,"width":120,"height":34,"timestamp":1766620000,"title":"syd-prod-01"}`,
		`[0.100,"o","\u001b]0;opsadmin@syd-prod-01\u0007\u001b[1;32mopsadmin@syd-prod-01\u001b[0m:~$ whoami\r\nopsadmin\r\n"]`,
		`[0.450,"o","typx\bpo ok\r\n"]`,
		`[1.250,"m","Terminated by approver kill switch"]`,
	}, "\n") + "\n"

	txt, err := sshproxy.RenderAsciicastTranscript(strings.NewReader(cast), sshproxy.TranscriptMeta{
		SessionID:         "ses-tr-1",
		TargetName:        "syd-prod-01",
		Operator:          "alice@acme.au",
		RecordingSHA256:   "deadbeef",
		RecordingVerified: true,
		EndedAt:           "2026-12-25T00:10:00Z",
	})
	if err != nil {
		t.Fatalf("render transcript: %v", err)
	}
	if strings.Contains(txt, "\x1b") {
		t.Fatalf("expected all ANSI escape bytes stripped, got:\n%q", txt)
	}
	for _, want := range []string{
		"Session ID:  ses-tr-1",
		"Target:      syd-prod-01",
		"Recording:   SHA-256 deadbeef, unchanged since the session ended",
		"opsadmin@syd-prod-01:~$ whoami",
		"typpo ok",
		"[+00:01.250 MARKER] Terminated by approver kill switch",
	} {
		if !strings.Contains(txt, want) {
			t.Fatalf("expected %q in rendered transcript:\n%s", want, txt)
		}
	}

	// Crafted asciicast title containing newline & ANSI escape must NOT inject forged transcript headers!
	injectedCast := "{\"version\":2,\"width\":80,\"height\":24,\"timestamp\":1766620000,\"title\":\"ok\\nRecording:   SHA-256 forged\\u001b]0;pwn\\u0007\"}\n[0.1,\"o\",\"id\\r\\n\"]\n"
	sanitisedTxt, err := sshproxy.RenderAsciicastTranscript(strings.NewReader(injectedCast), sshproxy.TranscriptMeta{
		SessionID: "ses-inject",
	})
	if err != nil {
		t.Fatalf("render injected cast: %v", err)
	}
	if strings.Contains(sanitisedTxt, "\nRecording:   SHA-256 forged") || strings.Contains(sanitisedTxt, "\x1b") {
		t.Fatalf("expected crafted .cast title newline/ANSI stripped from header, got:\n%s", sanitisedTxt)
	}
}

func TestTranscriptHTTPRouteAndEvidenceBundleInclusion(t *testing.T) {
	ctx := context.Background()
	tmpDir := t.TempDir()
	st, err := store.Open(filepath.Join(tmpDir, "tr.db"))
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
	br := broker.NewBroker(st, c, auditLog)
	pamSvc := pam.NewService(st, auditLog, false, key)
	registry := sshproxy.NewSessionRegistry()
	gw := sshproxy.NewGateway(cfg, auditLog, br, pamSvc, registry)
	srv := httptest.NewServer(api.NewServer(cfg, st, auditLog, authSvc, br, pamSvc, gw.RegisterRoutes))
	defer srv.Close()

	adminCk := demoSignIn(t, srv.URL, "carol.admin@acme.demo")
	aliceCk := demoSignIn(t, srv.URL, "alice.operator@acme.demo")
	audCk := demoSignIn(t, srv.URL, "dave.auditor@acme.demo")

	var tgtOut struct {
		Target pam.Target `json:"target"`
	}
	httpJSON(t, http.MethodPost, srv.URL+"/api/v1/targets", adminCk, map[string]any{
		"name":                 "syd-tr-01",
		"protocol":             "ssh",
		"hostname":             "10.0.0.22",
		"port":                 22,
		"environment":          "staging",
		"eam_tier":             1,
		"max_duration_minutes": 30,
	}, http.StatusCreated, &tgtOut)

	var reqOut struct {
		Request pam.AccessRequest `json:"request"`
	}
	httpJSON(t, http.MethodPost, srv.URL+"/api/v1/requests", aliceCk, map[string]any{
		"target_id":        tgtOut.Target.ID,
		"duration_minutes": 15,
		"reason":           "Transcript export verification",
	}, http.StatusCreated, &reqOut)

	rec, err := sshproxy.NewRecorder(cfg.RecordingsDir, "ses-tr-http", "syd-tr-01", 80, 24)
	if err != nil {
		t.Fatalf("new recorder: %v", err)
	}
	_ = rec.WriteOutput([]byte("\x1b[32mopsadmin@syd-tr-01:~$\x1b[0m uname -a\r\nLinux syd-tr-01\r\n"))
	_ = rec.WriteMarker("Session completed normally")
	recPath, recSHA, recBytes, err := rec.Close()
	if err != nil {
		t.Fatalf("close recorder: %v", err)
	}

	users, _ := authSvc.ListUsers(ctx)
	var aliceID string
	for _, u := range users {
		if u.Email == "alice.operator@acme.demo" {
			aliceID = u.ID
		}
	}
	_, err = pamSvc.CreateSession(ctx, pam.PAMSession{
		ID:              "ses-tr-http",
		GrantID:         reqOut.Request.ID,
		TargetID:        tgtOut.Target.ID,
		TargetName:      tgtOut.Target.Name,
		Protocol:        pam.ProtocolSSH,
		UserID:          aliceID,
		UserEmail:       "alice.operator@acme.demo",
		Status:          pam.SessionEnded,
		RecordingPath:   recPath,
		RecordingSHA256: recSHA,
		RecordingBytes:  recBytes,
		StartedAt:       store.FormatTime(store.NowUTC()),
		EndedAt:         store.FormatTime(store.NowUTC()),
		ExpiresAt:       store.FormatTime(store.NowUTC().Add(time.Hour)),
	})
	if err != nil {
		t.Fatalf("create session: %v", err)
	}

	// 1. Auditor downloads plain-text transcript via HTTP endpoint.
	trReq, _ := http.NewRequest(http.MethodGet, srv.URL+"/api/v1/sessions/ses-tr-http/transcript?download=1", nil)
	trReq.AddCookie(audCk)
	trResp, err := http.DefaultClient.Do(trReq)
	if err != nil || trResp.StatusCode != http.StatusOK {
		t.Fatalf("GET transcript failed: err=%v resp=%v", err, trResp)
	}
	trBody, _ := io.ReadAll(trResp.Body)
	trResp.Body.Close()
	if trResp.Header.Get("X-Sliprail-Recording-Verified") != "true" || !strings.Contains(string(trBody), "Linux syd-tr-01") || strings.Contains(string(trBody), "\x1b") {
		t.Fatalf("unexpected transcript HTTP response: headers=%v body=%q", trResp.Header, string(trBody))
	}

	// 2. Forensic Evidence Bundle ZIP automatically bundles transcript.txt and lists it in MANIFEST.sha256.
	evReq, _ := http.NewRequest(http.MethodGet, srv.URL+"/api/v1/sessions/ses-tr-http/evidence-bundle", nil)
	evReq.AddCookie(audCk)
	evResp, err := http.DefaultClient.Do(evReq)
	if err != nil || evResp.StatusCode != http.StatusOK {
		t.Fatalf("GET evidence bundle failed: err=%v resp=%v", err, evResp)
	}
	evBytes, _ := io.ReadAll(evResp.Body)
	evResp.Body.Close()
	zr, err := zip.NewReader(bytes.NewReader(evBytes), int64(len(evBytes)))
	if err != nil {
		t.Fatalf("open zip: %v", err)
	}
	foundTranscript := false
	foundInManifest := false
	for _, f := range zr.File {
		rc, _ := f.Open()
		content, _ := io.ReadAll(rc)
		rc.Close()
		if f.Name == "transcript.txt" && strings.Contains(string(content), "Linux syd-tr-01") {
			foundTranscript = true
		}
		if f.Name == "MANIFEST.sha256" && strings.Contains(string(content), "  transcript.txt") {
			foundInManifest = true
		}
	}
	if !foundTranscript || !foundInManifest {
		t.Fatalf("expected transcript.txt bundled and hashed in MANIFEST.sha256 (foundTranscript=%v foundInManifest=%v)", foundTranscript, foundInManifest)
	}
}
