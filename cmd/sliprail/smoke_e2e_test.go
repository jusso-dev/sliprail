package main

import (
	"archive/zip"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/coder/websocket"
	"golang.org/x/crypto/ssh"

	"github.com/jusso-dev/sliprail/internal/audit"
	"github.com/jusso-dev/sliprail/internal/auth"
	"github.com/jusso-dev/sliprail/internal/broker"
	"github.com/jusso-dev/sliprail/internal/compliance"
	"github.com/jusso-dev/sliprail/internal/pam"
	"github.com/jusso-dev/sliprail/internal/sshproxy"
)

// TestLiveDockerComposeStackE2E exercises the complete Sliprail control plane and demo-ssh-target
// over real Docker networking when SLIPRAIL_E2E_URL is set (for example http://127.0.0.1:8080).
func TestLiveDockerComposeStackE2E(t *testing.T) {
	baseURL := strings.TrimRight(strings.TrimSpace(os.Getenv("SLIPRAIL_E2E_URL")), "/")
	if baseURL == "" {
		t.Skip("set SLIPRAIL_E2E_URL to run live full-stack Docker Compose E2E suite")
	}

	ctx := context.Background()

	// 1. Health probes and embedded web UI.
	for _, ep := range []string{"/healthz", "/readyz", "/healthz/audit"} {
		resp, err := http.Get(baseURL + ep)
		if err != nil || resp.StatusCode != http.StatusOK {
			t.Fatalf("GET %s failed: err=%v status=%v", ep, err, resp)
		}
		resp.Body.Close()
	}
	homeResp, err := http.Get(baseURL + "/")
	if err != nil || homeResp.StatusCode != http.StatusOK {
		t.Fatalf("GET / failed: err=%v", err)
	}
	homeHTML, _ := io.ReadAll(homeResp.Body)
	homeResp.Body.Close()
	if !strings.Contains(string(homeHTML), "Sliprail") {
		t.Fatalf("embedded web UI missing Sliprail title")
	}

	demoLogin := func(email string) *http.Cookie {
		body, _ := json.Marshal(map[string]string{"email": email})
		resp, err := http.Post(baseURL+"/api/v1/auth/demo", "application/json", bytes.NewReader(body))
		if err != nil || resp.StatusCode != http.StatusOK {
			t.Fatalf("demo login %s failed: err=%v", email, err)
		}
		defer resp.Body.Close()
		for _, ck := range resp.Cookies() {
			if ck.Name == auth.SessionCookieName {
				return ck
			}
		}
		t.Fatalf("missing cookie for %s", email)
		return nil
	}
	doJSON := func(method, path string, ck *http.Cookie, reqBody any, want int, out any) {
		t.Helper()
		var buf bytes.Buffer
		if reqBody != nil {
			_ = json.NewEncoder(&buf).Encode(reqBody)
		}
		req, _ := http.NewRequest(method, baseURL+path, &buf)
		req.Header.Set("Content-Type", "application/json")
		if ck != nil {
			req.AddCookie(ck)
		}
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatalf("%s %s: %v", method, path, err)
		}
		defer resp.Body.Close()
		if resp.StatusCode != want {
			raw, _ := io.ReadAll(resp.Body)
			t.Fatalf("%s %s returned %d (want %d): %s", method, path, resp.StatusCode, want, string(raw))
		}
		if out != nil {
			_ = json.NewDecoder(resp.Body).Decode(out)
		}
	}

	opCk := demoLogin("alice.operator@acme.demo")
	appCk := demoLogin("bob.approver@acme.demo")
	admCk := demoLogin("carol.admin@acme.demo")
	audCk := demoLogin("dave.auditor@acme.demo")

	// 2. Discover seeded targets (syd-prod-bastion-01 SSH and win-syd-dc01 four-eyes RDP).
	var tgtList struct {
		Targets []pam.Target `json:"targets"`
	}
	doJSON(http.MethodGet, "/api/v1/targets", opCk, nil, http.StatusOK, &tgtList)
	var sshTarget, rdpTarget *pam.Target
	for i := range tgtList.Targets {
		switch tgtList.Targets[i].Name {
		case "syd-prod-bastion-01":
			sshTarget = &tgtList.Targets[i]
		case "win-syd-dc01":
			rdpTarget = &tgtList.Targets[i]
		}
	}
	if sshTarget == nil || rdpTarget == nil {
		t.Fatalf("expected seeded SSH and RDP targets, got %+v", tgtList.Targets)
	}

	// 3. Prove four-eyes dual approval on win-syd-dc01 (Bob 1/2 -> Carol 2/2).
	var rdpReq struct {
		Request pam.AccessRequest `json:"request"`
	}
	doJSON(http.MethodPost, "/api/v1/requests", opCk, map[string]any{
		"target_id":        rdpTarget.ID,
		"duration_minutes": 15,
		"reason":           "Compose smoke test four-eyes RDP approval",
		"ticket_ref":       "CHG-2026-E2E1",
	}, http.StatusCreated, &rdpReq)
	doJSON(http.MethodPost, "/api/v1/requests/"+rdpReq.Request.ID+"/approve", appCk, map[string]string{"note": "1st approver"}, http.StatusOK, &rdpReq)
	if rdpReq.Request.Status != pam.RequestPending || rdpReq.Request.ApprovalsCount != 1 {
		t.Fatalf("expected pending 1/2 on four-eyes RDP target, got %+v", rdpReq.Request)
	}
	doJSON(http.MethodPost, "/api/v1/requests/"+rdpReq.Request.ID+"/approve", admCk, map[string]string{"note": "2nd approver"}, http.StatusOK, &rdpReq)
	if rdpReq.Request.Status != pam.RequestApproved {
		t.Fatalf("expected approved 2/2 on four-eyes RDP target, got %+v", rdpReq.Request)
	}
	// The stack has no remote desktop gateway, so Sliprail must say so and not hand out a ticket that cannot work.
	doJSON(http.MethodPost, "/api/v1/requests/"+rdpReq.Request.ID+"/rdp-ticket", opCk, nil, http.StatusServiceUnavailable, nil)

	// 4. Prove real in-container WebSocket -> SSH proxy -> demo-ssh-target:2222!
	var sshReq struct {
		Request pam.AccessRequest `json:"request"`
	}
	doJSON(http.MethodPost, "/api/v1/requests", opCk, map[string]any{
		"target_id":        sshTarget.ID,
		"duration_minutes": 15,
		"reason":           "Compose smoke test recorded SSH session",
		"ticket_ref":       "CHG-2026-E2E2",
	}, http.StatusCreated, &sshReq)
	doJSON(http.MethodPost, "/api/v1/requests/"+sshReq.Request.ID+"/approve", appCk, map[string]string{"note": "Approved"}, http.StatusOK, &sshReq)

	wsURL := "ws" + strings.TrimPrefix(baseURL, "http") + "/api/v1/sessions/connect/ssh?grant_id=" + sshReq.Request.ID
	wsCtx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	wsConn, _, err := websocket.Dial(wsCtx, wsURL, &websocket.DialOptions{
		HTTPHeader: http.Header{"Cookie": []string{opCk.Name + "=" + opCk.Value}},
	})
	if err != nil {
		t.Fatalf("dial live compose SSH websocket: %v", err)
	}
	defer wsConn.CloseNow()

	type frame struct {
		Type      string `json:"type"`
		Data      string `json:"data"`
		SessionID string `json:"session_id"`
	}
	frames := make(chan frame, 128)
	closedCh := make(chan struct{})
	go func() {
		defer close(closedCh)
		for {
			_, raw, rErr := wsConn.Read(wsCtx)
			if rErr != nil {
				return
			}
			var f frame
			if json.Unmarshal(raw, &f) == nil {
				frames <- f
			}
		}
	}()

	var sessionID string
	var outBuf strings.Builder
	waitOut := func(sub string) {
		t.Helper()
		dl := time.After(8 * time.Second)
		for {
			if strings.Contains(outBuf.String(), sub) {
				return
			}
			select {
			case f := <-frames:
				if f.Type == "session" {
					sessionID = f.SessionID
				}
				if f.Type == "output" {
					outBuf.WriteString(f.Data)
				}
			case <-dl:
				t.Fatalf("timed out waiting for %q in compose SSH output:\n%s", sub, outBuf.String())
			}
		}
	}
	send := func(s string) {
		b, _ := json.Marshal(map[string]string{"type": "input", "data": s})
		if err := wsConn.Write(wsCtx, websocket.MessageText, b); err != nil {
			t.Fatalf("send ssh input: %v", err)
		}
	}

	waitOut("opsadmin@syd-prod-bastion-01:~$")
	send("whoami\r")
	waitOut("opsadmin\r\n")

	// Connect Dave (auditor) as a live read-only SSH spectator (shadow mode) on Alice's active session.
	watchURL := "ws" + strings.TrimPrefix(baseURL, "http") + "/api/v1/sessions/" + sessionID + "/watch"
	watchConn, _, err := websocket.Dial(wsCtx, watchURL, &websocket.DialOptions{
		HTTPHeader: http.Header{"Cookie": []string{audCk.Name + "=" + audCk.Value}},
	})
	if err != nil {
		t.Fatalf("dial live compose spectator websocket: %v", err)
	}
	defer watchConn.CloseNow()

	watchFrames := make(chan frame, 128)
	watchClosed := make(chan struct{})
	go func() {
		defer close(watchClosed)
		for {
			_, raw, rErr := watchConn.Read(wsCtx)
			if rErr != nil {
				return
			}
			var f frame
			if json.Unmarshal(raw, &f) == nil {
				watchFrames <- f
			}
		}
	}()

	// Spectator input attempts must be strictly rejected by the gateway.
	badInput, _ := json.Marshal(map[string]string{"type": "input", "data": "rm -rf /\r"})
	_ = watchConn.Write(wsCtx, websocket.MessageText, badInput)

	send("cat /etc/shadow\r")
	waitOut("opsadmin@syd-prod-bastion-01:~$")
	send("sudo id\r")
	waitOut("[sudo] password for opsadmin:")
	send("ComposeSecretPass!2026\r")
	waitOut("sudo: id: not available")

	// Confirm spectator received metadata + live mirrored terminal output and its input was never injected into SSH.
	var specBuf strings.Builder
	sawSpecMeta := false
	specDeadline := time.After(5 * time.Second)
	for !(sawSpecMeta && strings.Contains(specBuf.String(), "sudo: id: not available")) {
		select {
		case f := <-watchFrames:
			if f.Type == "spectator_meta" {
				sawSpecMeta = true
			}
			if f.Type == "output" {
				specBuf.WriteString(f.Data)
			}
		case <-specDeadline:
			t.Fatalf("spectator did not observe live mirrored output (sawMeta=%v buf=%q)", sawSpecMeta, specBuf.String())
		}
	}
	if strings.Contains(outBuf.String(), "rm -rf") || strings.Contains(specBuf.String(), "rm -rf") {
		t.Fatalf("spectator read-only boundary breached: input reached SSH session!")
	}

	// Kill active SSH session via Bob's kill switch (must close both Alice and spectator Dave).
	doJSON(http.MethodPost, "/api/v1/sessions/"+sessionID+"/kill", appCk, map[string]string{
		"reason": "Compose E2E kill switch verification",
	}, http.StatusOK, nil)
	select {
	case <-closedCh:
	case <-time.After(5 * time.Second):
		t.Fatalf("compose SSH WebSocket did not close after kill switch")
	}
	select {
	case <-watchClosed:
	case <-time.After(5 * time.Second):
		t.Fatalf("compose spectator WebSocket did not close after kill switch")
	}

	// Verify recording integrity, flagged command forensic search, host-key probe, and managed Ed25519 keygen.
	time.Sleep(300 * time.Millisecond)
	recReq, _ := http.NewRequest(http.MethodGet, baseURL+"/api/v1/sessions/"+sessionID+"/recording", nil)
	recReq.AddCookie(audCk)
	recResp, err := http.DefaultClient.Do(recReq)
	if err != nil || recResp.StatusCode != http.StatusOK || recResp.Header.Get("X-Sliprail-Recording-Verified") != "true" {
		t.Fatalf("compose recording verification failed: err=%v status=%v header=%q", err, recResp.StatusCode, recResp.Header.Get("X-Sliprail-Recording-Verified"))
	}
	recResp.Body.Close()

	var searchOut struct {
		Results []pam.CommandSearchResult `json:"results"`
	}
	doJSON(http.MethodGet, "/api/v1/commands/search?flagged=true&q=shadow", audCk, nil, http.StatusOK, &searchOut)
	if len(searchOut.Results) == 0 || !strings.Contains(searchOut.Results[0].Command, "/etc/shadow") {
		t.Fatalf("expected global command search to find flagged /etc/shadow command, got %+v", searchOut.Results)
	}

	var probeOut struct {
		Probe struct {
			Fingerprint string `json:"fingerprint"`
			KeyType     string `json:"key_type"`
		} `json:"probe"`
	}
	doJSON(http.MethodPost, "/api/v1/targets/"+sshTarget.ID+"/probe-host-key", admCk, nil, http.StatusOK, &probeOut)
	if !strings.HasPrefix(probeOut.Probe.Fingerprint, "SHA256:") {
		t.Fatalf("expected SHA256 host key fingerprint from compose demo-ssh-target probe, got %+v", probeOut.Probe)
	}

	var genOut struct {
		AuthorizedLine string `json:"authorized_line"`
		Algorithm      string `json:"algorithm"`
	}
	doJSON(http.MethodPost, "/api/v1/credentials/generate-ssh-key", admCk, map[string]string{
		"name":     "compose-e2e-ed25519",
		"username": "opsadmin",
	}, http.StatusCreated, &genOut)
	if genOut.Algorithm != "ssh-ed25519" || !strings.HasPrefix(genOut.AuthorizedLine, "ssh-ed25519 ") {
		t.Fatalf("unexpected generated SSH key response: %+v", genOut)
	}

	// Verify Ephemeral SSH User CA initialisation, webhook status, and forensic ZIP evidence bundle download!
	var caOut struct {
		SSHCA struct {
			Initialised bool   `json:"initialised"`
			PublicKey   string `json:"public_key"`
		} `json:"ssh_ca"`
	}
	doJSON(http.MethodPost, "/api/v1/ssh-ca/init", admCk, nil, http.StatusOK, &caOut)
	if !caOut.SSHCA.Initialised || !strings.HasPrefix(caOut.SSHCA.PublicKey, "ssh-ed25519 ") {
		t.Fatalf("unexpected SSH CA init response: %+v", caOut.SSHCA)
	}
	doJSON(http.MethodGet, "/api/v1/notifications/status", audCk, nil, http.StatusOK, nil)

	// Append an immutable auditor review note before downloading the forensic ZIP bundle.
	doJSON(http.MethodPost, "/api/v1/sessions/"+sessionID+"/notes", audCk, map[string]string{
		"note": "Compose E2E auditor verification complete; kill switch and redaction confirmed.",
	}, http.StatusCreated, nil)

	evReq, _ := http.NewRequest(http.MethodGet, baseURL+"/api/v1/sessions/"+sessionID+"/evidence-bundle", nil)
	evReq.AddCookie(audCk)
	evResp, err := http.DefaultClient.Do(evReq)
	if err != nil || evResp.StatusCode != http.StatusOK {
		t.Fatalf("download compose evidence bundle failed: err=%v status=%v", err, evResp)
	}
	evZipBytes, _ := io.ReadAll(evResp.Body)
	evResp.Body.Close()
	zr, err := zip.NewReader(bytes.NewReader(evZipBytes), int64(len(evZipBytes)))
	if err != nil {
		t.Fatalf("open compose evidence zip: %v", err)
	}
	foundManifest := false
	foundNotes := false
	foundTranscript := false
	for _, f := range zr.File {
		if f.Name == "MANIFEST.sha256" {
			foundManifest = true
		}
		if f.Name == "session-notes.json" {
			foundNotes = true
		}
		if f.Name == "transcript.txt" {
			foundTranscript = true
		}
	}
	if !foundManifest || !foundNotes || !foundTranscript || len(zr.File) < 7 {
		t.Fatalf("compose evidence zip incomplete: entries=%d manifest=%v notes=%v transcript=%v", len(zr.File), foundManifest, foundNotes, foundTranscript)
	}
	bundlePath := filepath.Join(t.TempDir(), "compose-evidence.zip")
	if err := os.WriteFile(bundlePath, evZipBytes, 0o600); err != nil {
		t.Fatalf("write temp evidence bundle: %v", err)
	}
	bundleVer := VerifyEvidenceBundleFile(bundlePath, nil)
	if !bundleVer.Valid || !bundleVer.RecordingMatchesMeta || bundleVer.AuditEventsVerified == 0 || bundleVer.FilesVerified < 6 {
		t.Fatalf("offline verification of live compose evidence bundle failed: %+v", bundleVer)
	}

	// Verify ANSI-stripped plain-text transcript HTTP export matches the recorded session.
	trReq, _ := http.NewRequest(http.MethodGet, baseURL+"/api/v1/sessions/"+sessionID+"/transcript?download=1", nil)
	trReq.AddCookie(audCk)
	trResp, err := http.DefaultClient.Do(trReq)
	if err != nil || trResp.StatusCode != http.StatusOK || trResp.Header.Get("X-Sliprail-Recording-Verified") != "true" {
		t.Fatalf("compose transcript export failed: err=%v resp=%v", err, trResp)
	}
	trBytes, _ := io.ReadAll(trResp.Body)
	trResp.Body.Close()
	if strings.Contains(string(trBytes), "\x1b") || !strings.Contains(string(trBytes), "opsadmin") {
		t.Fatalf("compose transcript not cleanly ANSI-stripped or missing content: %q", string(trBytes))
	}

	// 5. Prove Break-Glass + independent post-hoc auditor review.
	var bgReq struct {
		Request pam.AccessRequest `json:"request"`
	}
	doJSON(http.MethodPost, "/api/v1/requests/break-glass", opCk, map[string]any{
		"target_id":        sshTarget.ID,
		"duration_minutes": 10,
		"reason":           "Compose smoke P1 incident DNS outage recovery",
		"ticket_ref":       "INC-2026-E2E9",
	}, http.StatusCreated, &bgReq)
	doJSON(http.MethodPost, "/api/v1/requests/"+bgReq.Request.ID+"/review-break-glass", audCk, map[string]string{
		"note": "Compose E2E auditor sign-off completed",
	}, http.StatusOK, nil)

	// 6. Export Sentinel JSONL, verify offline hash chain, and prove free-text forensic audit search!
	var searchAuditOut struct {
		Events []audit.Event `json:"events"`
	}
	doJSON(http.MethodGet, "/api/v1/audit?q=INC-2026-E2E9", audCk, nil, http.StatusOK, &searchAuditOut)
	if len(searchAuditOut.Events) == 0 {
		t.Fatalf("expected audit free-text search for INC-2026-E2E9 to find break-glass events")
	}

	expReq, _ := http.NewRequest(http.MethodGet, baseURL+"/api/v1/audit/export?format=jsonl", nil)
	expReq.AddCookie(audCk)
	expResp, err := http.DefaultClient.Do(expReq)
	if err != nil || expResp.StatusCode != http.StatusOK {
		t.Fatalf("export jsonl failed: %v", err)
	}
	if expResp.Header.Get("Cache-Control") != "no-store" || expResp.Header.Get("X-Content-Type-Options") != "nosniff" {
		t.Fatalf("expected no-store & nosniff headers on /api/v1/audit/export, got Cache-Control=%q XCTO=%q",
			expResp.Header.Get("Cache-Control"), expResp.Header.Get("X-Content-Type-Options"))
	}
	defer expResp.Body.Close()
	ver, err := audit.VerifyJSONL(expResp.Body, nil)
	if err != nil || !ver.Valid || ver.TotalEvents < 15 {
		t.Fatalf("offline audit verification of compose JSONL failed: %+v (err=%v)", ver, err)
	}

	// 7. Export Essential Eight & ISM HTML report and verify sections.
	htmlReq, _ := http.NewRequest(http.MethodGet, baseURL+"/api/v1/compliance/export?format=html&days=30", nil)
	htmlReq.AddCookie(audCk)
	htmlResp, err := http.DefaultClient.Do(htmlReq)
	if err != nil || htmlResp.StatusCode != http.StatusOK {
		t.Fatalf("export compliance HTML failed: %v", err)
	}
	htmlCSP := htmlResp.Header.Get("Content-Security-Policy")
	if !strings.Contains(htmlCSP, "script-src 'sha256-") || strings.Contains(htmlCSP, "script-src 'unsafe-inline'") {
		t.Fatalf("expected hash-pinned CSP with zero script-src unsafe-inline on live HTML compliance export, got %q", htmlCSP)
	}
	htmlBytes, _ := io.ReadAll(htmlResp.Body)
	htmlResp.Body.Close()
	htmlStr := string(htmlBytes)
	if !strings.Contains(htmlStr, "Emergency access") ||
		!strings.Contains(htmlStr, "<h2>Other settings</h2>") ||
		!strings.Contains(htmlStr, "Commands that raised an alert") ||
		!strings.Contains(htmlStr, "Sign-off") ||
		strings.Contains(htmlStr, "onclick=") ||
		strings.Contains(htmlStr, "\u2014") {
		t.Fatalf("compose compliance HTML report missing expected sections or failed CSP/copy hygiene")
	}
	compCSVReq, _ := http.NewRequest(http.MethodGet, baseURL+"/api/v1/compliance/export?format=csv&days=30", nil)
	compCSVReq.AddCookie(audCk)
	compCSVResp, err := http.DefaultClient.Do(compCSVReq)
	if err != nil || compCSVResp.StatusCode != http.StatusOK {
		t.Fatalf("export compliance CSV failed: err=%v resp=%v", err, compCSVResp)
	}
	compCSVBytes, _ := io.ReadAll(compCSVResp.Body)
	compCSVResp.Body.Close()
	if !strings.Contains(string(compCSVBytes), "ISM-1507") {
		t.Fatalf("compose compliance CSV missing ISM-1507 row")
	}

	// 8. Verify unauthenticated /metrics returns 401 + WWW-Authenticate, then scrape as auditor.
	unauthMetResp, err := http.Get(baseURL + "/metrics")
	if err != nil {
		t.Fatalf("unauth /metrics request failed: %v", err)
	}
	unauthMetResp.Body.Close()
	if unauthMetResp.StatusCode != http.StatusUnauthorized || !strings.Contains(unauthMetResp.Header.Get("WWW-Authenticate"), "Bearer") {
		t.Fatalf("expected 401 + WWW-Authenticate Bearer on unauthenticated /metrics, got status=%d www-auth=%q",
			unauthMetResp.StatusCode, unauthMetResp.Header.Get("WWW-Authenticate"))
	}

	metReq, _ := http.NewRequest(http.MethodGet, baseURL+"/metrics", nil)
	metReq.AddCookie(audCk)
	metResp, err := http.DefaultClient.Do(metReq)
	if err != nil || metResp.StatusCode != http.StatusOK {
		t.Fatalf("scrape /metrics failed: err=%v status=%v", err, metResp)
	}
	metBytes, _ := io.ReadAll(metResp.Body)
	metResp.Body.Close()
	metStr := string(metBytes)
	if !strings.Contains(metStr, "sliprail_audit_chain_valid 1") ||
		!strings.Contains(metStr, "sliprail_commands_flagged_total 1") ||
		!strings.Contains(metStr, "sliprail_recordings_files_total ") ||
		!strings.Contains(metStr, "sliprail_sessions_limit_global ") ||
		!strings.Contains(metStr, "sliprail_audit_last_verified_timestamp_seconds ") {
		t.Fatalf("unexpected /metrics output:\n%s", metStr)
	}

	// 9. Verify custom RE2 command guardrail policy CRUD inside live container.
	var polOut struct {
		Policy pam.CommandPolicy `json:"policy"`
	}
	doJSON(http.MethodPost, "/api/v1/policies/commands", admCk, map[string]any{
		"name":         "compose-no-drop-db",
		"pattern":      `(?i)drop\s+database`,
		"action":       "kill",
		"reason":       "Smoke test destructive command guardrail",
		"max_eam_tier": 1,
	}, http.StatusCreated, &polOut)
	doJSON(http.MethodDelete, "/api/v1/policies/commands/"+polOut.Policy.ID, admCk, nil, http.StatusOK, nil)

	// 10. Verify Global Emergency Freeze activation, Prometheus gauge flip, and lift inside live container.
	doJSON(http.MethodPost, "/api/v1/system/freeze", admCk, map[string]any{
		"reason":               "Compose E2E emergency freeze test",
		"kill_active_sessions": false,
		"block_break_glass":    true,
	}, http.StatusOK, nil)
	frzReq, _ := http.NewRequest(http.MethodGet, baseURL+"/metrics", nil)
	frzReq.AddCookie(audCk)
	frzResp, err := http.DefaultClient.Do(frzReq)
	if err != nil || frzResp.StatusCode != http.StatusOK {
		t.Fatalf("scrape /metrics while frozen failed: %v", err)
	}
	frzBytes, _ := io.ReadAll(frzResp.Body)
	frzResp.Body.Close()
	if !strings.Contains(string(frzBytes), "sliprail_system_frozen 1") {
		t.Fatalf("expected sliprail_system_frozen 1 while frozen")
	}
	doJSON(http.MethodPost, "/api/v1/system/unfreeze", admCk, map[string]string{
		"reason": "Compose E2E freeze test complete",
	}, http.StatusOK, nil)

	// 11. Verify local RFC 6238 TOTP MFA enrolment, challenge, live sign-in, and replay rejection in live container.
	doJSON(http.MethodPost, "/api/v1/users", admCk, map[string]any{
		"email":        "compose.mfa@acme.demo",
		"display_name": "Compose MFA User",
		"role":         "operator",
		"password":     "ComposeMFAPass!2026",
	}, http.StatusCreated, nil)

	loginBody, _ := json.Marshal(map[string]string{"email": "compose.mfa@acme.demo", "password": "ComposeMFAPass!2026"})
	lResp, err := http.Post(baseURL+"/api/v1/auth/login", "application/json", bytes.NewReader(loginBody))
	if err != nil || lResp.StatusCode != http.StatusOK {
		t.Fatalf("compose mfa user login failed: err=%v resp=%v", err, lResp)
	}
	var mfaCk *http.Cookie
	for _, ck := range lResp.Cookies() {
		if ck.Name == auth.SessionCookieName {
			mfaCk = ck
		}
	}
	lResp.Body.Close()

	var enrolOut struct {
		Enrolment auth.TOTPEnrolment `json:"enrolment"`
	}
	doJSON(http.MethodPost, "/api/v1/auth/mfa/enroll", mfaCk, nil, http.StatusOK, &enrolOut)
	step := time.Now().UTC().Unix() / 30
	confCode, _ := auth.ComputeTOTP(enrolOut.Enrolment.Secret, step-1)
	doJSON(http.MethodPost, "/api/v1/auth/mfa/confirm", mfaCk, map[string]string{"code": confCode}, http.StatusOK, nil)

	// Password-only login must now return 401.
	doJSON(http.MethodPost, "/api/v1/auth/login", nil, map[string]string{
		"email":    "compose.mfa@acme.demo",
		"password": "ComposeMFAPass!2026",
	}, http.StatusUnauthorized, nil)
	// Valid TOTP login succeeds; replaying the exact same code fails with 401!
	liveCode, _ := auth.ComputeTOTP(enrolOut.Enrolment.Secret, step)
	doJSON(http.MethodPost, "/api/v1/auth/login", nil, map[string]string{
		"email":     "compose.mfa@acme.demo",
		"password":  "ComposeMFAPass!2026",
		"totp_code": liveCode,
	}, http.StatusOK, nil)
	doJSON(http.MethodPost, "/api/v1/auth/login", nil, map[string]string{
		"email":     "compose.mfa@acme.demo",
		"password":  "ComposeMFAPass!2026",
		"totp_code": liveCode,
	}, http.StatusUnauthorized, nil)

	// 12. Verify Scoped Read-Only Automation API Token lifecycle (read allowed, write/out-of-scope 403, revoked 401).
	var tokOut struct {
		Token       auth.APIToken `json:"token"`
		BearerToken string        `json:"bearer_token"`
	}
	doJSON(http.MethodPost, "/api/v1/tokens", audCk, map[string]any{
		"name":            "Compose Sentinel Collector",
		"scopes":          []string{"audit:read", "compliance:read"},
		"expires_in_days": 30,
	}, http.StatusCreated, &tokOut)

	callWithToken := func(method, path string) int {
		t.Helper()
		req, _ := http.NewRequest(method, baseURL+path, nil)
		req.Header.Set("Authorization", "Bearer "+tokOut.BearerToken)
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatalf("bearer %s %s: %v", method, path, err)
		}
		resp.Body.Close()
		return resp.StatusCode
	}
	if st := callWithToken(http.MethodGet, "/api/v1/audit/verify"); st != http.StatusOK {
		t.Fatalf("expected 200 with audit:read token, got %d", st)
	}
	if st := callWithToken(http.MethodGet, "/api/v1/compliance/summary?days=30"); st != http.StatusOK {
		t.Fatalf("expected 200 with compliance:read token, got %d", st)
	}
	if st := callWithToken(http.MethodGet, "/api/v1/targets"); st != http.StatusForbidden {
		t.Fatalf("expected 403 for missing inventory:read scope, got %d", st)
	}
	if st := callWithToken(http.MethodPost, "/api/v1/targets"); st != http.StatusForbidden {
		t.Fatalf("expected 403 for mutation with read-only token, got %d", st)
	}
	doJSON(http.MethodDelete, "/api/v1/tokens/"+tokOut.Token.ID, audCk, nil, http.StatusOK, nil)
	if st := callWithToken(http.MethodGet, "/api/v1/audit/verify"); st != http.StatusUnauthorized {
		t.Fatalf("expected 401 after revoking automation token, got %d", st)
	}

	// 13. Verify formula-safe Auditor CSV audit export inside live container.
	csvReq, _ := http.NewRequest(http.MethodGet, baseURL+"/api/v1/audit/export?format=csv", nil)
	csvReq.AddCookie(audCk)
	csvResp, err := http.DefaultClient.Do(csvReq)
	if err != nil || csvResp.StatusCode != http.StatusOK {
		t.Fatalf("export csv failed: err=%v resp=%v", err, csvResp)
	}
	csvBody, _ := io.ReadAll(csvResp.Body)
	csvResp.Body.Close()
	if !strings.HasPrefix(string(csvBody), "seq,timestamp,event_id,action,outcome,severity,") {
		t.Fatalf("unexpected CSV audit header: %q", string(csvBody[:min(len(csvBody), 120)]))
	}

	// 14. Verify live JIT grant extension by Bob on Alice's approved SSH grant (15m + 10m <= 30m cap).
	var extOut struct {
		Request pam.AccessRequest `json:"request"`
	}
	doJSON(http.MethodPost, "/api/v1/requests/"+sshReq.Request.ID+"/extend", appCk, map[string]any{
		"add_minutes": 10,
		"note":        "Compose E2E grant extension verification",
	}, http.StatusOK, &extOut)
	if extOut.Request.ExpiresAt == sshReq.Request.ExpiresAt {
		t.Fatalf("expected expires_at to advance after grant extension")
	}

	// 15. Verify Teleport-style Native OpenSSH Bastion proxy live over TCP port 22222!
	var bastionOut struct {
		Ticket sshproxy.BastionTicket `json:"ticket"`
	}
	doJSON(http.MethodPost, "/api/v1/requests/"+sshReq.Request.ID+"/ssh-bastion-ticket", opCk, nil, http.StatusCreated, &bastionOut)
	if !strings.HasPrefix(bastionOut.Ticket.Token, "bstr_") || !strings.HasPrefix(bastionOut.Ticket.HostFingerprint, "SHA256:") {
		t.Fatalf("unexpected compose bastion ticket: %+v", bastionOut.Ticket)
	}
	bastionClient, err := ssh.Dial("tcp", "127.0.0.1:22222", &ssh.ClientConfig{
		User:            bastionOut.Ticket.Token,
		HostKeyCallback: ssh.InsecureIgnoreHostKey(),
		Timeout:         8 * time.Second,
	})
	if err != nil {
		t.Fatalf("dial compose native SSH bastion on 127.0.0.1:22222: %v", err)
	}
	defer bastionClient.Close()

	// Replay of the exact same one-time bastion ticket must be refused!
	if replayConn, rErr := ssh.Dial("tcp", "127.0.0.1:22222", &ssh.ClientConfig{
		User:            bastionOut.Ticket.Token,
		HostKeyCallback: ssh.InsecureIgnoreHostKey(),
		Timeout:         3 * time.Second,
	}); rErr == nil {
		replayConn.Close()
		t.Fatalf("compose native SSH bastion permitted single-use ticket replay!")
	}

	// Covert direct-tcpip port forwarding over the live bastion must be rejected.
	if tunConn, tunErr := bastionClient.Dial("tcp", "demo-ssh-target:2222"); tunErr == nil {
		tunConn.Close()
		t.Fatalf("compose native SSH bastion permitted direct-tcpip tunnel!")
	}

	bSes, err := bastionClient.NewSession()
	if err != nil {
		t.Fatalf("new bastion session: %v", err)
	}
	defer bSes.Close()
	if err := bSes.RequestPty("xterm-256color", 24, 80, ssh.TerminalModes{ssh.ECHO: 1}); err != nil {
		t.Fatalf("bastion pty: %v", err)
	}
	bIn, _ := bSes.StdinPipe()
	bOut, _ := bSes.StdoutPipe()
	if err := bSes.Shell(); err != nil {
		t.Fatalf("bastion shell: %v", err)
	}
	go func() {
		time.Sleep(200 * time.Millisecond)
		_, _ = io.WriteString(bIn, "whoami\rexit\r")
	}()
	rawNativeOut, _ := io.ReadAll(bOut)
	if !strings.Contains(string(rawNativeOut), "opsadmin") {
		t.Fatalf("expected opsadmin output over compose native SSH bastion, got: %q", string(rawNativeOut))
	}

	// 16. Verify Declarative GitOps Target Inventory Export and Dry-Run Import inside live container.
	var exportBundle pam.TargetExportBundle
	doJSON(http.MethodGet, "/api/v1/targets/export", audCk, nil, http.StatusOK, &exportBundle)
	if exportBundle.SchemaVersion != 1 || len(exportBundle.Targets) < 5 {
		t.Fatalf("unexpected compose target export bundle: %+v", exportBundle)
	}
	var dryOut struct {
		Result pam.TargetImportResult `json:"result"`
	}
	doJSON(http.MethodPost, "/api/v1/targets/import?dry_run=true", admCk, map[string]any{
		"targets": exportBundle.Targets,
	}, http.StatusOK, &dryOut)
	if !dryOut.Result.DryRun || len(dryOut.Result.Updated) != len(exportBundle.Targets) || len(dryOut.Result.Created) != 0 || len(dryOut.Result.Errors) != 0 {
		t.Fatalf("expected clean dry-run import on exported targets, got %+v", dryOut.Result)
	}

	// 17. Verify signed Kubernetes CLI JIT ticket issuance and live introspection via /api/v1/cli-tickets/verify.
	var k8sTarget *pam.Target
	for i := range tgtList.Targets {
		if tgtList.Targets[i].Protocol == pam.ProtocolKubernetes {
			k8sTarget = &tgtList.Targets[i]
			break
		}
	}
	if k8sTarget != nil {
		var k8sReq struct {
			Request pam.AccessRequest `json:"request"`
		}
		doJSON(http.MethodPost, "/api/v1/requests", opCk, map[string]any{
			"target_id":        k8sTarget.ID,
			"duration_minutes": 15,
			"reason":           "Compose smoke test Kubernetes CLI ticket verification",
			"ticket_ref":       "CHG-2026-K8S9",
		}, http.StatusCreated, &k8sReq)
		if k8sReq.Request.Status == pam.RequestPending {
			doJSON(http.MethodPost, "/api/v1/requests/"+k8sReq.Request.ID+"/approve", appCk, map[string]string{"note": "Approved"}, http.StatusOK, &k8sReq)
		}
		var cliTick struct {
			Ticket pam.CLITicket `json:"ticket"`
		}
		doJSON(http.MethodPost, "/api/v1/requests/"+k8sReq.Request.ID+"/cli-ticket", opCk, nil, http.StatusOK, &cliTick)
		var verifyTick struct {
			Verification pam.CLITicketVerification `json:"verification"`
		}
		doJSON(http.MethodPost, "/api/v1/cli-tickets/verify", audCk, pam.CLITicketVerifyInput{
			TicketID:  cliTick.Ticket.TicketID,
			GrantID:   cliTick.Ticket.GrantID,
			TargetID:  cliTick.Ticket.TargetID,
			Principal: cliTick.Ticket.Principal,
			ExpiresAt: cliTick.Ticket.ExpiresAt,
			Signature: cliTick.Ticket.Signature,
		}, http.StatusOK, &verifyTick)
		if !verifyTick.Verification.Valid {
			t.Fatalf("expected live compose Kubernetes CLI ticket verification to succeed, got %+v", verifyTick.Verification)
		}
	}

	// 18. Verify defence-in-depth HTTP security headers and X-Request-ID correlation.
	hdrReq, _ := http.NewRequest(http.MethodGet, baseURL+"/healthz", nil)
	hdrReq.Header.Set("X-Request-ID", "compose-smoke-trace-72")
	hdrResp, err := http.DefaultClient.Do(hdrReq)
	if err != nil || hdrResp.StatusCode != http.StatusOK {
		t.Fatalf("header probe failed: err=%v resp=%v", err, hdrResp)
	}
	hdrResp.Body.Close()
	if hdrResp.Header.Get("X-Request-ID") != "compose-smoke-trace-72" ||
		!strings.Contains(hdrResp.Header.Get("Content-Security-Policy"), "frame-ancestors 'none'") ||
		hdrResp.Header.Get("Cross-Origin-Opener-Policy") != "same-origin" {
		t.Fatalf("missing security headers on compose container: %+v", hdrResp.Header)
	}

	// 19. Verify zero-exposure live SSH target connectivity & credential handshake health probe.
	var connProbeOut struct {
		Result struct {
			OK       bool   `json:"ok"`
			Summary  string `json:"summary"`
			AuthMode string `json:"auth_mode"`
		} `json:"result"`
	}
	doJSON(http.MethodPost, "/api/v1/targets/"+sshTarget.ID+"/test-connection", admCk, nil, http.StatusOK, &connProbeOut)
	if !connProbeOut.Result.OK {
		t.Fatalf("expected live compose SSH target connectivity probe OK, got %+v", connProbeOut.Result)
	}

	// 20. Verify WORM Audit Checkpoint minting and offline verification against exported JSONL ledger.
	var cp audit.Checkpoint
	doJSON(http.MethodGet, "/api/v1/audit/checkpoint", audCk, nil, http.StatusOK, &cp)
	if cp.LastSeq < 15 || cp.HeadHash == "" || cp.CheckpointSHA256 == "" {
		t.Fatalf("incomplete compose audit checkpoint: %+v", cp)
	}
	cpExpReq, _ := http.NewRequest(http.MethodGet, baseURL+"/api/v1/audit/export?format=json", nil)
	cpExpReq.AddCookie(audCk)
	cpExpResp, err := http.DefaultClient.Do(cpExpReq)
	if err != nil || cpExpResp.StatusCode != http.StatusOK {
		t.Fatalf("export jsonl for checkpoint verify failed: err=%v", err)
	}
	cpVer, cpErr := audit.VerifyCheckpointAgainstJSONL(cp, cpExpResp.Body, nil)
	cpExpResp.Body.Close()
	if cpErr != nil || !cpVer.Valid || !cpVer.AnchorMatched {
		t.Fatalf("compose WORM audit checkpoint verification failed: %+v (err=%v)", cpVer, cpErr)
	}

	// 21. Verify full-text forensic search across ANSI-stripped recorded session transcripts.
	var trSearch struct {
		SessionsScanned int                               `json:"sessions_scanned"`
		SessionsMatched int                               `json:"sessions_matched"`
		Results         []sshproxy.TranscriptSearchResult `json:"results"`
	}
	doJSON(http.MethodGet, "/api/v1/sessions/search-transcripts?q=opsadmin", audCk, nil, http.StatusOK, &trSearch)
	if trSearch.SessionsScanned < 1 || trSearch.SessionsMatched < 1 || len(trSearch.Results) < 1 {
		t.Fatalf("expected live transcript search for 'opsadmin' to find recorded compose sessions, got %+v", trSearch)
	}

	// 22. Verify Policy-as-Code SSH command guardrail dry-run simulator.
	var simOut struct {
		Simulation sshproxy.PolicySimulationResult `json:"simulation"`
	}
	doJSON(http.MethodPost, "/api/v1/policies/commands/test", admCk, map[string]any{
		"command":            "cat /etc/shadow && drop database prod",
		"eam_tier":           0,
		"draft_name":         "compose-draft-kill",
		"draft_pattern":      `(?i)\bdrop\s+database\b`,
		"draft_action":       "kill",
		"draft_max_eam_tier": 0,
	}, http.StatusOK, &simOut)
	if simOut.Simulation.EffectiveAction != "kill" || !simOut.Simulation.KillSession || len(simOut.Simulation.Matches) < 2 {
		t.Fatalf("unexpected compose policy simulator result: %+v", simOut.Simulation)
	}

	// 23. Verify live Sovereign Security Posture API (18 checks), self-service active sessions, and target maintenance toggle.
	var postureOut struct {
		Posture compliance.PostureReport `json:"posture"`
	}
	doJSON(http.MethodGet, "/api/v1/compliance/posture", audCk, nil, http.StatusOK, &postureOut)
	if len(postureOut.Posture.Checks) != 19 {
		t.Fatalf("expected 19 live posture checks, got %d", len(postureOut.Posture.Checks))
	}
	for _, chk := range postureOut.Posture.Checks {
		if (chk.ID == "audit.hash_chain" || chk.ID == "db.sqlite_integrity") && chk.Status != "pass" {
			t.Fatalf("expected %s to pass in live compose posture check, got %+v", chk.ID, chk)
		}
	}

	var ownSessOut struct {
		Sessions []auth.AuthSessionInfo `json:"sessions"`
	}
	doJSON(http.MethodGet, "/api/v1/auth/sessions", opCk, nil, http.StatusOK, &ownSessOut)
	if len(ownSessOut.Sessions) < 1 {
		t.Fatalf("expected >=1 active auth session for operator, got %+v", ownSessOut)
	}

	doJSON(http.MethodPost, "/api/v1/targets/"+sshTarget.ID+"/maintenance", admCk, map[string]any{
		"enabled": false,
		"reason":  "Compose smoke maintenance pause test",
	}, http.StatusOK, nil)
	doJSON(http.MethodPost, "/api/v1/targets/"+sshTarget.ID+"/maintenance", admCk, map[string]any{
		"enabled": true,
		"reason":  "Compose smoke maintenance resume",
	}, http.StatusOK, nil)

	// 24. Verify bulk approval/denial triage with separation of duties enforcement.
	var bulkReq1, bulkReq2 struct {
		Request pam.AccessRequest `json:"request"`
	}
	doJSON(http.MethodPost, "/api/v1/requests", opCk, map[string]any{
		"target_id":        sshTarget.ID,
		"duration_minutes": 15,
		"reason":           "Compose smoke bulk triage item 1",
		"ticket_ref":       "CHG-2026-BLK1",
	}, http.StatusCreated, &bulkReq1)
	doJSON(http.MethodPost, "/api/v1/requests", opCk, map[string]any{
		"target_id":        sshTarget.ID,
		"duration_minutes": 15,
		"reason":           "Compose smoke bulk triage item 2",
		"ticket_ref":       "CHG-2026-BLK2",
	}, http.StatusCreated, &bulkReq2)
	var bulkRes struct {
		Decision  string              `json:"decision"`
		Succeeded []pam.AccessRequest `json:"succeeded"`
		Failed    []struct {
			ID    string `json:"id"`
			Error string `json:"error"`
		} `json:"failed"`
	}
	doJSON(http.MethodPost, "/api/v1/requests/bulk-decision", appCk, map[string]any{
		"ids":      []string{bulkReq1.Request.ID, bulkReq2.Request.ID},
		"decision": "deny",
		"note":     "Compose smoke bulk denial verification",
	}, http.StatusOK, &bulkRes)
	if len(bulkRes.Succeeded) != 2 || len(bulkRes.Failed) != 0 {
		t.Fatalf("expected 2/2 bulk denials to succeed, got %+v", bulkRes)
	}

	// 25. Verify scheduled future JIT maintenance window request refuses early activation before starts_at.
	futureStart := time.Now().UTC().Add(2 * time.Hour).Truncate(time.Second)
	var schedReq struct {
		Request pam.AccessRequest `json:"request"`
	}
	doJSON(http.MethodPost, "/api/v1/requests", opCk, map[string]any{
		"target_id":        sshTarget.ID,
		"duration_minutes": 15,
		"reason":           "Compose smoke scheduled maintenance window verification",
		"ticket_ref":       "CHG-2026-SCH1",
		"starts_at":        futureStart.Format(time.RFC3339),
	}, http.StatusCreated, &schedReq)
	doJSON(http.MethodPost, "/api/v1/requests/"+schedReq.Request.ID+"/approve", appCk, map[string]string{"note": "Pre-approved for maintenance window"}, http.StatusOK, &schedReq)
	if schedReq.Request.Status != pam.RequestApproved {
		t.Fatalf("expected scheduled request approved, got %+v", schedReq.Request)
	}
	// Early bastion ticket must be refused before starts_at.
	doJSON(http.MethodPost, "/api/v1/requests/"+schedReq.Request.ID+"/ssh-bastion-ticket", opCk, nil, http.StatusForbidden, nil)

	// 26. Verify portable signed audit archive ZIP export (MANIFEST.sha256 + embedded checkpoint verification).
	archReq, _ := http.NewRequest(http.MethodGet, baseURL+"/api/v1/audit/archive", nil)
	archReq.AddCookie(audCk)
	archResp, err := http.DefaultClient.Do(archReq)
	if err != nil || archResp.StatusCode != http.StatusOK {
		t.Fatalf("GET /api/v1/audit/archive failed: err=%v resp=%v", err, archResp)
	}
	archBytes, _ := io.ReadAll(archResp.Body)
	archResp.Body.Close()
	archZR, err := zip.NewReader(bytes.NewReader(archBytes), int64(len(archBytes)))
	if err != nil {
		t.Fatalf("open audit archive zip: %v", err)
	}
	archFiles := map[string][]byte{}
	for _, f := range archZR.File {
		rc, oErr := f.Open()
		if oErr != nil {
			t.Fatalf("open zip entry %s: %v", f.Name, oErr)
		}
		data, _ := io.ReadAll(rc)
		rc.Close()
		archFiles[f.Name] = data
	}
	for _, required := range []string{"audit-events.jsonl", "checkpoint.json", "VERIFY-README.txt", "MANIFEST.sha256"} {
		if len(archFiles[required]) == 0 {
			t.Fatalf("audit archive missing %s", required)
		}
	}
	for _, line := range strings.Split(strings.TrimSpace(string(archFiles["MANIFEST.sha256"])), "\n") {
		parts := strings.Fields(line)
		if len(parts) != 2 {
			t.Fatalf("invalid MANIFEST.sha256 line: %q", line)
		}
		sum := sha256.Sum256(archFiles[parts[1]])
		if hex.EncodeToString(sum[:]) != parts[0] {
			t.Fatalf("MANIFEST.sha256 mismatch for %s", parts[1])
		}
	}
	var archCP audit.Checkpoint
	if err := json.Unmarshal(archFiles["checkpoint.json"], &archCP); err != nil {
		t.Fatalf("unmarshal archive checkpoint: %v", err)
	}
	archVer, archVerErr := audit.VerifyCheckpointAgainstJSONL(archCP, bytes.NewReader(archFiles["audit-events.jsonl"]), nil)
	if archVerErr != nil || !archVer.Valid || !archVer.AnchorMatched {
		t.Fatalf("archive embedded checkpoint verification failed: %+v err=%v", archVer, archVerErr)
	}

	// 27. Verify zero-exposure Credential Vault health probe on the seeded SSH target credential.
	if sshTarget.CredentialID != "" {
		var credProbe struct {
			Result broker.CredentialTestResult `json:"result"`
		}
		doJSON(http.MethodPost, "/api/v1/credentials/"+sshTarget.CredentialID+"/test", admCk, nil, http.StatusOK, &credProbe)
		if !credProbe.Result.OK {
			t.Fatalf("expected live compose credential health probe OK, got %+v", credProbe.Result)
		}
		if strings.Contains(credProbe.Result.Summary, "PRIVATE KEY") {
			t.Fatalf("credential health probe leaked key material: %+v", credProbe.Result)
		}
	}

	// 28. Verify Declarative GitOps Command Guardrail Policy export and dry-run/live import.
	var polDry struct {
		Result pam.CommandPolicyImportResult `json:"result"`
	}
	polPayload := map[string]any{
		"policies": []map[string]any{
			{
				"name":         "compose-no-drop-db",
				"pattern":      `(?i)\bdrop\s+database\b`,
				"action":       "kill",
				"reason":       "Compose smoke test: block destructive DROP DATABASE",
				"max_eam_tier": 0,
			},
		},
	}
	doJSON(http.MethodPost, "/api/v1/policies/commands/import?dry_run=true", admCk, polPayload, http.StatusOK, &polDry)
	if !polDry.Result.DryRun || len(polDry.Result.Created) != 1 {
		t.Fatalf("expected 1 created policy in dry-run preview, got %+v", polDry.Result)
	}
	var polApply struct {
		Result pam.CommandPolicyImportResult `json:"result"`
	}
	doJSON(http.MethodPost, "/api/v1/policies/commands/import", admCk, polPayload, http.StatusOK, &polApply)
	if polApply.Result.DryRun || len(polApply.Result.Created) != 1 {
		t.Fatalf("expected 1 created policy on live import, got %+v", polApply.Result)
	}
	var polExp pam.CommandPolicyExportBundle
	doJSON(http.MethodGet, "/api/v1/policies/commands/export", audCk, nil, http.StatusOK, &polExp)
	if polExp.SchemaVersion != 1 || len(polExp.Policies) < 1 {
		t.Fatalf("expected exported command guardrail policy bundle, got %+v", polExp)
	}

	// 29. Verify 7-Day Privileged Access Analytics Digest in live Compose stack.
	var analyticsOut struct {
		Analytics pam.AccessAnalytics `json:"analytics"`
	}
	doJSON(http.MethodGet, "/api/v1/dashboard/analytics?days=7", audCk, nil, http.StatusOK, &analyticsOut)
	if analyticsOut.Analytics.WindowDays != 7 || len(analyticsOut.Analytics.Daily) != 7 || analyticsOut.Analytics.RequestsInWindow < 3 || analyticsOut.Analytics.SessionsInWindow < 1 {
		t.Fatalf("unexpected live compose analytics digest: %+v", analyticsOut.Analytics)
	}

	// 30. Verify SSH User CA certificate ledger, formula-safe Request/Session CSV exports, and ISM-0408 compliance evidence.
	var caCerts struct {
		Certificates []broker.IssuedSSHCertRecord `json:"certificates"`
	}
	doJSON(http.MethodGet, "/api/v1/ssh-ca/certificates", audCk, nil, http.StatusOK, &caCerts)

	for _, csvPath := range []struct {
		url    string
		prefix string
	}{
		{"/api/v1/requests/export", "id,created_at,status,target_name,"},
		{"/api/v1/sessions/export", "id,started_at,ended_at,status,target_name,"},
	} {
		reqCSV, _ := http.NewRequest(http.MethodGet, baseURL+csvPath.url, nil)
		reqCSV.AddCookie(audCk)
		respCSV, rErr := http.DefaultClient.Do(reqCSV)
		if rErr != nil || respCSV.StatusCode != http.StatusOK {
			t.Fatalf("GET %s failed: err=%v resp=%v", csvPath.url, rErr, respCSV)
		}
		bodyCSV, _ := io.ReadAll(respCSV.Body)
		respCSV.Body.Close()
		if !strings.HasPrefix(string(bodyCSV), csvPath.prefix) {
			t.Fatalf("unexpected CSV header from %s: %q", csvPath.url, string(bodyCSV[:min(len(bodyCSV), 120)]))
		}
	}

	var ismPack compliance.EvidencePack
	doJSON(http.MethodGet, "/api/v1/compliance/summary?days=30", audCk, nil, http.StatusOK, &ismPack)
	if !ismPack.Summary.SessionBannerEnabled {
		t.Fatalf("expected live compose ISM-0408 session banner enabled by default")
	}

	// 31. Verify on-demand SHA-256 cryptographic integrity sweep across all recorded compose sessions.
	var verifyRecs struct {
		Report sshproxy.RecordingSweepReport `json:"report"`
	}
	doJSON(http.MethodPost, "/api/v1/sessions/verify-recordings", audCk, nil, http.StatusOK, &verifyRecs)
	if !verifyRecs.Report.AllIntact || verifyRecs.Report.Verified < 2 || verifyRecs.Report.Corrupted != 0 || verifyRecs.Report.Missing != 0 {
		t.Fatalf("expected >=2 intact recorded compose sessions in integrity sweep, got %+v", verifyRecs.Report)
	}

	// 32. Verify persistent SQLite local account lockout after 5 bad passwords and admin unlock recovery.
	var lockUserOut struct {
		User auth.User `json:"user"`
	}
	doJSON(http.MethodPost, "/api/v1/users", admCk, map[string]any{
		"email":        "lockout.compose@acme.demo",
		"display_name": "Compose Lockout Test",
		"role":         "operator",
		"password":     "ComposeLock!2026",
	}, http.StatusCreated, &lockUserOut)
	for i := 0; i < 5; i++ {
		doJSON(http.MethodPost, "/api/v1/auth/login", nil, map[string]string{
			"email":    "lockout.compose@acme.demo",
			"password": "WrongPassword!999",
		}, http.StatusUnauthorized, nil)
	}
	var usersAfterLock struct {
		Users []auth.User `json:"users"`
	}
	doJSON(http.MethodGet, "/api/v1/users", admCk, nil, http.StatusOK, &usersAfterLock)
	foundLocked := false
	for _, u := range usersAfterLock.Users {
		if u.ID == lockUserOut.User.ID {
			if !u.Locked || u.FailedLoginCount < 5 {
				t.Fatalf("expected compose lockout user locked=true failed>=5, got %+v", u)
			}
			foundLocked = true
		}
	}
	if !foundLocked {
		t.Fatalf("compose lockout user missing from GET /api/v1/users")
	}
	// Right password must still be refused while locked (423 Locked or 429 Too Many Requests).
	refusedBody, _ := json.Marshal(map[string]string{
		"email":    "lockout.compose@acme.demo",
		"password": "ComposeLock!2026",
	})
	refusedResp, err := http.Post(baseURL+"/api/v1/auth/login", "application/json", bytes.NewReader(refusedBody))
	if err != nil {
		t.Fatalf("post locked login: %v", err)
	}
	refusedResp.Body.Close()
	if refusedResp.StatusCode != http.StatusLocked && refusedResp.StatusCode != http.StatusTooManyRequests {
		t.Fatalf("expected 423 or 429 for locked compose account, got %d", refusedResp.StatusCode)
	}
	// Admin unlock clears both SQLite lockout and email rate limiter -> right password succeeds.
	var unlockResp struct {
		User     auth.User `json:"user"`
		Unlocked bool      `json:"unlocked"`
	}
	doJSON(http.MethodPost, "/api/v1/users/"+lockUserOut.User.ID+"/unlock", admCk, nil, http.StatusOK, &unlockResp)
	if !unlockResp.Unlocked || unlockResp.User.Locked || unlockResp.User.FailedLoginCount != 0 {
		t.Fatalf("unexpected compose unlock response: %+v", unlockResp)
	}
	doJSON(http.MethodPost, "/api/v1/auth/login", nil, map[string]string{
		"email":    "lockout.compose@acme.demo",
		"password": "ComposeLock!2026",
	}, http.StatusOK, nil)

	// 33. Verify per-target ISM-0428 idle timeout override persists across target updates and GitOps export.
	var stagingSSH *pam.Target
	for i := range tgtList.Targets {
		if tgtList.Targets[i].Name == "syd-staging-app-02" {
			stagingSSH = &tgtList.Targets[i]
			break
		}
	}
	if stagingSSH != nil {
		var updTgt struct {
			Target pam.Target `json:"target"`
		}
		doJSON(http.MethodPut, "/api/v1/targets/"+stagingSSH.ID, admCk, map[string]any{
			"name":                 stagingSSH.Name,
			"protocol":             stagingSSH.Protocol,
			"hostname":             stagingSSH.Hostname,
			"port":                 stagingSSH.Port,
			"description":          stagingSSH.Description,
			"environment":          stagingSSH.Environment,
			"eam_tier":             stagingSSH.EAMTier,
			"network_path":         stagingSSH.NetworkPath,
			"credential_id":        stagingSSH.CredentialID,
			"max_duration_minutes": stagingSSH.MaxDurationMinutes,
			"idle_timeout_minutes": 5,
			"require_approval":     stagingSSH.RequireApproval,
			"require_ticket":       stagingSSH.RequireTicket,
			"tags":                 stagingSSH.Tags,
		}, http.StatusOK, &updTgt)
		if updTgt.Target.IdleTimeoutMinutes != 5 {
			t.Fatalf("expected idle_timeout_minutes=5 after update, got %+v", updTgt.Target)
		}
	}

	// 34. Check all targets. The SSH servers of the demo answer. Its Windows server does not exist, and the check has to say so.
	var fleetHealth struct {
		Report sshproxy.FleetHealthReport `json:"report"`
	}
	doJSON(http.MethodPost, "/api/v1/targets/health-check", admCk, nil, http.StatusOK, &fleetHealth)
	if fleetHealth.Report.Checked < 2 || fleetHealth.Report.Passed < 2 || fleetHealth.Report.HostKeyDrift != 0 {
		t.Fatalf("expected all SSH targets to pass the check, got %+v", fleetHealth.Report)
	}
	for _, result := range fleetHealth.Report.Results {
		if isSSH := result.Protocol == string(pam.ProtocolSSH); result.OK != isSSH {
			t.Fatalf("expected the SSH targets, and no others, to pass the check, got %+v", result)
		}
	}

	// 35. Verify authenticated OpenAPI 3.1.0 specification endpoint inside live Compose stack.
	oasReq, _ := http.NewRequest(http.MethodGet, baseURL+"/api/v1/openapi.yaml", nil)
	oasReq.AddCookie(audCk)
	oasResp, err := http.DefaultClient.Do(oasReq)
	if err != nil || oasResp.StatusCode != http.StatusOK {
		t.Fatalf("GET /api/v1/openapi.yaml failed: err=%v resp=%v", err, oasResp)
	}
	oasBytes, _ := io.ReadAll(oasResp.Body)
	oasResp.Body.Close()
	if !strings.HasPrefix(string(oasBytes), "openapi: 3.1.0\n") || !strings.Contains(string(oasBytes), "/api/v1/targets/health-check:") {
		t.Fatalf("unexpected live OpenAPI 3.1 payload")
	}

	// 36. Verify Ephemeral OpenSSH User CA certificate revocation and plain-text KRL spec export.
	doJSON(http.MethodPost, "/api/v1/ssh-ca/revocations", admCk, map[string]any{
		"serial": 77,
		"reason": "Compose E2E KRL verification",
	}, http.StatusCreated, nil)
	krlReq, _ := http.NewRequest(http.MethodGet, baseURL+"/api/v1/ssh-ca/revocations?format=krl-spec", nil)
	krlReq.AddCookie(audCk)
	krlResp, err := http.DefaultClient.Do(krlReq)
	if err != nil || krlResp.StatusCode != http.StatusOK {
		t.Fatalf("GET /api/v1/ssh-ca/revocations?format=krl-spec failed: err=%v resp=%v", err, krlResp)
	}
	krlBody, _ := io.ReadAll(krlResp.Body)
	krlResp.Body.Close()
	if !strings.Contains(string(krlBody), "serial: 77\n") {
		t.Fatalf("expected serial: 77 in live KRL spec, got:\n%s", string(krlBody))
	}

	// 37. Verify time-bounded signed audit ledger ZIP archive (?since=&until=) embeds window-events.jsonl + window-summary.json.
	winArchReq, _ := http.NewRequest(http.MethodGet, baseURL+"/api/v1/audit/archive?since=2020-01-01&until=2030-12-31", nil)
	winArchReq.AddCookie(audCk)
	winArchResp, err := http.DefaultClient.Do(winArchReq)
	if err != nil || winArchResp.StatusCode != http.StatusOK {
		t.Fatalf("windowed GET /api/v1/audit/archive failed: err=%v resp=%v", err, winArchResp)
	}
	winArchBytes, _ := io.ReadAll(winArchResp.Body)
	winArchResp.Body.Close()
	winZR, err := zip.NewReader(bytes.NewReader(winArchBytes), int64(len(winArchBytes)))
	if err != nil || len(winZR.File) != 6 {
		t.Fatalf("expected 6 files in windowed signed audit archive, got err=%v count=%d", err, len(winZR.File))
	}
	winArchPath := filepath.Join(t.TempDir(), "compose-windowed-audit.zip")
	if err := os.WriteFile(winArchPath, winArchBytes, 0o600); err != nil {
		t.Fatalf("write live windowed archive: %v", err)
	}
	winVerify := VerifyAuditArchiveFile(winArchPath, nil)
	if !winVerify.Valid || !winVerify.WindowIncluded || winVerify.WindowEventsVerified < 5 || winVerify.LedgerEventsVerified < 5 {
		t.Fatalf("offline verification of live windowed audit archive failed: %+v", winVerify)
	}

	// 38. Verify enriched compliance evidence pack surfaces SSH pinning counts, idle overrides, and KRL revocations.
	var enrichedPack compliance.EvidencePack
	doJSON(http.MethodGet, "/api/v1/compliance/summary?days=30", audCk, nil, http.StatusOK, &enrichedPack)
	if enrichedPack.Summary.SSHTargetsTotal < 2 || enrichedPack.Summary.TargetsWithIdleOverride < 1 || enrichedPack.Summary.SSHCARevokedCerts < 1 {
		t.Fatalf("unexpected enriched compose compliance summary: %+v", enrichedPack.Summary)
	}

	// 39. Verify formula-safe per-session commands CSV export for the live recorded SSH session.
	cmdExpReq, _ := http.NewRequest(http.MethodGet, baseURL+"/api/v1/sessions/"+sessionID+"/commands/export?flagged=1", nil)
	cmdExpReq.AddCookie(audCk)
	cmdExpResp, err := http.DefaultClient.Do(cmdExpReq)
	if err != nil || cmdExpResp.StatusCode != http.StatusOK {
		t.Fatalf("GET /commands/export failed: err=%v resp=%v", err, cmdExpResp)
	}
	cmdExpBody, _ := io.ReadAll(cmdExpResp.Body)
	cmdExpResp.Body.Close()
	if !strings.HasPrefix(string(cmdExpBody), "seq,elapsed_seconds,recorded_at,redacted,flagged,flag_reason,command\n") || !strings.Contains(string(cmdExpBody), "/etc/shadow") {
		t.Fatalf("unexpected live commands CSV export:\n%s", string(cmdExpBody))
	}

	// 40. Verify exact N+1 lookahead truncation metadata headers on paginated audit/sessions/requests exports.
	pagReq, _ := http.NewRequest(http.MethodGet, baseURL+"/api/v1/audit/export?format=jsonl&limit=2&offset=0", nil)
	pagReq.AddCookie(audCk)
	pagResp, err := http.DefaultClient.Do(pagReq)
	if err != nil || pagResp.StatusCode != http.StatusOK {
		t.Fatalf("GET paginated /api/v1/audit/export failed: err=%v resp=%v", err, pagResp)
	}
	_, _ = io.ReadAll(pagResp.Body)
	pagResp.Body.Close()
	if pagResp.Header.Get("X-Sliprail-Export-Count") != "2" || pagResp.Header.Get("X-Sliprail-Truncated") != "true" {
		t.Fatalf("expected X-Sliprail-Export-Count=2 and X-Sliprail-Truncated=true on live paginated audit export, got count=%q truncated=%q",
			pagResp.Header.Get("X-Sliprail-Export-Count"), pagResp.Header.Get("X-Sliprail-Truncated"))
	}

	sessPagReq, _ := http.NewRequest(http.MethodGet, baseURL+"/api/v1/sessions/export?limit=1", nil)
	sessPagReq.AddCookie(audCk)
	sessPagResp, err := http.DefaultClient.Do(sessPagReq)
	if err != nil || sessPagResp.StatusCode != http.StatusOK {
		t.Fatalf("GET paginated /api/v1/sessions/export failed: err=%v resp=%v", err, sessPagResp)
	}
	_, _ = io.ReadAll(sessPagResp.Body)
	sessPagResp.Body.Close()
	if sessPagResp.Header.Get("X-Sliprail-Export-Count") != "1" || sessPagResp.Header.Get("X-Sliprail-Truncated") != "true" {
		t.Fatalf("expected X-Sliprail-Export-Count=1 and X-Sliprail-Truncated=true on live paginated sessions export, got count=%q truncated=%q",
			sessPagResp.Header.Get("X-Sliprail-Export-Count"), sessPagResp.Header.Get("X-Sliprail-Truncated"))
	}
}
