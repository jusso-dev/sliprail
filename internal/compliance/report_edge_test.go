package compliance_test

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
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
	"github.com/jusso-dev/sliprail/internal/compliance"
	"github.com/jusso-dev/sliprail/internal/config"
	"github.com/jusso-dev/sliprail/internal/pam"
	"github.com/jusso-dev/sliprail/internal/store"
	"github.com/jusso-dev/sliprail/internal/vault"
)

func TestComplianceScoringBoundariesPathContainmentAndExportValidation(t *testing.T) {
	ctx := context.Background()
	tmpDir := t.TempDir()
	st, err := store.Open(filepath.Join(tmpDir, "comp-edge.db"))
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	defer st.Close()

	key := make([]byte, 32)
	_, _ = rand.Read(key)
	recDir := filepath.Join(tmpDir, "recordings")
	if err := os.MkdirAll(recDir, 0o700); err != nil {
		t.Fatalf("mkdir recordings: %v", err)
	}
	cfg := &config.Config{
		OrgName:              "Acme Sovereign Edge",
		DataResidency:        "Australia (Sydney)",
		RecordingsDir:        recDir,
		AuthMode:             config.AuthModeOIDC,
		DemoMode:             false,
		AllowSelfApproval:    false,
		SessionTTL:           time.Hour,
		SSHIdleTimeout:       15 * time.Minute,
		SSHStrictHostKey:     true,
		SessionBanner:        config.DefaultSessionBanner,
		CredentialMaxAgeDays: 90,
		VaultKey:             key,

		AccessInactivityDays:   45,
		AccessRevalidationDays: 365,
	}

	auditLog := audit.NewLogger(st, key)
	authSvc := auth.NewService(st, cfg, auditLog)
	admin, err := authSvc.CreateLocalUser(ctx, "admin@acme.au", "Admin", auth.RoleAdmin, "Str0ngPass!2026")
	if err != nil {
		t.Fatalf("create admin: %v", err)
	}
	c, _ := vault.NewCipher(key)
	br := broker.NewBroker(st, c, auditLog)
	pamSvc := pam.NewService(st, auditLog, false, key)
	compSvc := compliance.NewService(st, cfg, auditLog, br, pamSvc)

	// 1. Zero targets => ML0 (baseline incomplete).
	pack0, err := compSvc.Generate(ctx, 30)
	if err != nil {
		t.Fatalf("generate ML0 pack: %v", err)
	}
	if *pack0.MaturityLevel != 0 {
		t.Fatalf("expected ML0 with 0 targets, got ML%d", *pack0.MaturityLevel)
	}

	// 2. Register target without vaulted credential => ML1 (cannot reach ML2).
	tgt, err := pamSvc.CreateTarget(ctx, admin, "127.0.0.1", pam.TargetInput{
		Name:        "syd-unvaulted-01",
		Protocol:    pam.ProtocolSSH,
		Hostname:    "10.0.0.5",
		Port:        22,
		Environment: pam.EnvProduction,
		EAMTier:     1,
		NetworkPath: pam.NetworkPathDirect,
	})
	if err != nil {
		t.Fatalf("create target: %v", err)
	}
	pack1, err := compSvc.Generate(ctx, 30)
	if err != nil {
		t.Fatalf("generate ML1 pack: %v", err)
	}
	if *pack1.MaturityLevel != 1 {
		t.Fatalf("expected ML1 when target lacks vaulted credential/CA, got ML%d", *pack1.MaturityLevel)
	}

	// 3. Attach vaulted credential, then simulate a DB session row whose recording_path escapes RecordingsDir.
	cred, err := br.Create(ctx, broker.ActorContext{UserID: admin.ID, Email: admin.Email, Role: "admin"}, broker.CreateInput{
		Name:     "edge-ssh-pass",
		Provider: broker.ProviderLocal,
		Kind:     broker.KindSSHPassword,
		Username: "opsadmin",
		Password: "VaultedPassword!2026",
	})
	if err != nil {
		t.Fatalf("create cred: %v", err)
	}
	if _, err := st.DB().ExecContext(ctx, `UPDATE targets SET credential_id = ? WHERE id = ?`, cred.ID, tgt.ID); err != nil {
		t.Fatalf("bind cred: %v", err)
	}

	outsideFile := filepath.Join(tmpDir, "outside-secret.cast")
	outsideBytes := []byte("outside storage root contents\n")
	if err := os.WriteFile(outsideFile, outsideBytes, 0o600); err != nil {
		t.Fatalf("write outside file: %v", err)
	}
	outsideSum := sha256.Sum256(outsideBytes)
	outsideHex := hex.EncodeToString(outsideSum[:])

	symlinkInside := filepath.Join(recDir, "ses-symlink.cast")
	if err := os.Symlink(outsideFile, symlinkInside); err != nil {
		t.Fatalf("create symlink: %v", err)
	}

	req, err := pamSvc.CreateRequest(ctx, admin, "127.0.0.1", pam.CreateRequestInput{
		TargetID:        tgt.ID,
		DurationMinutes: 15,
		Reason:          "Compliance recording containment verification",
	})
	if err != nil {
		t.Fatalf("create req: %v", err)
	}
	if _, err := pamSvc.CreateSession(ctx, pam.PAMSession{
		ID:              "ses-symlink",
		GrantID:         req.ID,
		TargetID:        tgt.ID,
		TargetName:      tgt.Name,
		Protocol:        pam.ProtocolSSH,
		UserID:          admin.ID,
		UserEmail:       admin.Email,
		Status:          pam.SessionEnded,
		RecordingPath:   symlinkInside,
		RecordingSHA256: outsideHex,
		RecordingBytes:  int64(len(outsideBytes)),
		StartedAt:       store.FormatTime(store.NowUTC()),
		EndedAt:         store.FormatTime(store.NowUTC()),
		ExpiresAt:       store.FormatTime(store.NowUTC().Add(time.Hour)),
	}); err != nil {
		t.Fatalf("create session: %v", err)
	}

	packSymlink, err := compSvc.Generate(ctx, 30)
	if err != nil {
		t.Fatalf("generate pack with symlink recording: %v", err)
	}
	if packSymlink.Summary.VerifiedRecordings != 0 {
		t.Fatalf("expected symlink recording outside RecordingsDir NOT to verify, got verified=%d", packSymlink.Summary.VerifiedRecordings)
	}
	if got := findControl(t, packSymlink, "ISM-1815"); got.Status != compliance.StatusAttention || *packSymlink.MaturityLevel != 1 {
		t.Fatalf("expected an unverified symlink recording to fail log protection at ML2, got ML%d status=%s", *packSymlink.MaturityLevel, got.Status)
	}

	// 4. Invalid export format must return 400 BEFORE emitting a false compliance.exported audit event!
	cfg.AuthMode = config.AuthModeHybrid
	_, tok, _, err := authSvc.AuthenticateLocal(ctx, admin.Email, "Str0ngPass!2026", "127.0.0.1", "test")
	if err != nil {
		t.Fatalf("authenticate local admin: %v", err)
	}
	apiSrv := api.NewServer(cfg, st, auditLog, authSvc, br, pamSvc)
	mux := http.NewServeMux()
	compSvc.RegisterRoutes(mux, apiSrv)
	httpReq := httptest.NewRequest(http.MethodGet, "/api/v1/compliance/export?format=xml", nil)
	httpReq.AddCookie(&http.Cookie{Name: auth.SessionCookieName, Value: tok})
	httpRec := httptest.NewRecorder()
	mux.ServeHTTP(httpRec, httpReq)
	if httpRec.Code != http.StatusBadRequest {
		t.Fatalf("expected HTTP 400 on invalid compliance export format, got %d: %s", httpRec.Code, httpRec.Body.String())
	}
	exportedEvents, err := auditLog.Query(ctx, audit.QueryFilter{Action: "compliance.exported"}, false)
	if err != nil || len(exportedEvents) != 0 {
		t.Fatalf("expected 0 compliance.exported audit events on rejected format, got %d (err=%v)", len(exportedEvents), err)
	}

	// 5. HTML template XSS escaping across dynamic user/command/target fields.
	xssPack := packSymlink
	xssPack.Organisation = `<script>alert("org")</script>`
	xssPack.FlaggedCommands = []compliance.FlaggedCommandRow{
		{
			SessionID:  "ses-xss",
			TargetName: `<img src=x onerror=alert(1)>`,
			UserEmail:  `"evil"@acme.au`,
			Command:    `echo <script>evil()</script>`,
			Reason:     `<b>Injected</b>`,
			RecordedAt: "2026-12-26T00:00:00Z",
		},
	}
	var htmlBuf bytes.Buffer
	if err := compliance.RenderHTML(&htmlBuf, xssPack); err != nil {
		t.Fatalf("RenderHTML xss test: %v", err)
	}
	rendered := htmlBuf.String()
	for _, rawTag := range []string{`<script>alert`, `<img src=x`, `<script>evil()`, `<b>Injected</b>`} {
		if strings.Contains(rendered, rawTag) {
			t.Fatalf("RenderHTML failed to escape dynamic content %q", rawTag)
		}
	}

	// 6. Cancelled context must fail closed rather than emitting partial compliance counts.
	cancelledCtx, cancel := context.WithCancel(ctx)
	cancel()
	if _, err := compSvc.Generate(cancelledCtx, 30); err == nil {
		t.Fatalf("expected compliance.Generate to fail closed on cancelled context")
	}
}
