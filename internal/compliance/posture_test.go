package compliance_test

import (
	"context"
	"crypto/rand"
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
	"github.com/jusso-dev/sliprail/internal/compliance"
	"github.com/jusso-dev/sliprail/internal/config"
	"github.com/jusso-dev/sliprail/internal/pam"
	"github.com/jusso-dev/sliprail/internal/store"
	"github.com/jusso-dev/sliprail/internal/vault"
)

func TestCompliancePostureEndpointRBACScopedTokenAndLiveUpdates(t *testing.T) {
	ctx := context.Background()
	tmpDir := t.TempDir()
	dbPath := filepath.Join(tmpDir, "posture.db")
	st, err := store.Open(dbPath)
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	defer st.Close()

	key := make([]byte, 32)
	_, _ = rand.Read(key)
	cfg := &config.Config{
		BaseURL:              "https://pam.acmeit.au",
		OrgName:              "Acme IT AU",
		DataResidency:        "Australia (Sydney)",
		DBPath:               dbPath,
		RecordingsDir:        filepath.Join(tmpDir, "recordings"),
		AuthMode:             config.AuthModeLocal,
		DemoMode:             true,
		CookieSecure:         true,
		SessionTTL:           time.Hour,
		SSHIdleTimeout:       15 * time.Minute,
		CredentialMaxAgeDays: 90,
		VaultKey:             key,
	}

	auditLog := audit.NewLogger(st, key)
	authSvc := auth.NewService(st, cfg, auditLog)
	_ = authSvc.SeedDemoUsers(ctx)
	cipher, _ := vault.NewCipher(key)
	credBroker := broker.NewBroker(st, cipher, auditLog)
	pamSvc := pam.NewService(st, auditLog, false, key)
	compSvc := compliance.NewService(st, cfg, auditLog, credBroker, pamSvc)
	srv := api.NewServer(cfg, st, auditLog, authSvc, credBroker, pamSvc, compSvc.RegisterRoutes)

	_, opTok, _, _ := authSvc.AuthenticateDemoPersona(ctx, "alice.operator@acme.demo", "127.0.0.1", "test")
	audUser, audTok, _, _ := authSvc.AuthenticateDemoPersona(ctx, "dave.auditor@acme.demo", "127.0.0.1", "test")
	adminUser, _, _, _ := authSvc.AuthenticateDemoPersona(ctx, "carol.admin@acme.demo", "127.0.0.1", "test")

	// 1. Operator must be denied (403).
	opReq := httptest.NewRequest(http.MethodGet, "/api/v1/compliance/posture", nil)
	opReq.AddCookie(&http.Cookie{Name: auth.SessionCookieName, Value: opTok})
	opRec := httptest.NewRecorder()
	srv.ServeHTTP(opRec, opReq)
	if opRec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for operator compliance posture, got %d", opRec.Code)
	}

	// 2. Auditor fetches live posture report -> all 13 checks returned; ssh.user_ca initially warn.
	fetchPosture := func(cookieVal, bearer string) compliance.PostureReport {
		req := httptest.NewRequest(http.MethodGet, "/api/v1/compliance/posture", nil)
		if cookieVal != "" {
			req.AddCookie(&http.Cookie{Name: auth.SessionCookieName, Value: cookieVal})
		}
		if bearer != "" {
			req.Header.Set("Authorization", "Bearer "+bearer)
		}
		rec := httptest.NewRecorder()
		srv.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("expected 200 on compliance posture, got %d: %s", rec.Code, rec.Body.String())
		}
		var out struct {
			Posture compliance.PostureReport `json:"posture"`
		}
		if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
			t.Fatalf("decode posture: %v", err)
		}
		return out.Posture
	}

	before := fetchPosture(audTok, "")
	if len(before.Checks) != 20 {
		t.Fatalf("expected 20 posture checks, got %d", len(before.Checks))
	}
	findCheck := func(r compliance.PostureReport, id string) compliance.PostureCheck {
		for _, c := range r.Checks {
			if c.ID == id {
				return c
			}
		}
		t.Fatalf("missing posture check %q", id)
		return compliance.PostureCheck{}
	}
	if got := findCheck(before, "ssh.user_ca").Status; got != "warn" {
		t.Fatalf("expected ssh.user_ca warn before init, got %q", got)
	}
	if got := findCheck(before, "audit.hash_chain").Status; got != "pass" {
		t.Fatalf("expected audit.hash_chain pass, got %q", got)
	}

	// 3. Initialise SSH User CA -> live posture check immediately flips ssh.user_ca to pass!
	if _, err := credBroker.InitOrRotateSSHCA(ctx, broker.ActorContext{
		UserID: adminUser.ID, Email: adminUser.Email, Role: string(adminUser.Role),
	}, false, ""); err != nil {
		t.Fatalf("init ssh ca: %v", err)
	}

	// 4. Scoped compliance:read automation token can poll /api/v1/compliance/posture cleanly!
	_, bearer, err := authSvc.CreateAPIToken(ctx, audUser, "127.0.0.1", "Posture Monitor", []string{auth.ScopeComplianceRead}, 30)
	if err != nil {
		t.Fatalf("create compliance:read token: %v", err)
	}
	after := fetchPosture("", bearer)
	if got := findCheck(after, "ssh.user_ca").Status; got != "pass" {
		t.Fatalf("expected ssh.user_ca pass after init, got %q", got)
	}
	if got := findCheck(after, "db.sqlite_integrity").Status; got != "pass" {
		t.Fatalf("expected db.sqlite_integrity pass on 0600 DB, got %q", got)
	}

	// 5. Overly permissive DB file mode (0644) or WAL sidecar mode (0644) must trigger a db.sqlite_integrity warning!
	if err := os.Chmod(dbPath, 0o644); err != nil {
		t.Fatalf("chmod db 0644: %v", err)
	}
	warned := fetchPosture("", bearer)
	if got := findCheck(warned, "db.sqlite_integrity").Status; got != "warn" {
		t.Fatalf("expected db.sqlite_integrity warn on 0644 DB, got %q", got)
	}
	if err := os.Chmod(dbPath, 0o600); err != nil {
		t.Fatalf("restore db 0600: %v", err)
	}
	if _, statErr := os.Stat(dbPath + "-wal"); statErr == nil {
		if err := os.Chmod(dbPath+"-wal", 0o644); err != nil {
			t.Fatalf("chmod wal 0644: %v", err)
		}
		walWarned := fetchPosture("", bearer)
		if chk := findCheck(walWarned, "db.sqlite_integrity"); chk.Status != "warn" || !strings.Contains(chk.Summary, "-wal") {
			t.Fatalf("expected db.sqlite_integrity WAL permission warning on 0644 -wal, got %+v", chk)
		}
		_ = os.Chmod(dbPath+"-wal", 0o600)
	}

	// 6. Active Global Emergency Access Freeze must be detected by pam.operational_hygiene!
	if _, _, err := pamSvc.EnableFreeze(ctx, adminUser, "127.0.0.1", "Posture freeze detection test", false, false); err != nil {
		t.Fatalf("enable freeze: %v", err)
	}
	frozenReport := fetchPosture("", bearer)
	hygieneFrozen := findCheck(frozenReport, "pam.operational_hygiene")
	if hygieneFrozen.Status != "warn" || !strings.Contains(hygieneFrozen.Summary, "frozen") {
		t.Fatalf("expected pam.operational_hygiene warn with ACTIVE during global freeze, got %+v", hygieneFrozen)
	}
	if _, err := pamSvc.LiftFreeze(ctx, adminUser, "127.0.0.1", "Posture freeze drill complete"); err != nil {
		t.Fatalf("lift freeze: %v", err)
	}
	liftedReport := fetchPosture("", bearer)
	if got := findCheck(liftedReport, "pam.operational_hygiene").Status; got != "pass" {
		t.Fatalf("expected pam.operational_hygiene pass after lifting freeze, got %q", got)
	}

	// 7. Symlinked RecordingsDir, symlinked SQLite DB path, and corrupt global_freeze JSON must fail closed rather than pass!
	realRec := filepath.Join(tmpDir, "real-recordings")
	if err := os.MkdirAll(realRec, 0o700); err != nil {
		t.Fatalf("mkdir realRec: %v", err)
	}
	symRec := filepath.Join(tmpDir, "symlink-recordings")
	if err := os.Symlink(realRec, symRec); err != nil {
		t.Fatalf("symlink recordings: %v", err)
	}
	symReport := compliance.EvaluatePosture(ctx, cfg, nil, st, "", symRec)
	if chk := findCheck(symReport, "recordings.storage"); chk.Status != "fail" {
		t.Fatalf("expected recordings.storage fail for symlinked recordings dir, got %+v", chk)
	}

	// guacd needs group access to add recordings, but only if remote desktop is set up.
	withGuacd := *cfg
	withGuacd.GuacdAddr = "127.0.0.1:4822"
	for _, tc := range []struct {
		cfg  *config.Config
		mode os.FileMode
		want string
	}{{cfg, 0o700, "pass"}, {cfg, 0o770, "warn"}, {&withGuacd, 0o770, "pass"}, {&withGuacd, 0o777, "warn"}} {
		if err := os.Chmod(realRec, tc.mode); err != nil {
			t.Fatal(err)
		}
		if chk := findCheck(compliance.EvaluatePosture(ctx, tc.cfg, nil, st, "", realRec), "recordings.storage"); chk.Status != tc.want {
			t.Errorf("mode %04o with guacd %q: got %+v, want %s", tc.mode, tc.cfg.GuacdAddr, chk, tc.want)
		}
	}

	symDB := filepath.Join(tmpDir, "symlink-posture.db")
	if err := os.Symlink(dbPath, symDB); err != nil {
		t.Fatalf("symlink db: %v", err)
	}
	symDBReport := compliance.EvaluatePosture(ctx, cfg, nil, st, symDB, "")
	if chk := findCheck(symDBReport, "db.sqlite_integrity"); chk.Status != "fail" || !strings.Contains(chk.Summary, "symlink") {
		t.Fatalf("expected db.sqlite_integrity fail for symlinked DB path, got %+v", chk)
	}

	// Offline mode (liveStore == nil) with a broken symlink DB must ALSO fail closed (never warn as missing).
	brokenSymDB := filepath.Join(tmpDir, "broken-symlink.db")
	if err := os.Symlink(filepath.Join(tmpDir, "does-not-exist.db"), brokenSymDB); err != nil {
		t.Fatalf("create broken symlink db: %v", err)
	}
	brokenReport := compliance.EvaluatePosture(ctx, cfg, nil, nil, brokenSymDB, "")
	if chk := findCheck(brokenReport, "db.sqlite_integrity"); chk.Status != "fail" || !strings.Contains(chk.Summary, "symlink") {
		t.Fatalf("expected offline EvaluatePosture to fail closed on broken symlink DB, got %+v", chk)
	}

	if _, err := st.DB().ExecContext(ctx, `UPDATE system_settings SET value_json = '{corrupt' WHERE key = 'global_freeze'`); err != nil {
		t.Fatalf("corrupt global_freeze json: %v", err)
	}
	corruptReport := compliance.EvaluatePosture(ctx, cfg, nil, st, "", "")
	if chk := findCheck(corruptReport, "pam.operational_hygiene"); chk.Status != "fail" {
		t.Fatalf("expected pam.operational_hygiene fail on corrupt freeze JSON, got %+v", chk)
	}

	// 8. Cancelled context must cause DB-backed checks to fail closed rather than report pass.
	cancelledCtx, cancel := context.WithCancel(ctx)
	cancel()
	cancelledReport := compliance.EvaluatePosture(cancelledCtx, cfg, nil, st, "", "")
	for _, id := range []string{"ssh.user_ca", "vault.credential_freshness", "auth.local_mfa_hygiene", "ssh.host_key_pinning", "auth.account_lockouts"} {
		if chk := findCheck(cancelledReport, id); chk.Status != "fail" {
			t.Fatalf("expected check %s to fail closed on cancelled context, got %+v", id, chk)
		}
	}
}

// A server that runs has read its key from a file already. The check must still say so, and look at who can open that file.
func TestVaultKeyOfARunningServer(t *testing.T) {
	file := filepath.Join(t.TempDir(), "vault.key")
	if err := os.WriteFile(file, []byte("key"), 0o600); err != nil {
		t.Fatal(err)
	}
	check := func(keyFile string) compliance.PostureCheck {
		cfg := &config.Config{DBPath: filepath.Join(filepath.Dir(file), "sliprail.db"), VaultKey: make([]byte, 32), VaultKeyFile: keyFile}
		for _, c := range compliance.EvaluatePosture(context.Background(), cfg, nil, nil, "", "").Checks {
			if c.ID == "vault.master_key" {
				return c
			}
		}
		t.Fatal("no check of the vault key")
		return compliance.PostureCheck{}
	}
	if c := check(""); c.Status != "pass" || !strings.Contains(c.Summary, "SLIPRAIL_VAULT_KEY") {
		t.Errorf("a key from the environment: %+v", c)
	}
	if c := check(file); c.Status != "pass" || !strings.Contains(c.Summary, file) {
		t.Errorf("a key from a file: %+v", c)
	}
	if err := os.Chmod(file, 0o644); err != nil {
		t.Fatal(err)
	}
	if c := check(file); c.Status != "fail" {
		t.Errorf("a key that others can read: %+v", c)
	}
}
