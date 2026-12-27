package api_test

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/jusso-dev/sliprail/internal/api"
)

func TestRecordingsStorageTelemetryAndSessionLimits(t *testing.T) {
	srv, st := setupTestServer(t)
	defer st.Close()

	recDir := t.TempDir()
	srv.Cfg.RecordingsDir = recDir
	srv.Cfg.MaxConcurrentSessions = 40
	srv.Cfg.MaxUserSessions = 4

	if err := os.WriteFile(filepath.Join(recDir, "sess-1.cast"), []byte(strings.Repeat("a", 1200)), 0o600); err != nil {
		t.Fatalf("write cast file: %v", err)
	}
	if err := os.WriteFile(filepath.Join(recDir, "sess-2.guac"), []byte(strings.Repeat("b", 800)), 0o600); err != nil {
		t.Fatalf("write guac file: %v", err)
	}
	// Non-recording files and subdirectories must be ignored.
	_ = os.WriteFile(filepath.Join(recDir, "notes.txt"), []byte("ignore me"), 0o600)
	_ = os.Mkdir(filepath.Join(recDir, "subdir.cast"), 0o700)

	stats := api.MeasureRecordingsDir(recDir)
	if stats.FileCount != 2 || stats.TotalBytes != 2000 {
		t.Fatalf("expected 2 recording files totalling 2000 bytes, got %+v", stats)
	}

	audCookie := loginDemo(t, srv, "dave.auditor@acme.demo")

	// 1. Dashboard summary must include storage usage and configured concurrency caps.
	dashRec := doJSON(t, srv, http.MethodGet, "/api/v1/dashboard/summary", audCookie, nil)
	if dashRec.Code != http.StatusOK {
		t.Fatalf("dashboard summary status=%d body=%s", dashRec.Code, dashRec.Body.String())
	}
	var dash struct {
		RecordingFilesCount   int   `json:"recording_files_count"`
		RecordingBytesUsed    int64 `json:"recording_bytes_used"`
		MaxConcurrentSessions int   `json:"max_concurrent_sessions"`
		MaxUserSessions       int   `json:"max_user_sessions"`
	}
	if err := json.Unmarshal(dashRec.Body.Bytes(), &dash); err != nil {
		t.Fatalf("decode dashboard summary: %v", err)
	}
	if dash.RecordingFilesCount != 2 || dash.RecordingBytesUsed != 2000 || dash.MaxConcurrentSessions != 40 || dash.MaxUserSessions != 4 {
		t.Fatalf("unexpected dashboard storage/limit fields: %+v", dash)
	}

	// 2. Prometheus /metrics must expose recording files, bytes, and concurrency limits.
	metReq := httptest.NewRequest(http.MethodGet, "/metrics", nil)
	metReq.AddCookie(audCookie)
	metRec := httptest.NewRecorder()
	srv.ServeHTTP(metRec, metReq)
	if metRec.Code != http.StatusOK {
		t.Fatalf("/metrics status=%d body=%s", metRec.Code, metRec.Body.String())
	}
	body := metRec.Body.String()
	for _, want := range []string{
		"sliprail_recordings_files_total 2",
		"sliprail_recordings_bytes_total 2000",
		"sliprail_sessions_limit_global 40",
		"sliprail_sessions_limit_per_user 4",
	} {
		if !strings.Contains(body, want) {
			t.Fatalf("expected %q in /metrics output:\n%s", want, body)
		}
	}

	// 3. Symlinked RecordingsDir must NOT be traversed by MeasureRecordingsDir and must cause /readyz to fail closed (503).
	symDir := filepath.Join(t.TempDir(), "symlink-recordings")
	if err := os.Symlink(recDir, symDir); err != nil {
		t.Fatalf("symlink recordings dir: %v", err)
	}
	if symStats := api.MeasureRecordingsDir(symDir); symStats.FileCount != 0 || symStats.TotalBytes != 0 {
		t.Fatalf("expected MeasureRecordingsDir to refuse symlinked dir with zero stats, got %+v", symStats)
	}
	srv.Cfg.RecordingsDir = symDir
	readyRec := httptest.NewRecorder()
	srv.ServeHTTP(readyRec, httptest.NewRequest(http.MethodGet, "/readyz", nil))
	if readyRec.Code != http.StatusServiceUnavailable {
		t.Fatalf("expected /readyz 503 on symlinked RecordingsDir, got %d: %s", readyRec.Code, readyRec.Body.String())
	}
}

// An administrator of a new server sees what is left to do, until someone has connected.
func TestSetupProgress(t *testing.T) {
	srv, st := setupTestServer(t)
	defer st.Close()
	admin, operator := loginDemo(t, srv, "carol.admin@acme.demo"), loginDemo(t, srv, "alice.operator@acme.demo")
	srv.Cfg.DemoMode, srv.Cfg.SSHStrictHostKey = false, true
	progress := func(cookie *http.Cookie) *api.SetupProgress {
		t.Helper()
		rec := doJSON(t, srv, http.MethodGet, "/api/v1/dashboard/summary", cookie, nil)
		var out struct {
			Setup *api.SetupProgress `json:"setup"`
		}
		if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil || rec.Code != http.StatusOK {
			t.Fatalf("%d %s", rec.Code, rec.Body)
		}
		return out.Setup
	}
	run := func(statement string) {
		t.Helper()
		if _, err := st.DB().Exec(statement); err != nil {
			t.Fatal(err)
		}
	}
	run(`UPDATE users SET role = 'operator' WHERE email != 'carol.admin@acme.demo'`)
	run(`DELETE FROM targets; DELETE FROM credentials`)
	for i, step := range []struct {
		statement string
		want      api.SetupProgress
	}{
		{`SELECT 1`, api.SetupProgress{}},
		{`UPDATE users SET role = 'approver' WHERE email = 'bob.approver@acme.demo'`, api.SetupProgress{Approver: true}},
		{`INSERT INTO credentials (id, name, provider, kind, created_at, rotated_at) VALUES ('c', 'c', 'local', 'ssh_password', '', '')`, api.SetupProgress{Approver: true, Credential: true}},
		{`INSERT INTO targets (id, name, protocol, hostname, port, created_at, updated_at) VALUES ('t', 't', 'ssh', '10.0.0.1', 22, '', '')`, api.SetupProgress{Approver: true, Credential: true, Target: true}},
		{`UPDATE targets SET host_key_fingerprint = 'SHA256:x'`, api.SetupProgress{Approver: true, Credential: true, Target: true, HostKey: true}},
	} {
		run(step.statement)
		if got := progress(admin); got == nil || *got != step.want {
			t.Errorf("step %d: got %+v, want %+v", i, got, step.want)
		}
	}
	if got := progress(operator); got != nil {
		t.Errorf("an operator sees %+v", got)
	}
	srv.Cfg.DemoMode = true
	if got := progress(admin); got != nil {
		t.Errorf("in demo mode: %+v", got)
	}
}
