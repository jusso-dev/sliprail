package api_test

import (
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

// The archive goes through a file beside the database. It must not stay there, also if there is no archive.
func TestArchiveLeavesNoFile(t *testing.T) {
	srv, st := setupTestServer(t)
	defer st.Close()
	dir := t.TempDir()
	srv.Cfg.DBPath = filepath.Join(dir, "sliprail.db")
	auditor := loginDemo(t, srv, "dave.auditor@acme.demo")
	res := doJSON(t, srv, http.MethodGet, "/api/v1/audit/archive", auditor, nil)
	if res.Code != http.StatusOK || res.Header().Get("Content-Length") != strconv.Itoa(res.Body.Len()) || !strings.HasPrefix(res.Body.String(), "PK") {
		t.Fatalf("%d, %v, %d bytes", res.Code, res.Header(), res.Body.Len())
	}
	if _, err := st.DB().Exec(`UPDATE audit_events SET reason = 'changed' WHERE seq = 1`); err != nil {
		t.Fatal(err)
	}
	if res := doJSON(t, srv, http.MethodGet, "/api/v1/audit/archive", auditor, nil); res.Code != http.StatusConflict || !strings.Contains(res.Body.String(), "hash chain invalid at seq 1") {
		t.Errorf("an archive of a changed log: %d %s", res.Code, res.Body.String())
	}
	left, err := os.ReadDir(dir)
	if err != nil || len(left) > 0 {
		t.Errorf("left behind: %v, %v", left, err)
	}
}
