package api

import (
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/jusso-dev/sliprail/internal/config"
	"github.com/jusso-dev/sliprail/internal/store"
)

// Whatever could not be saved, people must read that the disk is full, and nothing about SQL.
func TestAFullDiskIsExplained(t *testing.T) {
	for text, want := range map[string]string{
		fmt.Errorf("commit audit event: %w", errors.New("database or disk is full (13)")).Error(): store.DiskFullMessage,
		"write /data/.sliprail-archive-1: no space left on device":                                store.DiskFullMessage,
		store.DiskFullMessage + " The connection was cut.":                                        store.DiskFullMessage + " The connection was cut.",
	} {
		w := httptest.NewRecorder()
		WriteError(w, http.StatusBadRequest, text)
		if w.Code != http.StatusInsufficientStorage || !strings.Contains(w.Body.String(), `"`+want+`"`) {
			t.Errorf("%q: %d %s", text, w.Code, w.Body)
		}
	}
	w := httptest.NewRecorder()
	if WriteError(w, http.StatusBadRequest, "a reason is needed"); w.Code != http.StatusBadRequest {
		t.Errorf("another error: %d", w.Code)
	}
}

func TestDataFolders(t *testing.T) {
	dir := t.TempDir()
	s := &Server{Cfg: &config.Config{DBPath: dir + "/sliprail.db", RecordingsDir: dir}}
	folders := s.dataFolders()
	if len(folders) != 2 || folders[0].path != dir || folders[1].name != "recordings" {
		t.Fatalf("%+v", folders)
	}
	if free, known := store.FreeSpace(dir); !known || free <= 0 {
		t.Errorf("%d bytes free, known: %v", free, known)
	}
	if s.Cfg.DBPath, s.Cfg.RecordingsDir = ":memory:", ""; len(s.dataFolders()) != 0 {
		t.Errorf("a database in memory: %+v", s.dataFolders())
	}
}
