package main

import (
	"context"
	"encoding/base64"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jusso-dev/sliprail/internal/audit"
	"github.com/jusso-dev/sliprail/internal/pam"
	"github.com/jusso-dev/sliprail/internal/store"
)

// Somebody exports a session while it is open and busy. verify-bundle has a text for that, so it must accept it.
func TestExportOfABusySession(t *testing.T) {
	s := newEvidenceServer(t, demoHost(t))
	grant := s.ask("Patch")
	refused, tries := 0, 0
	first := ""
	s.connect(grant, []string{"uname -a"}, func(id string) {
		// As the gateway does it for each command: first the list, then the audit log.
		ctx := context.Background()
		st, err := store.Open(filepath.Join(filepath.Dir(s.recordings()), "review.db"))
		if err != nil {
			t.Error(err)
			return
		}
		defer st.Close()
		log := audit.NewLogger(st, s.key)
		svc := pam.NewService(st, log, false, s.key)
		ses, err := svc.GetSession(ctx, id)
		if err != nil {
			t.Error(err)
			return
		}
		cmds, _ := svc.ListSessionCommands(ctx, id)
		stop := make(chan struct{})
		var wg sync.WaitGroup
		wg.Go(func() {
			for seq := len(cmds) + 1; ; seq++ {
				select {
				case <-stop:
					return
				case <-time.After(20 * time.Millisecond):
				}
				text := fmt.Sprintf("get pods/p%d", seq)
				if err := svc.RecordCommand(ctx, id, seq, 1, text, false, false, ""); err != nil {
					t.Error(err)
					return
				}
				_, _ = log.Record(ctx, audit.Entry{Action: "session.command", Outcome: "success", ActorEmail: ses.UserEmail, TargetName: ses.TargetName, SessionID: id, GrantID: ses.GrantID,
					Details: map[string]any{"seq": seq, "command": text, "redacted": false, "flagged": false}})
			}
		})
		for tries = 0; tries < 30; tries++ {
			if res := s.verify(s.bundle(id)); !res.Valid {
				if refused++; first == "" {
					first = strings.Join(res.Errors, "; ")
				}
			}
		}
		close(stop)
		wg.Wait()
	})
	if refused > 0 {
		t.Errorf("%d of %d honest bundles of an open session are refused, for example: %.300s", refused, tries, first)
	}
}

func (s *evidenceServer) recordings() string {
	s.Helper()
	all, err := s.pam.ListSessions(context.Background(), nil, "")
	if err != nil || len(all) == 0 {
		s.Fatal("no session", err)
	}
	return filepath.Dir(all[0].RecordingPath)
}

// The person gets another email address, for example after a marriage, between the request and the session.
func TestBundleAfterANewEmailAddress(t *testing.T) {
	s := newEvidenceServer(t, demoHost(t))
	grant := s.ask("Patch")
	id := s.connect(grant, []string{"uname -a"}, nil) // before
	if res := s.verify(s.bundle(id)); !res.Valid {
		t.Fatalf("INVALID: %q", res.Errors)
	}
	st, err := store.Open(filepath.Join(filepath.Dir(s.recordings()), "review.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	if _, err := st.DB().Exec(`UPDATE users SET email = 'alice.smith@acme.demo' WHERE email = 'alice.operator@acme.demo'`); err != nil { // as UpsertOIDCUser does
		t.Fatal(err)
	}
	id = s.connect(grant, []string{"uname -a"}, nil)
	if res := s.verify(s.bundle(id)); !res.Valid {
		t.Errorf("an honest bundle is refused: %q", res.Errors)
	}
}

// --recording checks a recording against the hash that is signed. An open session has none yet.
func TestSeparateRecordingWithoutAHash(t *testing.T) {
	s := newEvidenceServer(t, demoHost(t))
	s.connect(s.ask("Patch"), []string{"uname -a"}, func(id string) {
		files := s.bundle(id)
		dir := t.TempDir()
		zip, other := filepath.Join(dir, "b.zip"), filepath.Join(dir, "other.cast")
		delete(files, "MANIFEST.sha256")
		buildTestBundleZip(t, zip, files, true)
		if err := os.WriteFile(other, []byte("something else"), 0o600); err != nil {
			t.Error(err)
		}
		t.Setenv("SLIPRAIL_AUDIT_HMAC_KEY", base64.StdEncoding.EncodeToString(s.key))
		var code int
		out := printedBy(t, func() { code = runVerifyBundle([]string{"--file", zip, "--recording", other}) })
		if code == 0 {
			t.Errorf("another recording passes: %s", out)
		}
	})
}

// Each file, each event, and each field of the last event is changed in turn. None of that may pass.
func TestEveryChangeIsNoticed(t *testing.T) {
	s := newEvidenceServer(t, demoHost(t))
	s.connect(s.ask("Another one"), []string{"uname -a"}, nil)
	files := s.bundle(s.connect(s.ask("Patch"), []string{"uname -a", "cat /etc/shadow"}, nil))
	if res := s.verify(files); !res.Valid {
		t.Fatalf("INVALID: %q", res.Errors)
	}
	try := func(what string, change func(map[string][]byte)) {
		t.Helper()
		forged := map[string][]byte{}
		for name, data := range files {
			forged[name] = append([]byte(nil), data...)
		}
		change(forged)
		if res := s.verify(forged); res.Valid {
			t.Errorf("FORGED: %s", what)
		}
	}
	for name := range files {
		if name == "MANIFEST.sha256" {
			continue
		}
		try("one more space in "+name, func(f map[string][]byte) { f[name] = append(f[name], ' ', 'x') })
		try("without "+name, func(f map[string][]byte) { delete(f, name) })
	}
	try("one more file", func(f map[string][]byte) { f["note.txt"] = []byte("x") })
	lines := strings.Split(strings.TrimSpace(string(files["audit-events.jsonl"])), "\n")
	for i := range lines {
		try(fmt.Sprintf("without event %d", i), func(f map[string][]byte) {
			f["audit-events.jsonl"] = []byte(strings.Join(append(append([]string{}, lines[:i]...), lines[i+1:]...), "\n") + "\n")
		})
	}
	last := lines[len(lines)-1]
	for _, c := range [][2]string{{`"EvidenceVerified"`, `"x"`}, {"dave.auditor", "carol.admin"}, {"session.evidence_exported", "session.evidence_exportee"}, {`{"`, `{"Extra":"x","`}} {
		if !strings.Contains(last, c[0]) {
			continue
		}
		try("the last event: "+c[0], func(f map[string][]byte) {
			f["audit-events.jsonl"] = []byte(strings.Join(append(append([]string{}, lines[:len(lines)-1]...), strings.Replace(last, c[0], c[1], 1)), "\n") + "\n")
		})
	}
}
