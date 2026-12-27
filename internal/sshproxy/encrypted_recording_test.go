package sshproxy_test

import (
	"archive/zip"
	"bytes"
	"context"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/jusso-dev/sliprail/internal/auth"
	"github.com/jusso-dev/sliprail/internal/store"
)

// auditor signs in somebody who can read every recording.
func (n *nativeSSH) auditor() *http.Cookie {
	n.Helper()
	st, err := store.Open(n.cfg.DBPath)
	if err != nil {
		n.Fatal(err)
	}
	defer st.Close()
	_, token, _, err := auth.NewService(st, n.cfg, n.audit).UpsertOIDCUser(context.Background(), auth.OIDCIdentity{Subject: "aud", Email: "aud@acme.au", DisplayName: "aud", Role: auth.RoleAuditor}, "127.0.0.1", "test")
	if err != nil {
		n.Fatal(err)
	}
	return &http.Cookie{Name: auth.SessionCookieName, Value: token}
}

func (n *nativeSSH) call(method, path string, as *http.Cookie) (status int, verified, body string) {
	n.Helper()
	req, err := http.NewRequest(method, n.api+path, nil)
	if err != nil {
		n.Fatal(err)
	}
	req.AddCookie(as)
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		n.Fatal(err)
	}
	defer res.Body.Close()
	raw, err := io.ReadAll(res.Body)
	if err != nil {
		n.Fatal(err)
	}
	return res.StatusCode, res.Header.Get("X-Sliprail-Recording-Verified"), string(raw)
}

// inBundle returns the files of an evidence bundle.
func inBundle(t *testing.T, bundle string) map[string]string {
	t.Helper()
	z, err := zip.NewReader(strings.NewReader(bundle), int64(len(bundle)))
	if err != nil {
		t.Fatal(err)
	}
	files := map[string]string{}
	for _, f := range z.File {
		r, err := f.Open()
		if err != nil {
			t.Fatal(err)
		}
		raw, err := io.ReadAll(r)
		if err != nil {
			t.Fatal(err)
		}
		files[f.Name] = string(raw)
	}
	return files
}

// Recordings show what is on the screen, such as the pay of people. Nobody can read them in the files, everything that uses them still
// works, and a change is noticed.
func TestRecordingIsEncryptedAndStillUseful(t *testing.T) {
	host, port := startHost(t, func(ch ssh.Channel, req *ssh.Request) {
		_ = req.Reply(true, nil)
		_, _ = io.WriteString(ch, "host$ ")
		for i := range 40 {
			_, _ = io.WriteString(ch, "payroll-"+strings.Repeat("x", i)+"\r\n")
		}
		time.Sleep(100 * time.Millisecond) // so that it is a piece of its own
		_, _ = io.WriteString(ch, "the last line\r\n")
		_, _ = ch.SendRequest("exit-status", false, []byte{0, 0, 0, 0})
		_ = ch.Close()
	})
	n := newNativeSSH(t, host, port, nil)
	s, err := n.dial().NewSession()
	if err != nil {
		t.Fatal(err)
	}
	_ = s.RequestPty("xterm", 24, 80, nil)
	if err := s.Shell(); err != nil {
		t.Fatal(err)
	}
	_ = s.Wait()
	ses, auditor := n.sealedSession(), n.auditor()

	file, err := os.ReadFile(ses.RecordingPath)
	if err != nil || len(file) == 0 || bytes.Contains(file, []byte("payroll")) || bytes.Contains(file, []byte("version")) {
		t.Fatalf("the file is not encrypted: %v\n%.100q", err, file)
	}
	if ses.RecordingKey == "" || int64(len(file)) <= ses.RecordingBytes {
		t.Errorf("key %q, %d bytes for %d bytes of text", ses.RecordingKey, len(file), ses.RecordingBytes)
	}
	at := "/api/v1/sessions/" + ses.ID
	if _, _, body := n.call("GET", at, auditor); strings.Contains(body, ses.RecordingKey) || strings.Contains(body, "recording_key") {
		t.Errorf("the API shows the key: %s", body)
	}

	for _, path := range []string{at + "/recording", at + "/transcript"} {
		if status, verified, body := n.call("GET", path, auditor); status != 200 || verified != "true" || !strings.Contains(body, "payroll-xxx") || !strings.Contains(body, "the last line") {
			t.Errorf("%s: %d, verified %s\n%s", path, status, verified, body)
		}
	}
	if status, _, body := n.call("GET", "/api/v1/sessions/search-transcripts?q=the+last+line", auditor); status != 200 || !strings.Contains(body, ses.ID) {
		t.Errorf("search: %d %s", status, body)
	}
	if status, _, body := n.call("POST", "/api/v1/sessions/verify-recordings", auditor); status != 200 || !strings.Contains(body, `"verified":1`) || !strings.Contains(body, `"all_intact":true`) {
		t.Errorf("check of all recordings: %d %s", status, body)
	}
	status, _, bundle := n.call("GET", at+"/evidence-bundle", auditor)
	if files := inBundle(t, bundle); status != 200 || !strings.Contains(files["recording.cast"], "payroll-xxx") || !strings.Contains(files["transcript.txt"], "the last line") {
		t.Errorf("evidence: %d %v", status, files["README.txt"])
	}

	// Somebody changes one byte near the end. What was recorded before that can still be seen, and is marked.
	changed := bytes.Clone(file)
	changed[len(changed)-5] ^= 1
	for _, change := range [][]byte{append(bytes.Clone(file), "something else"...), changed} {
		if err := os.WriteFile(ses.RecordingPath, change, 0o600); err != nil {
			t.Fatal(err)
		}
		for _, path := range []string{at + "/recording", at + "/transcript"} {
			if status, verified, body := n.call("GET", path, auditor); status != 200 || verified != "false" || !strings.Contains(body, "payroll-xxx") {
				t.Errorf("%s of a changed recording: %d, verified %s\n%s", path, status, verified, body)
			}
		}
	}
	if status, _, body := n.call("POST", "/api/v1/sessions/verify-recordings", auditor); status != 200 || !strings.Contains(body, `"corrupted":1`) || !strings.Contains(body, `"all_intact":false`) {
		t.Errorf("check of a changed recording: %d %s", status, body)
	}
	_, _, bundle = n.call("GET", at+"/evidence-bundle", auditor)
	if files := inBundle(t, bundle); !strings.Contains(files["recording.cast"], "payroll-xxx") || !strings.Contains(files["README.txt"], "CHANGED") {
		t.Errorf("evidence of a changed recording:\n%s", files["README.txt"])
	}

	// Somebody puts another recording in its place, which is not encrypted.
	if err := os.WriteFile(ses.RecordingPath, []byte("{\"version\":2,\"width\":80,\"height\":24}\n[0.1,\"o\",\"nothing to see\"]\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if status, _, body := n.call("GET", at+"/recording", auditor); status == 200 || strings.Contains(body, "nothing to see") || !strings.Contains(body, "changed or damaged") {
		t.Errorf("a recording that Sliprail did not write: %d %s", status, body)
	}
	if status, _, body := n.call("GET", "/api/v1/sessions/search-transcripts?q=nothing+to+see", auditor); status != 200 || !strings.Contains(body, `"unreadable":["`+ses.ID) {
		t.Errorf("search in it: %d %s", status, body)
	}
	_, _, bundle = n.call("GET", at+"/evidence-bundle", auditor)
	if files := inBundle(t, bundle); files["recording.cast"] != "" || !strings.Contains(files["README.txt"], "CHANGED OR DAMAGED") {
		t.Errorf("evidence with a recording that Sliprail did not write:\n%s", files["README.txt"])
	}
}

// A recording from an earlier version is not encrypted. It can be read as before, and then encrypted.
func TestEarlierRecordingCanBeReadAndThenEncrypted(t *testing.T) {
	host, port := startHost(t, func(ch ssh.Channel, req *ssh.Request) {
		_ = req.Reply(true, nil)
		_, _ = io.WriteString(ch, "host$ payroll\r\n")
		_, _ = ch.SendRequest("exit-status", false, []byte{0, 0, 0, 0})
		_ = ch.Close()
	})
	n := newNativeSSH(t, host, port, nil)
	n.pam.EncryptRecordings(false)
	s, err := n.dial().NewSession()
	if err != nil {
		t.Fatal(err)
	}
	_ = s.RequestPty("xterm", 24, 80, nil)
	if err := s.Shell(); err != nil {
		t.Fatal(err)
	}
	_ = s.Wait()
	before, auditor := n.sealedSession(), n.auditor()
	plain, err := os.ReadFile(before.RecordingPath)
	if err != nil || !bytes.Contains(plain, []byte("payroll")) || before.RecordingKey != "" {
		t.Fatalf("it must not be encrypted: %v %q", err, before.RecordingKey)
	}

	for _, encrypted := range []bool{false, true} {
		if encrypted {
			n.pam.EncryptRecordings(true)
			if err := n.pam.EncryptEarlierRecordings(context.Background(), func(id string, err error) {
				if id != before.ID || err != nil {
					t.Errorf("%s: %v", id, err)
				}
			}); err != nil {
				t.Fatal(err)
			}
		}
		if status, verified, body := n.call("GET", "/api/v1/sessions/"+before.ID+"/recording", auditor); status != 200 || verified != "true" || body != string(plain) {
			t.Errorf("encrypted %v: %d, verified %s\n%s", encrypted, status, verified, body)
		}
	}
	files, err := filepath.Glob(filepath.Join(n.cfg.RecordingsDir, "*"))
	if err != nil || len(files) != 1 {
		t.Fatalf("%v %v", files, err)
	}
	if raw, err := os.ReadFile(files[0]); err != nil || bytes.Contains(raw, []byte("payroll")) {
		t.Errorf("it is not encrypted: %v", err)
	}
}
