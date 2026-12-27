package main

import (
	"archive/zip"
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/coder/websocket"
	"golang.org/x/crypto/ssh"

	"github.com/jusso-dev/sliprail/internal/api"
	"github.com/jusso-dev/sliprail/internal/audit"
	"github.com/jusso-dev/sliprail/internal/auth"
	"github.com/jusso-dev/sliprail/internal/broker"
	"github.com/jusso-dev/sliprail/internal/config"
	"github.com/jusso-dev/sliprail/internal/demossh"
	"github.com/jusso-dev/sliprail/internal/pam"
	"github.com/jusso-dev/sliprail/internal/sshproxy"
	"github.com/jusso-dev/sliprail/internal/store"
	"github.com/jusso-dev/sliprail/internal/vault"
)

// evidenceServer is a real Sliprail with a signed audit log, and a host behind it.
type evidenceServer struct {
	*testing.T
	url    string
	key    []byte
	people map[string]*http.Cookie
	target string
	pam    *pam.Service
}

func newEvidenceServer(t *testing.T, addr string) *evidenceServer {
	t.Helper()
	ctx := context.Background()
	dir := t.TempDir()
	st, err := store.Open(filepath.Join(dir, "review.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	key := bytes.Repeat([]byte{9}, 32)
	cfg := &config.Config{BaseURL: "http://127.0.0.1", OrgName: "Test", RecordingsDir: filepath.Join(dir, "recordings"), AuthMode: config.AuthModeLocal, DemoMode: true, SessionTTL: time.Hour, VaultKey: key}
	ledger := audit.NewLogger(st, key)
	people := auth.NewService(st, cfg, ledger)
	_ = people.SeedDemoUsers(ctx)
	cipher, _ := vault.NewCipher(key)
	creds := broker.NewBroker(st, cipher, ledger)
	svc := pam.NewService(st, ledger, false, key)
	gw := sshproxy.NewGateway(cfg, ledger, creds, svc, sshproxy.NewSessionRegistry())
	srv := httptest.NewServer(api.NewServer(cfg, st, ledger, people, creds, svc, gw.RegisterRoutes))
	t.Cleanup(srv.Close)
	s := &evidenceServer{T: t, url: srv.URL, key: key, people: map[string]*http.Cookie{}, pam: svc}
	for _, email := range []string{"alice.operator@acme.demo", "bob.approver@acme.demo", "carol.admin@acme.demo", "dave.auditor@acme.demo"} {
		resp, err := http.Post(srv.URL+"/api/v1/auth/demo", "application/json", strings.NewReader(`{"email":"`+email+`"}`))
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		for _, c := range resp.Cookies() {
			if c.Name == auth.SessionCookieName {
				s.people[strings.SplitN(email, ".", 2)[0]] = c
			}
		}
	}
	host, portText, _ := net.SplitHostPort(addr)
	port, _ := strconv.Atoi(portText)
	var cred struct{ Credential struct{ ID string } }
	s.call("carol", http.MethodPost, "/api/v1/credentials", map[string]any{"name": "c", "provider": "local", "kind": "ssh_password", "username": "opsadmin", "password": "pw-for-test"}, &cred)
	var target struct{ Target struct{ ID string } }
	s.call("carol", http.MethodPost, "/api/v1/targets", map[string]any{"name": "syd-01", "protocol": "ssh", "hostname": host, "port": port, "eam_tier": 1, "credential_id": cred.Credential.ID, "max_duration_minutes": 60}, &target)
	s.target = target.Target.ID
	return s
}

func (s *evidenceServer) call(who, method, path string, body, out any) []byte {
	s.Helper()
	raw, _ := json.Marshal(body)
	req, _ := http.NewRequest(method, s.url+path, bytes.NewReader(raw))
	req.Header.Set("Content-Type", "application/json")
	req.AddCookie(s.people[who])
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		s.Fatal(err)
	}
	defer resp.Body.Close()
	data, _ := io.ReadAll(resp.Body)
	if resp.StatusCode >= 300 {
		s.Fatalf("%s %s: %d %s", method, path, resp.StatusCode, data)
	}
	if out != nil {
		if err := json.Unmarshal(data, out); err != nil {
			s.Fatal(err)
		}
	}
	return data
}

// ask gets access to the target, approved by bob.
func (s *evidenceServer) ask(reason string) string {
	s.Helper()
	var r struct{ Request struct{ ID string } }
	s.call("alice", http.MethodPost, "/api/v1/requests", map[string]any{"target_id": s.target, "duration_minutes": 10, "reason": reason}, &r)
	s.call("bob", http.MethodPost, "/api/v1/requests/"+r.Request.ID+"/approve", map[string]string{"note": "OK"}, nil)
	return r.Request.ID
}

// connect runs commands in one session, and calls during while it is open.
func (s *evidenceServer) connect(grant string, commands []string, during func(id string)) (id string) {
	s.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 40*time.Second)
	defer cancel()
	ws, _, err := websocket.Dial(ctx, "ws"+strings.TrimPrefix(s.url, "http")+"/api/v1/sessions/connect/ssh?grant_id="+grant, &websocket.DialOptions{HTTPHeader: http.Header{"Cookie": []string{s.people["alice"].String()}}})
	if err != nil {
		s.Fatal(err)
	}
	defer ws.CloseNow()
	var out strings.Builder
	steps := append(append([]string{}, commands...), "exit")
	for prompts := 0; ; {
		_, data, err := ws.Read(ctx)
		if err != nil {
			break
		}
		var msg struct {
			Type, Data string
			SessionID  string `json:"session_id"`
		}
		_ = json.Unmarshal(data, &msg)
		if msg.Type == "session" {
			id = msg.SessionID
		}
		if msg.Type != "output" {
			continue
		}
		out.WriteString(msg.Data)
		if n := strings.Count(out.String(), ":~$"); n > prompts && len(steps) > 0 {
			prompts = n
			if len(steps) == 1 && during != nil {
				during(id)
			}
			keys, _ := json.Marshal(map[string]string{"type": "input", "data": steps[0] + "\r"})
			steps = steps[1:]
			_ = ws.Write(ctx, websocket.MessageText, keys)
		}
	}
	time.Sleep(300 * time.Millisecond)
	return id
}

func (s *evidenceServer) bundle(id string) map[string][]byte {
	s.Helper()
	raw := s.call("dave", http.MethodGet, "/api/v1/sessions/"+id+"/evidence-bundle", nil, nil)
	zr, err := zip.NewReader(bytes.NewReader(raw), int64(len(raw)))
	if err != nil {
		s.Fatal(err)
	}
	files := map[string][]byte{}
	for _, f := range zr.File {
		rc, err := f.Open()
		if err != nil {
			s.Fatal(err)
		}
		files[f.Name], _ = io.ReadAll(rc)
		rc.Close()
	}
	return files
}

// verify packs the files with a manifest that fits, as anyone can, and checks them with the signing key.
func (s *evidenceServer) verify(files map[string][]byte) BundleVerificationResult {
	s.Helper()
	rest := map[string][]byte{}
	for name, data := range files {
		if name != "MANIFEST.sha256" {
			rest[name] = data
		}
	}
	path := filepath.Join(s.TempDir(), "bundle.zip")
	buildTestBundleZip(s.T, path, rest, true)
	return VerifyEvidenceBundleFile(path, s.key)
}

func demoHost(t *testing.T) string {
	t.Helper()
	host, err := demossh.Start(demossh.Config{ListenAddr: "127.0.0.1:0", Hostname: "syd-01", AllowedUser: "opsadmin", AllowedPassword: "pw-for-test"})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = host.Close() })
	return host.Addr()
}

// refusingHost lets people sign in, but refuses to start a shell, as a host does for an account that is only for files.
func refusingHost(t *testing.T) string {
	t.Helper()
	_, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	signer, err := ssh.NewSignerFromKey(private)
	if err != nil {
		t.Fatal(err)
	}
	cfg := &ssh.ServerConfig{PasswordCallback: func(ssh.ConnMetadata, []byte) (*ssh.Permissions, error) { return nil, nil }}
	cfg.AddHostKey(signer)
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = l.Close() })
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			go func() {
				_, channels, requests, err := ssh.NewServerConn(c, cfg)
				if err != nil {
					return
				}
				go ssh.DiscardRequests(requests)
				for ch := range channels {
					_, reqs, err := ch.Accept()
					if err != nil {
						return
					}
					go func() {
						for r := range reqs {
							_ = r.Reply(r.Type == "pty-req" || r.Type == "window-change", nil)
						}
					}()
				}
			}()
		}
	}()
	return l.Addr().String()
}

// Bundles that nobody has changed.
func TestHonestEvidencePasses(t *testing.T) {
	check := func(t *testing.T, s *evidenceServer, id string) map[string][]byte {
		t.Helper()
		files := s.bundle(id)
		if res := s.verify(files); !res.Valid {
			t.Errorf("REFUSED: an honest bundle: %q", res.Errors)
		}
		return files
	}
	t.Run("control", func(t *testing.T) {
		s := newEvidenceServer(t, demoHost(t))
		check(t, s, s.connect(s.ask("Patch"), []string{"uname -a"}, nil))
	})
	t.Run("someone looked at the recording while the session was open", func(t *testing.T) {
		s := newEvidenceServer(t, demoHost(t))
		check(t, s, s.connect(s.ask("Patch"), []string{"uname -a"}, func(id string) {
			s.call("dave", http.MethodGet, "/api/v1/sessions/"+id+"/recording", nil, nil)
		}))
	})
	t.Run("someone exported the transcript while the session was open", func(t *testing.T) {
		s := newEvidenceServer(t, demoHost(t))
		check(t, s, s.connect(s.ask("Patch"), []string{"uname -a"}, func(id string) {
			s.call("dave", http.MethodGet, "/api/v1/sessions/"+id+"/transcript", nil, nil)
		}))
	})
	t.Run("the host did not start a shell", func(t *testing.T) {
		s := newEvidenceServer(t, refusingHost(t))
		s.connect(s.ask("Patch"), nil, nil)
		all, err := s.pam.ListSessions(context.Background(), nil, "")
		if err != nil || len(all) != 1 {
			t.Fatal(len(all), err)
		}
		check(t, s, all[0].ID)
	})
	t.Run("the recording was deleted at the end of its time", func(t *testing.T) {
		s := newEvidenceServer(t, demoHost(t))
		id := s.connect(s.ask("Patch"), []string{"uname -a"}, nil)
		ses, err := s.pam.GetSession(context.Background(), id)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.Remove(ses.RecordingPath); err != nil {
			t.Fatal(err)
		}
		check(t, s, id)
	})
	t.Run("emergency access, before and after its review", func(t *testing.T) {
		s := newEvidenceServer(t, demoHost(t))
		host, port := s.address()
		s.call("carol", http.MethodPut, "/api/v1/targets/"+s.target, map[string]any{"name": "syd-01", "protocol": "ssh", "hostname": host, "port": port, "eam_tier": 1, "credential_id": s.credential(), "max_duration_minutes": 60, "allow_break_glass": true}, nil)
		var r struct{ Request struct{ ID string } }
		s.call("alice", http.MethodPost, "/api/v1/requests/break-glass", map[string]any{"target_id": s.target, "duration_minutes": 10, "reason": "Production is down", "ticket_ref": "INC-1"}, &r)
		id := s.connect(r.Request.ID, []string{"uname -a"}, nil)
		check(t, s, id)
		s.call("bob", http.MethodPost, "/api/v1/requests/"+r.Request.ID+"/review-break-glass", map[string]string{"note": "Looked at it"}, nil)
		check(t, s, id)
	})
	t.Run("extended access, and the target renamed later", func(t *testing.T) {
		s := newEvidenceServer(t, demoHost(t))
		grant := s.ask("Patch")
		id := s.connect(grant, []string{"uname -a"}, func(string) {
			s.call("bob", http.MethodPost, "/api/v1/requests/"+grant+"/extend", map[string]any{"additional_minutes": 5, "add_minutes": 5, "minutes": 5, "note": "More time"}, nil)
		})
		host, port := s.address()
		s.call("carol", http.MethodPut, "/api/v1/targets/"+s.target, map[string]any{"name": "mel-09", "protocol": "ssh", "hostname": host, "port": port, "eam_tier": 1, "credential_id": s.credential(), "max_duration_minutes": 60}, nil)
		check(t, s, id)
	})
	t.Run("the server crashed", func(t *testing.T) {
		s := newEvidenceServer(t, demoHost(t))
		id := s.connect(s.ask("Patch"), []string{"uname -a"}, func(id string) {
			if n, err := s.pam.RecoverOrphanedSessions(context.Background()); err != nil || n != 1 {
				t.Errorf("INVALID: recovered %d, %v", n, err)
			}
			files := s.bundle(id)
			if res := s.verify(files); !res.Valid {
				t.Errorf("REFUSED: an honest bundle of a recovered session: %q", res.Errors)
			}
		})
		_ = id
	})
	t.Run("a session that is still open", func(t *testing.T) {
		s := newEvidenceServer(t, demoHost(t))
		s.connect(s.ask("Patch"), []string{"uname -a"}, func(id string) {
			files := s.bundle(id)
			for _, name := range []string{"README.txt", "transcript.txt"} {
				if strings.Contains(string(files[name]), "CHANGED after the session ended") {
					t.Errorf("WRONG: %s says that the recording was changed after the session ended, but it is still open", name)
				}
			}
			t.Logf("verify-bundle says %q", s.verify(files).Errors)
		})
	})
}

// edit changes one JSON file of a bundle.
func edit[T any](t *testing.T, files map[string][]byte, name string, change func(*T)) {
	t.Helper()
	var v T
	if err := json.Unmarshal(files[name], &v); err != nil {
		t.Fatal(err)
	}
	change(&v)
	raw, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	files[name] = raw
}

// dropEvents leaves out some of the signed events. The rest stay as they were.
func dropEvents(files map[string][]byte, drop func(action, line string) bool) {
	var kept []string
	for _, line := range strings.Split(strings.TrimSpace(string(files["audit-events.jsonl"])), "\n") {
		var ev struct{ Action string }
		_ = json.Unmarshal([]byte(line), &ev)
		if !drop(ev.Action, line) {
			kept = append(kept, line)
		}
	}
	files["audit-events.jsonl"] = []byte(strings.Join(kept, "\n") + "\n")
}

type object = map[string]any

// Someone without the signing key changes a real bundle, and makes the manifest fit. The check with the key must not say OK.
func TestForgedEvidenceFromAServerIsNoticed(t *testing.T) {
	s := newEvidenceServer(t, demoHost(t))
	bad := s.connect(s.ask("Just looking around"), []string{"uname -a", "cat /etc/shadow"}, nil)
	good := s.connect(s.ask("Approved change CHG-1042"), []string{"uname -a"}, nil)
	s.call("dave", http.MethodPost, "/api/v1/sessions/"+bad+"/notes", map[string]string{"note": "This looks like theft. Call the police."}, nil)
	var early []byte
	partial := s.connect(s.ask("Patch"), []string{"uname -a", "cat /etc/shadow"}, func(id string) {
		early = s.call("alice", http.MethodGet, "/api/v1/sessions/"+id+"/recording", nil, nil) // her own, while it is open
	})
	s.call("carol", http.MethodPut, "/api/v1/targets/"+s.target, map[string]any{"name": "syd-01", "protocol": "ssh", "hostname": "127.0.0.1", "port": 22, "eam_tier": 1, "max_duration_minutes": 60, "require_approval": true, "approvals_required": 2}, nil)

	for name, c := range map[string]struct {
		id     string
		change func(t *testing.T, f map[string][]byte)
	}{
		"control: nothing is changed": {bad, nil},
		"01 README.txt names another reason": {bad, func(t *testing.T, f map[string][]byte) {
			f["README.txt"] = bytes.Replace(f["README.txt"], []byte("Just looking around"), []byte("Approved change CHG-1042"), 1)
		}},
		"02 transcript.txt has another command": {bad, func(t *testing.T, f map[string][]byte) {
			f["transcript.txt"] = bytes.ReplaceAll(f["transcript.txt"], []byte("cat /etc/shadow"), []byte("cat /etc/motd"))
		}},
		"03 the approved request of another session": {bad, func(t *testing.T, f map[string][]byte) {
			other := s.bundle(good)
			var meta object
			_ = json.Unmarshal(other["session-metadata.json"], &meta)
			edit(t, f, "session-metadata.json", func(m *object) {
				grant := meta["grant"].(object)
				(*m)["grant"] = grant
				ses := (*m)["session"].(object)
				ses["grant_id"], ses["reason"] = grant["id"], grant["reason"]
			})
			dropEvents(f, func(action, _ string) bool { return strings.HasPrefix(action, "access.") })
			dropEvents(other, func(action, _ string) bool { return !strings.HasPrefix(action, "access.") })
			f["audit-events.jsonl"] = inOrder(append(f["audit-events.jsonl"], other["audit-events.jsonl"]...))
		}},
		"04 the request is gone": {bad, func(t *testing.T, f map[string][]byte) {
			edit(t, f, "session-metadata.json", func(m *object) { (*m)["grant"] = object{} })
		}},
		"05 the last command, its event, and the end are gone": {bad, func(t *testing.T, f map[string][]byte) {
			edit(t, f, "commands.json", func(c *[]object) { *c = (*c)[:1] })
			dropEvents(f, func(action, line string) bool {
				return action == "session.ended" || strings.HasPrefix(action, "session.command") && !strings.Contains(line, "uname -a")
			})
		}},
		"06 a key in capitals hides the command": {bad, func(t *testing.T, f map[string][]byte) {
			f["commands.json"] = bytes.Replace(f["commands.json"], []byte(`"command": "cat /etc/shadow",`), []byte(`"command": "cat /etc/motd", "COMMAND": "cat /etc/shadow",`), 1)
		}},
		"07 a key in capitals hides the reason": {bad, func(t *testing.T, f map[string][]byte) {
			f["session-metadata.json"] = bytes.ReplaceAll(f["session-metadata.json"], []byte(`"reason": "Just looking around"`), []byte(`"reason": "Approved change CHG-1042", "REASON": "Just looking around"`))
		}},
		"08 a key in capitals hides the reason in the events": {bad, func(t *testing.T, f map[string][]byte) {
			f["audit-events.jsonl"] = bytes.ReplaceAll(f["audit-events.jsonl"], []byte(`"Reason":"Just looking around"`), []byte(`"Reason":"Approved change CHG-1042","REASON":"Just looking around"`))
		}},
		"09 another time and address": {bad, func(t *testing.T, f map[string][]byte) {
			edit(t, f, "session-metadata.json", func(m *object) {
				ses := (*m)["session"].(object)
				ses["started_at"], ses["ended_at"], ses["client_ip"] = "2020-01-01T00:00:00Z", "2020-01-01T00:05:00Z", "203.0.113.9"
			})
		}},
		"10 another note of the approver": {bad, func(t *testing.T, f map[string][]byte) {
			edit(t, f, "session-metadata.json", func(m *object) {
				a := (*m)["grant"].(object)["approvals"].([]any)[0].(object)
				a["note"], a["approved_at"] = "Checked with the CISO", "2020-01-01T00:00:00Z"
			})
		}},
		"11 a note and its event are gone": {bad, func(t *testing.T, f map[string][]byte) {
			f["session-notes.json"] = []byte("[]")
			dropEvents(f, func(action, _ string) bool { return action == "session.note_added" })
		}},
		"12 the recording is gone": {bad, func(t *testing.T, f map[string][]byte) {
			delete(f, "recording.cast")
			delete(f, "transcript.txt")
			edit(t, f, "session-metadata.json", func(m *object) { (*m)["recording_file_included"] = false })
		}},
		"13 a file that Sliprail never made": {bad, func(t *testing.T, f map[string][]byte) {
			f["approval-by-the-ciso.txt"] = []byte("Approved. The CISO")
		}},
		"14 the recording as it was half way": {partial, func(t *testing.T, f map[string][]byte) {
			f["recording.cast"] = early
			delete(f, "transcript.txt")
			edit(t, f, "session-metadata.json", func(m *object) { (*m)["session"].(object)["recording_sha256"] = sha(early) })
			dropEvents(f, func(action, _ string) bool { return action == "session.ended" || action == "session.recording_sealed" })
		}},
	} {
		t.Run(name, func(t *testing.T) {
			s := *s
			s.T = t
			files := s.bundle(c.id)
			if c.change == nil {
				if res := s.verify(files); !res.Valid {
					t.Fatalf("INVALID: %q", res.Errors)
				}
				return
			}
			before := map[string]string{}
			for name, data := range files {
				before[name] = string(data)
			}
			c.change(t, files)
			changed := len(before) != len(files)
			for name, data := range files {
				changed = changed || before[name] != string(data)
			}
			if !changed {
				t.Fatal("INVALID: nothing was changed")
			}
			if res := s.verify(files); res.Valid {
				t.Errorf("FORGED: verify-bundle says OK, with the signing key (hmac_checked=%v)", res.HMACChecked)
			} else {
				t.Logf("noticed: %q", res.Errors)
			}
		})
	}
}

func inOrder(raw []byte) []byte {
	lines := strings.Split(strings.TrimSpace(string(raw)), "\n")
	slices.SortFunc(lines, func(a, b string) int { return seqOf(a) - seqOf(b) })
	return []byte(strings.Join(lines, "\n") + "\n")
}

func seqOf(line string) int {
	var ev struct{ Sequence int }
	_ = json.Unmarshal([]byte(line), &ev)
	return ev.Sequence
}

func sha(data []byte) string { sum := sha256.Sum256(data); return hex.EncodeToString(sum[:]) }

// Two people approved. The bundle names one of them.
func TestEvidenceNamesEveryApprover(t *testing.T) {
	s := newEvidenceServer(t, demoHost(t))
	s.call("carol", http.MethodGet, "/api/v1/targets/"+s.target, nil, nil)
	host, port := s.address()
	s.call("carol", http.MethodPut, "/api/v1/targets/"+s.target, map[string]any{"name": "syd-01", "protocol": "ssh", "hostname": host, "port": port, "eam_tier": 1, "credential_id": s.credential(), "max_duration_minutes": 60, "require_approval": true, "approvals_required": 2}, nil)
	var r struct{ Request struct{ ID string } }
	s.call("alice", http.MethodPost, "/api/v1/requests", map[string]any{"target_id": s.target, "duration_minutes": 10, "reason": "Patch"}, &r)
	for _, who := range []string{"bob", "carol"} {
		s.call(who, http.MethodPost, "/api/v1/requests/"+r.Request.ID+"/approve", map[string]string{"note": "OK"}, nil)
	}
	id := s.connect(r.Request.ID, []string{"uname -a"}, nil)
	files := s.bundle(id)
	if res := s.verify(files); !res.Valid {
		t.Fatalf("REFUSED: an honest bundle with two approvers: %q", res.Errors)
	}
	edit(t, files, "session-metadata.json", func(m *object) {
		grant := (*m)["grant"].(object)
		grant["approvals"] = grant["approvals"].([]any)[:1]
	})
	if res := s.verify(files); res.Valid {
		t.Error("FORGED: one of two approvers is gone, and verify-bundle says OK")
	}
}

func (s *evidenceServer) targetNow() (out struct {
	Target struct {
		Hostname     string
		Port         int
		CredentialID string `json:"credential_id"`
	}
}) {
	s.Helper()
	s.call("carol", http.MethodGet, "/api/v1/targets/"+s.target, nil, &out)
	return out
}
func (s *evidenceServer) address() (string, int) {
	t := s.targetNow().Target
	return t.Hostname, t.Port
}
func (s *evidenceServer) credential() string { return s.targetNow().Target.CredentialID }

// A token that may read sessions must not see why someone asked for access.
func TestTokenDoesNotSeeTheReason(t *testing.T) {
	const reason = "Secret merger with Example Pty Ltd"
	s := newEvidenceServer(t, demoHost(t))
	id := s.connect(s.ask(reason), []string{"uname -a"}, nil)
	var made object
	s.call("carol", http.MethodPost, "/api/v1/tokens", map[string]any{"name": "ci-job", "scopes": []string{"sessions:read"}, "expires_in_days": 1}, &made)
	token := ""
	for _, v := range made {
		if text, ok := v.(string); ok && len(text) > 20 {
			token = text
		}
	}
	if token == "" {
		t.Fatalf("INVALID: no token in %v", made)
	}
	get := func(path string) (int, []byte) {
		req, _ := http.NewRequest(http.MethodGet, s.url+path, nil)
		req.Header.Set("Authorization", "Bearer "+token)
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		data, _ := io.ReadAll(resp.Body)
		return resp.StatusCode, data
	}
	for _, path := range []string{"", "?q=merger", "/export", "/export?q=merger", "/" + id, "/" + id + "/commands", "/" + id + "/notes", "/" + id + "/transcript", "/" + id + "/recording", "/search-transcripts?q=uname", "/" + id + "/evidence-bundle"} {
		code, data := get("/api/v1/sessions" + path)
		if strings.HasSuffix(path, "evidence-bundle") && code == http.StatusOK {
			zr, err := zip.NewReader(bytes.NewReader(data), int64(len(data)))
			if err != nil {
				t.Fatal(err)
			}
			data = nil
			for _, f := range zr.File {
				rc, _ := f.Open()
				raw, _ := io.ReadAll(rc)
				rc.Close()
				data = append(data, raw...)
			}
		}
		if strings.Contains(string(data), "merger") {
			t.Errorf("SEEN: GET /sessions%s (%d) shows a token the reason", path, code)
		}
		if strings.Contains(path, "q=merger") && strings.Contains(string(data), id) {
			t.Errorf("FOUND: GET /sessions%s finds the session by its reason", path)
		}
		t.Logf("GET /sessions%s: %d, %d bytes", path, code, len(data))
	}
}
