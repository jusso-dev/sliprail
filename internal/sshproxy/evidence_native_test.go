package sshproxy_test

import (
	"context"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/jusso-dev/sliprail/internal/auth"
	"github.com/jusso-dev/sliprail/internal/store"
)

// The bundles of native SSH sessions are honest. SLIPRAIL_TEST_BINARY is the program that checks them.
func TestEvidenceOfNativeSSH(t *testing.T) {
	program := os.Getenv("SLIPRAIL_TEST_BINARY")
	if program == "" {
		t.Skip("needs SLIPRAIL_TEST_BINARY, the path of the sliprail program")
	}
	for name, refuses := range map[string]bool{"a shell": false, "the host does not start a shell": true} {
		t.Run(name, func(t *testing.T) {
			host, port := startHost(t, func(ch ssh.Channel, req *ssh.Request) {
				_ = req.Reply(!refuses, nil)
				if refuses {
					return
				}
				_, _ = io.WriteString(ch, "host$ ")
				buf := make([]byte, 64)
				for {
					n, err := ch.Read(buf)
					if err != nil {
						return
					}
					_, _ = io.WriteString(ch, strings.ReplaceAll(string(buf[:n]), "\r", "\r\nhost$ "))
				}
			})
			n := newNativeSSH(t, host, port, nil)
			client := n.dial()
			s, err := client.NewSession()
			if err != nil {
				t.Fatal(err)
			}
			if refuses {
				_ = s.RequestPty("xterm", 24, 80, nil)
				_ = s.Shell()
				time.Sleep(500 * time.Millisecond)
			} else {
				in, _ := s.StdinPipe()
				_ = s.RequestPty("xterm", 24, 80, nil)
				if err := s.Shell(); err != nil {
					t.Fatal(err)
				}
				time.Sleep(300 * time.Millisecond)
				_, _ = io.WriteString(in, "uptime\r")
				time.Sleep(300 * time.Millisecond)
			}
			_ = client.Close()
			time.Sleep(700 * time.Millisecond)
			all, err := n.pam.ListSessions(context.Background(), nil, "")
			if err != nil || len(all) != 1 {
				t.Fatalf("INVALID: %d sessions, %v", len(all), err)
			}
			st, err := store.Open(n.cfg.DBPath)
			if err != nil {
				t.Fatal(err)
			}
			defer st.Close()
			_, token, _, err := auth.NewService(st, n.cfg, n.audit).UpsertOIDCUser(context.Background(), auth.OIDCIdentity{Subject: "aud", Email: "aud@acme.au", DisplayName: "aud", Role: auth.RoleAuditor}, "127.0.0.1", "test")
			if err != nil {
				t.Fatal(err)
			}
			req, _ := http.NewRequest(http.MethodGet, n.api+"/api/v1/sessions/"+all[0].ID+"/evidence-bundle", nil)
			req.AddCookie(&http.Cookie{Name: auth.SessionCookieName, Value: token})
			res, err := http.DefaultClient.Do(req)
			if err != nil {
				t.Fatal(err)
			}
			raw, _ := io.ReadAll(res.Body)
			res.Body.Close()
			path := filepath.Join(t.TempDir(), "bundle.zip")
			if err := os.WriteFile(path, raw, 0o600); err != nil || res.StatusCode != http.StatusOK {
				t.Fatal(res.StatusCode, err)
			}
			t.Logf("the session is %s", all[0].Status)
			if out, err := exec.Command(program, "verify-bundle", "--file", path).CombinedOutput(); err != nil {
				t.Errorf("REFUSED: an honest bundle: %s", out)
			}
		})
	}
}
