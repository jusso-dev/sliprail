package sshproxy_test

import (
	"strings"
	"testing"

	"github.com/jusso-dev/sliprail/internal/config"
	"github.com/jusso-dev/sliprail/internal/pam"
	"golang.org/x/crypto/ssh"
)

// Someone who connects while all sessions are in use reads why, in their own SSH client.
func TestTheLimitOfSessionsIsExplained(t *testing.T) {
	for name, c := range map[string]struct {
		all, person int
		want        string
	}{
		"for everyone":   {1, 5, "All 1 sessions that this server allows are in use. Try again when one has ended."},
		"for one person": {50, 1, "You have 1 open sessions, and the limit is 1. End one before you open another."},
	} {
		t.Run(name, func(t *testing.T) {
			host, port := startShellHost(t, plainBash...)
			n := newNativeSSH(t, host, port, func(cfg *config.Config, _ *pam.TargetInput) {
				cfg.MaxConcurrentSessions, cfg.MaxUserSessions = c.all, c.person
			})
			first, err := n.dial().NewSession()
			if err != nil {
				t.Fatal(err)
			}
			if err := first.RequestPty("xterm", 24, 80, ssh.TerminalModes{}); err != nil {
				t.Fatal(err)
			}
			if err := first.Shell(); err != nil {
				t.Fatal(err)
			}
			n.liveSession()
			out, code := n.pipeInto("true\n")
			if !strings.Contains(out, c.want) || code == 0 {
				t.Errorf("exit code %d, got:\n%s", code, out)
			}
		})
	}
}
