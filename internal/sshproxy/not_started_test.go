package sshproxy_test

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"

	"github.com/jusso-dev/sliprail/internal/audit"
	"github.com/jusso-dev/sliprail/internal/config"
	"github.com/jusso-dev/sliprail/internal/pam"
)

// If a session does not start, the person reads what to do, and the audit log has the details that only an administrator needs.
func TestSessionThatDoesNotStartIsExplainedAndLogged(t *testing.T) {
	refuse := func(ch ssh.Channel, req *ssh.Request) { _ = req.Reply(false, nil); _ = ch.Close() }
	for name, c := range map[string]struct {
		host          func(ssh.Channel, *ssh.Request)
		fileAsFolder  bool // a file is where the recordings should go
		says, details string
		severity      string
	}{
		"no shell":     {host: refuse, says: "did not start a shell for this account", details: "stage:remote_shell", severity: "medium"},
		"no recording": {host: refuse, fileAsFolder: true, says: "could not be recorded, so it was not started", details: "stage:recording", severity: "high"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			host, port := startHost(t, c.host)
			var recordings string
			n := newNativeSSH(t, host, port, func(cfg *config.Config, _ *pam.TargetInput) {
				if c.fileAsFolder {
					cfg.RecordingsDir = filepath.Join(t.TempDir(), "recordings")
					if err := os.WriteFile(cfg.RecordingsDir, nil, 0o600); err != nil {
						t.Fatal(err)
					}
				}
				recordings = cfg.RecordingsDir
			})
			out, _ := n.pipeInto("")
			if !strings.Contains(out, c.says) || strings.Contains(out, recordings) {
				t.Errorf("the person reads %q", out)
			}
			events, err := n.audit.Query(t.Context(), audit.QueryFilter{Action: "session.failed", Limit: 5}, true)
			if err != nil || len(events) != 1 || events[0].Severity != c.severity || !strings.Contains(fmt.Sprint(events[0].Details), c.details) || events[0].TargetName == "" || events[0].ActorEmail == "" {
				t.Errorf("the audit log has %+v, %v", events, err)
			}
		})
	}
}
