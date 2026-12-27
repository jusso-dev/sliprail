package sshproxy_test

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/jusso-dev/sliprail/internal/config"
	"github.com/jusso-dev/sliprail/internal/pam"
)

// The last line of a script has no line break, and the prompt is not always the same, as on most servers.
func TestLastLineWithoutALineBreak(t *testing.T) {
	for name, c := range map[string]struct{ prompt, script string }{
		"control: the prompt stays the same": {`host$ `, "cd /usr\necho number-$((40+2))"},
		"the folder is in the prompt":        {`sam@web1:\w$ `, "cd /usr\necho number-$((40+2))"},
		"the number is in the prompt":        {`\!:sam@web1$ `, "true\necho number-$((40+2))"},
		"after a slow command":               {`sam@web1:\w$ `, "cd /usr; sleep 1.5\necho number-$((40+2))"},
		"only one line":                      {`sam@web1:\w$ `, "echo number-$((40+2))"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			rc := filepath.Join(t.TempDir(), "rc")
			if err := os.WriteFile(rc, []byte("PS1='"+c.prompt+"'\n"), 0o600); err != nil {
				t.Fatal(err)
			}
			host, port := startShellHost(t, "bash", "--noprofile", "--rcfile", rc, "-i")
			n := newNativeSSH(t, host, port, func(cfg *config.Config, _ *pam.TargetInput) { cfg.SSHIdleTimeout = 12 * time.Second })
			start := time.Now()
			out, code := n.pipeInto(c.script)
			ses := n.sealedSession()
			if !strings.Contains(out, "number-42") || ses.Status != pam.SessionEnded {
				t.Errorf("the last line did not run: %s after %v, exit code %d, logged %q\n%q", ses.Status, time.Since(start).Round(time.Second), code, n.commandsOf(ses), out)
			}
		})
	}
}
