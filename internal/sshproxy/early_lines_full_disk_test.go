package sshproxy_test

import (
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/jusso-dev/sliprail/internal/config"
	"github.com/jusso-dev/sliprail/internal/pam"
	"github.com/jusso-dev/sliprail/internal/store"
)

// Lines that are typed while a command runs get their Enter at once, and are logged later. If the database is full by then, the session must
// end at the first one that cannot be logged, also if nobody types any more. The recording is on another disk here, so it cannot end it.
func TestEarlyLinesOnAFullDisk(t *testing.T) {
	dir, err := os.MkdirTemp("/tmp", "slp")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(dir)
	host, port := startShellHost(t, "bash", "--noprofile", "--norc", "-i")
	n := newNativeSSH(t, host, port, func(cfg *config.Config, _ *pam.TargetInput) { cfg.SSHIdleTimeout = 20 * time.Second })
	other, err := store.OpenAsItIs(n.cfg.DBPath)
	if err != nil {
		t.Fatal(err)
	}
	defer other.Close()
	session, err := n.dial().NewSession()
	if err != nil {
		t.Fatal(err)
	}
	script := []string{"sleep 4\n"}
	for _, name := range strings.Fields("a b c d e f g h") {
		script = append(script, "touch "+filepath.Join(dir, name)+"; sleep 0.7\n")
	}
	shown := &lockedBuffer{}
	stays, quit := io.Pipe() // the person typed ahead, and now only watches
	defer quit.Close()
	session.Stdin, session.Stdout, session.Stderr = io.MultiReader(&slowParts{script, 150 * time.Millisecond}, stays), shown, shown
	if err := session.Shell(); err != nil {
		t.Fatal(err)
	}
	time.Sleep(3 * time.Second)
	if _, err := other.DB().Exec(`CREATE TRIGGER full BEFORE INSERT ON session_commands BEGIN SELECT RAISE(ABORT, 'database or disk is full'); END`); err != nil {
		t.Fatal(err)
	}
	_ = session.Wait()
	time.Sleep(500 * time.Millisecond)
	ran, _ := os.ReadDir(dir)
	all, _ := n.pam.ListSessions(t.Context(), nil, "")
	t.Logf("%d of 8 ran, the log has %q, session: %s, %s, %d commands\n%q", len(ran), n.commandsOf(all[0]), all[0].Status, all[0].TerminationReason, all[0].CommandCount, shown.String())
	if all[0].Status != pam.SessionKilled || all[0].CommandCount <= len(n.commandsOf(all[0])) {
		t.Errorf("the session has the status %s, and does not say that commands are missing", all[0].Status)
	}
	if len(ran) > 3 { // the first one is only logged once its prompt is there
		t.Errorf("%d commands ran after the first that could not be logged", len(ran))
	}
}
