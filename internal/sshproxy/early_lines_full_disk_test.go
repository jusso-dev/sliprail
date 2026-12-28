package sshproxy_test

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/coder/websocket"

	"github.com/jusso-dev/sliprail/internal/config"
	"github.com/jusso-dev/sliprail/internal/pam"
	"github.com/jusso-dev/sliprail/internal/store"
)

// Lines that are typed while a command runs get their Enter at once, and are logged later. If the database is full by then, the session must
// end at the first one that cannot be logged, also if nobody types any more. The recording is on another disk here, so it cannot end it.
func TestEarlyLinesOnAFullDisk(t *testing.T) {
	for name, start := range map[string]func(t *testing.T, n *nativeSSH, script []string) (wait func() string){
		"SSH client": typeAheadInAnSSHClient, "browser": typeAheadInTheBrowser,
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			earlyLinesOnAFullDisk(t, start)
		})
	}
}

// typeAheadInAnSSHClient types some lines, and then only watches.
func typeAheadInAnSSHClient(t *testing.T, n *nativeSSH, script []string) func() string {
	session, err := n.dial().NewSession()
	if err != nil {
		t.Fatal(err)
	}
	shown := &lockedBuffer{}
	stays, quit := io.Pipe()
	t.Cleanup(func() { _ = quit.Close() })
	session.Stdin, session.Stdout, session.Stderr = io.MultiReader(&slowParts{script, 150 * time.Millisecond}, stays), shown, shown
	if err := session.Shell(); err != nil {
		t.Fatal(err)
	}
	return func() string { _ = session.Wait(); return shown.String() }
}

func typeAheadInTheBrowser(t *testing.T, n *nativeSSH, script []string) func() string {
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	t.Cleanup(cancel)
	conn, _, err := websocket.Dial(ctx, "ws"+strings.TrimPrefix(n.api, "http")+"/api/v1/sessions/connect/ssh?cols=120&rows=34&grant_id="+n.grant.ID,
		&websocket.DialOptions{HTTPHeader: http.Header{"Cookie": {n.cookie.String()}}})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.CloseNow() })
	conn.SetReadLimit(1 << 20)
	shown, done := &lockedBuffer{}, make(chan struct{})
	go func() {
		defer close(done)
		for {
			_, data, err := conn.Read(ctx)
			if err != nil {
				return
			}
			_, _ = shown.Write(append(data, '\n'))
		}
	}()
	time.Sleep(700 * time.Millisecond)
	for _, line := range script {
		msg, _ := json.Marshal(map[string]string{"type": "input", "data": strings.ReplaceAll(line, "\n", "\r")})
		if err := conn.Write(ctx, websocket.MessageText, msg); err != nil {
			t.Fatal(err)
		}
		time.Sleep(150 * time.Millisecond)
	}
	return func() string { <-done; return shown.String() }
}

func earlyLinesOnAFullDisk(t *testing.T, start func(t *testing.T, n *nativeSSH, script []string) (wait func() string)) {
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
	script := []string{"sleep 4\n"}
	for _, name := range strings.Fields("a b c d e f g h") {
		script = append(script, "touch "+filepath.Join(dir, name)+"; sleep 0.7\n")
	}
	wait := start(t, n, script)
	time.Sleep(3 * time.Second)
	if _, err := other.DB().Exec(`CREATE TRIGGER full BEFORE INSERT ON session_commands BEGIN SELECT RAISE(ABORT, 'database or disk is full'); END`); err != nil {
		t.Fatal(err)
	}
	shown := wait()
	time.Sleep(500 * time.Millisecond)
	ran, _ := os.ReadDir(dir)
	all, _ := n.pam.ListSessions(t.Context(), nil, "")
	t.Logf("%d of 8 ran, the log has %q, session: %s, %s, %d commands\n%q", len(ran), n.commandsOf(all[0]), all[0].Status, all[0].TerminationReason, all[0].CommandCount, shown)
	logged := len(n.commandsOf(all[0]))
	if missing := len(ran) - (logged - 1); all[0].Status != pam.SessionKilled || missing > 0 && all[0].CommandCount <= logged { // the first is "sleep 4"
		t.Errorf("the session has the status %s, and does not say that commands are missing", all[0].Status)
	}
	if len(ran) > 3 { // the first one is only logged once its prompt is there
		t.Errorf("%d commands ran after the first that could not be logged", len(ran))
	}
}
