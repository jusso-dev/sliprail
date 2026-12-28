package k8sproxy_test

import (
	"bytes"
	"context"
	"io"
	"net/http"
	"os"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/coder/websocket"

	"github.com/jusso-dev/sliprail/internal/auth"
	"github.com/jusso-dev/sliprail/internal/config"
	"github.com/jusso-dev/sliprail/internal/pam"
)

// serveExec plays the cluster's side of the exec protocol: a toy shell that echoes what it receives.
func serveExec(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	if q.Get("container") == "forbidden" {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusForbidden)
		_, _ = io.WriteString(w, `{"kind":"Status","status":"Failure","message":"pods \"api-0\" is forbidden: cannot create resource \"pods/exec\"","code":403}`)
		return
	}
	conn, err := websocket.Accept(w, r, &websocket.AcceptOptions{Subprotocols: []string{"v5.channel.k8s.io"}})
	if err != nil {
		return
	}
	defer conn.CloseNow()
	ctx := r.Context()
	send := func(channel byte, data string) {
		_ = conn.Write(ctx, websocket.MessageBinary, append([]byte{channel}, data...))
	}
	command := strings.Join(q["command"], " ")
	if command == "yes" {
		block := strings.Repeat("y\n", 16<<10)
		for conn.Write(ctx, websocket.MessageBinary, append([]byte{1}, block...)) == nil {
			floodSent.Add(1)
		}
		floodStopped.Store(time.Now().UnixNano())
		return
	}
	if command == "busy" { // a shell that runs a command for two seconds, and reads what was typed meanwhile after that
		send(1, "web$ ")
		typed := make(chan string, 100)
		go func() {
			defer close(typed)
			for {
				_, msg, err := conn.Read(ctx)
				if err != nil {
					return
				}
				if msg[0] == 0 {
					typed <- string(msg[1:])
				}
			}
		}()
		first := true
		for line := range typed {
			line = strings.TrimRight(line, "\r\n")
			send(1, line+"\r\n")
			busyRan.Add(1)
			if time.Sleep(300 * time.Millisecond); first {
				time.Sleep(2 * time.Second)
			}
			first = false
			send(1, "web$ ")
		}
		return
	}
	if q.Get("stdin") != "true" {
		send(1, "ran: "+command+"\n")
		send(3, `{"metadata":{},"status":"Success"}`)
		_ = conn.Close(websocket.StatusNormalClosure, "")
		return
	}
	send(1, "$ ")
	terminal, typed := q.Get("tty") != "" && q.Get("tty") != "false", ""
	for {
		_, msg, err := conn.Read(ctx)
		if err != nil {
			return
		}
		switch {
		case msg[0] == 255:
			send(1, "end of input\n")
			send(3, `{"metadata":{},"status":"Success"}`)
			_ = conn.Close(websocket.StatusNormalClosure, "")
			return
		case msg[0] == 0 && terminal && !strings.HasPrefix(string(msg[1:]), "exit"): // a terminal shows the keys, and runs the line at Enter
			for _, key := range string(msg[1:]) {
				if key != '\r' && key != '\n' {
					typed += string(key)
					send(1, string(key))
					continue
				}
				send(1, "\r\ngot "+typed+"\r\n$ ")
				typed = ""
			}
		case msg[0] == 0 && strings.Contains(string(msg[1:]), "exit"):
			send(3, `{"metadata":{},"status":"Success"}`)
			_ = conn.Close(websocket.StatusNormalClosure, "")
			return
		case msg[0] == 0:
			send(1, "got "+string(msg[1:]))
		}
	}
}

// What the toy cluster's "yes" command has sent, and when its connection was cut.
var floodSent, floodStopped atomic.Int64

// How many lines the toy cluster's "busy" shell has run.
var busyRan atomic.Int64

type execClient struct {
	*kubeClient
	conn *websocket.Conn
}

func (c *kubeClient) exec(query string) (*execClient, int, string) {
	c.Helper()
	conn, res, err := websocket.Dial(context.Background(), c.server+"/api/v1/namespaces/web/pods/api-0/exec?stdout=true&"+query, &websocket.DialOptions{
		HTTPClient: c.env.server.Client(), HTTPHeader: http.Header{"Authorization": {"Bearer " + c.token}},
		Subprotocols: []string{"v5.channel.k8s.io", "v4.channel.k8s.io"},
	})
	if err != nil {
		if res == nil {
			c.Fatalf("exec: %v", err)
		}
		body, _ := io.ReadAll(res.Body)
		return nil, res.StatusCode, string(body)
	}
	c.Cleanup(func() { _ = conn.CloseNow() })
	return &execClient{c, conn}, http.StatusSwitchingProtocols, ""
}

func (e *execClient) typeText(s string) {
	e.Helper()
	if err := e.conn.Write(context.Background(), websocket.MessageBinary, append([]byte{0}, s...)); err != nil {
		e.Fatalf("type %q: %v", s, err)
	}
}

// readUntil collects output until it contains want or the connection closes.
func (e *execClient) readUntil(want string) (out string, closed bool) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	for want == "" || !strings.Contains(out, want) {
		_, msg, err := e.conn.Read(ctx)
		if err != nil {
			return out, true
		}
		if len(msg) > 1 && (msg[0] == 1 || msg[0] == 2) {
			out += string(msg[1:])
		}
	}
	return out, false
}

// execSession waits for the recorded session that an exec created, other than the kubeconfig's own.
func (c *kubeClient) execSession(status pam.SessionStatus) pam.PAMSession {
	c.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for {
		sessions, err := c.pam.ListSessions(context.Background(), nil, "")
		if err != nil {
			c.Fatalf("list sessions: %v", err)
		}
		for _, s := range sessions {
			// The kill switch marks a session as killed just before its recording is sealed.
			sealed := status == pam.SessionActive || s.RecordingSHA256 != ""
			if s.ID != c.config.SessionID && s.Status == status && sealed {
				return s
			}
		}
		if time.Now().After(deadline) {
			c.Fatalf("no %s exec session, got %+v", status, sessions)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// recordingOf returns the text of a recording, which is encrypted on the disk.
func (e *env) recordingOf(s pam.PAMSession) string {
	e.Helper()
	if !s.HasRecording || s.RecordingSHA256 == "" {
		e.Fatalf("exec left no sealed recording: %+v", s)
	}
	if raw, err := os.ReadFile(s.RecordingPath); err != nil || !bytes.HasPrefix(raw, []byte("sliprail recording")) || bytes.Contains(raw, []byte(`"version"`)) {
		e.Fatalf("the recording is not encrypted: %v\n%.80q", err, raw)
	}
	recording, err := e.pam.OpenRecording(s)
	if err != nil {
		e.Fatalf("open recording: %v", err)
	}
	defer recording.Close()
	text, err := io.ReadAll(recording)
	if err != nil {
		e.Fatalf("read recording: %v", err)
	}
	return string(text)
}

func TestExecIsRecordedAsItsOwnSession(t *testing.T) {
	c := newEnv(t, nil, nil).connect()
	shell, _, _ := c.exec("command=sh&stdin=true&tty=true")
	shell.readUntil("$ ")
	shell.typeText("uptime\r")
	shell.readUntil("got uptime")
	if n, err := c.pam.ListSessions(context.Background(), nil, string(pam.SessionActive)); err != nil || len(n) != 2 {
		t.Fatalf("the shell should show as live beside the kubeconfig session, got %d (err=%v)", len(n), err)
	}
	shell.typeText("exit\r")
	shell.readUntil("")

	got := c.cluster.last(t)
	if got.Header.Get("Impersonate-User") != "op@acme.au" || got.Header.Get("Impersonate-Group") != "platform-operators" {
		t.Fatalf("exec reached the cluster with the wrong identity: %v", got.Header)
	}
	ses := c.execSession(pam.SessionEnded)
	if rec := c.recordingOf(ses); !strings.Contains(rec, "got uptime") {
		t.Fatalf("the recording is missing output:\n%s", rec)
	}
	cmds, err := c.pam.ListSessionCommands(context.Background(), ses.ID)
	if err != nil || len(cmds) != 3 || !strings.Contains(cmds[0].Command, "exec pods/api-0 -n web -- sh") || cmds[1].Command != "uptime" {
		t.Fatalf("unexpected command log: %+v (err=%v)", cmds, err)
	}
}

func TestExecWithoutATerminalRecordsItsInput(t *testing.T) {
	c := newEnv(t, nil, nil).connect()
	pipe, _, _ := c.exec("command=sh&stdin=true")
	pipe.typeText("echo from-a-script\n")
	pipe.readUntil("got echo")
	pipe.typeText("exit\n")
	pipe.readUntil("")
	ses := c.execSession(pam.SessionEnded)
	if rec := c.recordingOf(ses); !strings.Contains(rec, `"i","echo from-a-script\n"`) || !strings.Contains(rec, `got echo from-a-script\r\n`) {
		t.Fatalf("piped input or output is missing:\n%s", rec)
	}
	if cmds, _ := c.pam.ListSessionCommands(context.Background(), ses.ID); len(cmds) != 3 || cmds[1].Command != "echo from-a-script" {
		t.Fatalf("commands piped to a shell must be logged, got %+v", cmds)
	}
}

// Commands piped to a shell run line by line, so nothing may arrive before its whole line has been checked.
func TestPipedCommandsAreCheckedBeforeTheyArrive(t *testing.T) {
	const drop = "psql -c 'DROP DATABASE prod'"
	for name, tc := range map[string]struct {
		query string
		send  []string // "EOF" ends the input
	}{
		"no final line break":           {"command=sh", []string{"echo start\n", drop, "EOF"}},
		"line break sent later":         {"command=sh", []string{drop, "\n"}},
		"one letter at a time":          {"command=sh", append(strings.Split(drop, ""), "\n")},
		"continued with a backslash":    {"command=sh", []string{"psql -c 'DROP \\\n", "DATABASE prod'\n"}},
		"tabs between words":            {"command=sh", []string{"psql -c 'DROP\tDATABASE prod'\n"}},
		"control keys are only text":    {"command=sh", []string{drop + " #\x15\n"}},
		"with a hidden NUL":             {"command=sh", []string{"psql -c 'DR\x00OP DATABASE prod'\n"}},
		"NUL sent to a program":         {"command=/tmp/renamed", []string{"psql -c 'DR\x00OP DATABASE prod'\n"}},
		"after a very long start":       {"command=sh", []string{strings.Repeat(" ", 9000) + drop + "\n"}},
		"shell behind another program":  {"command=env&command=sh", []string{drop, "EOF"}},
		"program that is not a shell":   {"command=/tmp/renamed", []string{drop, "EOF"}},
		"terminal asked for with a one": {"command=env&command=bash&tty=1", []string{drop + "\r"}},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			c := newEnv(t, nil, nil).connect()
			if _, err := c.pam.CreateCommandPolicy(context.Background(), &auth.User{ID: c.admin.ID, Email: c.admin.Email, Role: auth.RoleAdmin}, "", pam.CreateCommandPolicyInput{
				Name: "no-drop", Pattern: `(?i)drop\s+database`, Action: "kill", Reason: "Dropping databases is not allowed",
			}); err != nil {
				t.Fatal(err)
			}
			pipe, status, body := c.exec("stdin=true&" + tc.query)
			if status != http.StatusSwitchingProtocols {
				t.Fatalf("exec: %d %s", status, body)
			}
			for _, part := range tc.send {
				msg := append([]byte{0}, part...)
				if part == "EOF" {
					msg = []byte{255, 0}
				}
				if pipe.conn.Write(context.Background(), websocket.MessageBinary, msg) != nil {
					break
				}
			}
			out, _ := pipe.readUntil("")
			if arrived := strings.ReplaceAll(out, "\ngot ", ""); strings.Contains(arrived, "got psql") && strings.Contains(arrived, "DATABASE") && !strings.Contains(arrived, "Dropping") {
				t.Fatalf("the command reached the cluster: %q", out)
			}
			ses := c.execSession(pam.SessionKilled)
			if ses.TerminatedBy != "system:policy" || !strings.Contains(out, "Dropping databases is not allowed") {
				t.Fatalf("expected the rule to end the session and say why, got %+v, %q", ses, out)
			}
		})
	}
}

func TestHalfOfABlockedCommandIsNotSent(t *testing.T) {
	c := newEnv(t, nil, nil).connect()
	if _, err := c.pam.CreateCommandPolicy(context.Background(), &auth.User{ID: c.admin.ID, Email: c.admin.Email, Role: auth.RoleAdmin}, "", pam.CreateCommandPolicyInput{
		Name: "no-prod", Pattern: `rm.*/srv/prod`, Action: "kill", Reason: "Production files stay",
	}); err != nil {
		t.Fatal(err)
	}
	pipe, _, _ := c.exec("stdin=true&command=sh")
	pipe.typeText("echo ok\nrm -rf /srv/data \\\n")
	pipe.readUntil("echo ok")
	pipe.typeText("/srv/prod\n")
	if out, _ := pipe.readUntil(""); strings.Contains(out, "/srv/data") || !strings.Contains(out, "Production files stay") {
		t.Fatalf("the first half was sent: %q", out)
	}
	pipe, _, _ = c.exec("stdin=true&command=sh")
	pipe.typeText("rm -rf /srv/data \\\n/srv/old\n")
	if out, _ := pipe.readUntil("/srv/old"); !strings.Contains(out, "got rm -rf /srv/data \\\n/srv/old") {
		t.Fatalf("an allowed command should arrive whole: %q", out)
	}
}

func TestFilesSentToAProgramAreNotLoggedAsCommands(t *testing.T) {
	c := newEnv(t, nil, nil).connect()
	pipe, _, _ := c.exec("stdin=true&command=sh&command=-c&command=cat+%3E+/srv/notes.txt")
	pipe.typeText("first line\nsecond line without an end")
	pipe.readUntil("without an end")
	_ = pipe.conn.Write(context.Background(), websocket.MessageBinary, []byte{255, 0})
	if out, _ := pipe.readUntil(""); !strings.Contains(out, "end of input") {
		t.Fatalf("the end of the input did not arrive: %q", out)
	}
	ses := c.execSession(pam.SessionEnded)
	if cmds, _ := c.pam.ListSessionCommands(context.Background(), ses.ID); len(cmds) != 1 || !strings.Contains(cmds[0].Command, "cat > /srv/notes.txt") {
		t.Fatalf("expected only the command itself to be logged, got %+v", cmds)
	}
}

func TestReviewersSeeControlCharactersSpelledOut(t *testing.T) {
	c := newEnv(t, nil, nil).connect()
	run, _, _ := c.exec("container=web&command=id&command=%1b%5b2K%0a")
	run.readUntil("")
	if cmds, _ := c.pam.ListSessionCommands(context.Background(), c.execSession(pam.SessionEnded).ID); len(cmds) != 1 || !strings.HasSuffix(cmds[0].Command, `-c web -- id ^[[2K\n`) {
		t.Fatalf("got %+v", cmds)
	}
}

func TestCommandRulesApplyToExec(t *testing.T) {
	c := newEnv(t, nil, nil).connect()
	if _, err := c.pam.CreateCommandPolicy(context.Background(), &auth.User{ID: c.admin.ID, Email: c.admin.Email, Role: auth.RoleAdmin}, "", pam.CreateCommandPolicyInput{
		Name: "no-drop", Pattern: `(?i)drop\s+database`, Action: "kill", Reason: "Dropping databases is not allowed",
	}); err != nil {
		t.Fatalf("create rule: %v", err)
	}
	before := c.cluster.count()
	if _, status, body := c.exec("command=psql&command=-c&command=DROP+DATABASE+prod"); status != http.StatusForbidden || !strings.Contains(body, "not allowed") || c.cluster.count() != before {
		t.Fatalf("a blocked command was run (%d): %s", status, body)
	}
	shell, _, _ := c.exec("command=sh&stdin=true&tty=true")
	shell.typeText("psql -c 'drop database prod'\r")
	out, closed := shell.readUntil("")
	if !closed || strings.Contains(out, "got psql") || !strings.Contains(out, "not allowed") {
		t.Fatalf("a blocked command typed in a shell must not run, and must say why: closed=%v out=%q", closed, out)
	}
	c.recordingOf(c.execSession(pam.SessionKilled))
}

func TestKillingAnExecLeavesTheKubeconfigWorking(t *testing.T) {
	c := newEnv(t, nil, nil).connect()
	shell, _, _ := c.exec("command=sh&stdin=true&tty=true")
	shell.readUntil("$ ")
	live := c.execSession(pam.SessionActive)
	if live.RecordingPath == "" {
		t.Fatalf("a crash now would leave this recording unsealed and lost: %+v", live)
	}
	screen, _, ok := c.live.GetObservable(live.ID)
	if !ok {
		t.Fatalf("the shell cannot be watched live")
	}
	if backlog, _, stop, _ := screen.Subscribe(); !strings.Contains(string(backlog), "$ ") {
		t.Fatalf("a watcher should see what is already on screen, got %q", backlog)
	} else {
		stop()
	}
	if _, err := c.pam.KillSession(context.Background(), c.admin, "127.0.0.1", live.ID, "Unexpected shell"); err != nil {
		t.Fatalf("kill: %v", err)
	}
	if out, closed := shell.readUntil(""); !closed || !strings.Contains(out, "Unexpected shell") {
		t.Fatalf("the operator should be told and disconnected: closed=%v out=%q", closed, out)
	}
	if rec := c.recordingOf(c.execSession(pam.SessionKilled)); !strings.Contains(rec, "Unexpected shell") {
		t.Fatalf("the recording should show why it ended:\n%s", rec)
	}
	if status, _ := c.do("GET", "/api/v1/namespaces/web/pods", nil); status != http.StatusOK {
		t.Fatalf("killing one shell must not end the whole grant (%d)", status)
	}
}

// An operator's computer can stop reading, by accident or on purpose. The cluster must still be cut off at once.
func TestKillingAnExecDoesNotWaitForTheClient(t *testing.T) {
	c := newEnv(t, nil, nil).connect()
	if _, status, body := c.exec("command=yes"); status != http.StatusSwitchingProtocols {
		t.Fatalf("exec: %d %s", status, body)
	}
	for last, still := int64(-1), 0; still < 15; time.Sleep(20 * time.Millisecond) {
		if now := floodSent.Load(); now != last || now == 0 {
			last, still = now, 0
		} else {
			still++
		}
	}
	started := time.Now()
	if _, err := c.pam.KillSession(context.Background(), c.admin, "127.0.0.1", c.execSession(pam.SessionActive).ID, "Stop now"); err != nil {
		t.Fatal(err)
	}
	c.execSession(pam.SessionKilled)
	if cut := time.Unix(0, floodStopped.Load()).Sub(started); floodStopped.Load() == 0 || cut > time.Second {
		t.Fatalf("the cluster connection stayed open for %v", cut)
	}
}

func TestRevokingTheGrantEndsExec(t *testing.T) {
	c := newEnv(t, nil, nil).connect()
	shell, _, _ := c.exec("command=sh&stdin=true&tty=true")
	shell.readUntil("$ ")
	if _, killed, err := c.pam.RevokeGrant(context.Background(), c.admin, "127.0.0.1", c.grant.ID, "Change cancelled"); err != nil || killed != 2 {
		t.Fatalf("revoke should end the kubeconfig and the shell: killed=%d err=%v", killed, err)
	}
	if _, closed := shell.readUntil(""); !closed {
		t.Fatalf("the shell survived revocation")
	}
}

func TestExecRefusals(t *testing.T) {
	c := newEnv(t, nil, nil).connect()
	if _, status, body := c.exec("command=id&container=forbidden"); status != http.StatusForbidden || !strings.Contains(body, "cannot create resource") {
		t.Fatalf("the cluster's own reason should reach the operator, got %d: %s", status, body)
	}
	// kubectl now retries with the older protocol. It must not replace the real reason.
	if status, body := c.do("POST", "/api/v1/namespaces/web/pods/api-0/exec?command=id", map[string]string{"Connection": "Upgrade", "Upgrade": "SPDY/3.1"}); status != http.StatusForbidden || !strings.Contains(body, "cannot create resource") {
		t.Fatalf("the retry hid the real reason (%d): %s", status, body)
	}

	old := newEnv(t, nil, nil).connect()
	before := old.cluster.count()
	if status, body := old.do("POST", "/api/v1/namespaces/web/pods/api-0/exec?command=id", map[string]string{"Connection": "Upgrade", "Upgrade": "SPDY/3.1"}); status != http.StatusForbidden || !strings.Contains(body, "1.31") || old.cluster.count() != before {
		t.Fatalf("an unrecordable exec was allowed (%d): %s", status, body)
	}
	if status, body := old.do("POST", "/api/v1/namespaces/web/pods/api-0/exec?command=id", nil); status != http.StatusForbidden || !strings.Contains(body, "proxy in front of Sliprail") {
		t.Fatalf("the message does not say that a proxy took out the upgrade (%d): %s", status, body)
	}
}

func TestExecStopsWhenTheRecordingIsFull(t *testing.T) {
	c := newEnv(t, nil, func(cfg *config.Config, _ *pam.TargetInput) { cfg.MaxRecordingBytes = 600 }).connect()
	shell, _, _ := c.exec("command=sh&stdin=true&tty=true")
	shell.typeText(strings.Repeat("x", 900))
	if out, closed := shell.readUntil(""); !closed || strings.Contains(out, "got xxx") {
		t.Fatalf("output that could not be recorded reached the operator (closed=%v, %d bytes)", closed, len(out))
	}
	c.execSession(pam.SessionKilled)
}

func TestIdleTerminalEnds(t *testing.T) {
	c := newEnv(t, nil, func(cfg *config.Config, _ *pam.TargetInput) { cfg.SSHIdleTimeout = 400 * time.Millisecond }).connect()
	shell, _, _ := c.exec("command=sh&stdin=true&tty=true")
	if _, closed := shell.readUntil(""); !closed {
		t.Fatalf("an unattended shell stayed open")
	}
	if ses := c.execSession(pam.SessionEnded); !strings.HasPrefix(ses.TerminatedBy, "system:") {
		t.Fatalf("expected an idle end, got %+v", ses)
	}
}
