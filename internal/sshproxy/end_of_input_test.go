package sshproxy_test

import (
	"context"
	"errors"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/jusso-dev/sliprail/internal/config"
	"github.com/jusso-dev/sliprail/internal/pam"
)

// startShellHost is an SSH server that gives everyone a real shell in a terminal.
func startShellHost(t *testing.T, shell ...string) (host string, port int) {
	t.Helper()
	python, err := exec.LookPath("python3")
	if err != nil {
		t.Skip("needs python3 for a pseudo-terminal")
	}
	if _, err := exec.LookPath(shell[0]); err != nil {
		t.Skipf("needs %s", shell[0])
	}
	return startHost(t, func(ch ssh.Channel, req *ssh.Request) {
		_ = req.Reply(true, nil)
		cmd := exec.Command(python, append([]string{"-c", "import os,pty,sys; sys.exit(os.waitstatus_to_exitcode(pty.spawn(sys.argv[1:])))"}, shell...)...)
		cmd.Env, cmd.Dir = []string{"PATH=/usr/bin:/bin", "TERM=xterm-256color", "PS1=host$ ", "BASH_SILENCE_DEPRECATION_WARNING=1"}, t.TempDir()
		cmd.Stdout, cmd.Stderr = ch, ch
		in, err := cmd.StdinPipe()
		if err == nil {
			err = cmd.Start()
		}
		if err != nil {
			t.Error(err)
			return
		}
		go func() { _, _ = io.Copy(in, ch); _ = in.Close() }()
		t.Cleanup(func() { _ = cmd.Process.Kill() })
		_ = cmd.Wait()
		_, _ = ch.SendRequest("exit-status", false, ssh.Marshal(struct{ Status uint32 }{uint32(cmd.ProcessState.ExitCode())}))
		_ = ch.Close()
	})
}

// pipeInto runs ssh host < script with the real client.
func (n *nativeSSH) pipeInto(script string) (out string, code int) {
	n.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, "ssh", "-F", "/dev/null", "-o", "StrictHostKeyChecking=no", "-o", "UserKnownHostsFile=/dev/null", "-p", strconv.Itoa(n.addr.Port), n.ticket().Token+"@127.0.0.1")
	cmd.Stdin = strings.NewReader(script)
	raw, err := cmd.CombinedOutput()
	var exit *exec.ExitError
	if ctx.Err() != nil || err != nil && !errors.As(err, &exit) {
		n.Fatalf("ssh did not finish (%v): %s", err, raw)
	}
	return string(raw), cmd.ProcessState.ExitCode()
}

func (n *nativeSSH) commandsOf(ses pam.PAMSession) (commands []string) {
	n.Helper()
	logged, err := n.pam.ListSessionCommands(context.Background(), ses.ID)
	if err != nil {
		n.Fatal(err)
	}
	for _, c := range logged {
		commands = append(commands, c.Command)
	}
	return commands
}

// Someone pipes a script into ssh. All of it runs, as without Sliprail, and its output is in the recording.
func TestScriptThatIsPipedIntoSSHRunsToItsEnd(t *testing.T) {
	bash, zsh, sh := []string{"bash", "--noprofile", "--norc", "-i"}, []string{"zsh", "-f", "-i"}, []string{"dash", "-i"}
	for name, c := range map[string]struct {
		shell    []string
		script   string
		commands []string
		code     int
	}{
		"bash":                      {bash, "sleep 1.5\necho number-$((40+2))\n", []string{"sleep 1.5", "echo number-$((40+2))"}, 0},
		"zsh":                       {zsh, "sleep 1.5\necho number-$((40+2))\n", []string{"sleep 1.5", "echo number-$((40+2))"}, 0},
		"a shell without an editor": {sh, "sleep 1.5\necho number-$((40+2))\n", []string{"sleep 1.5", "echo number-$((40+2))"}, 0},
		"no line break at the end":  {bash, "sleep 0.1\necho number-$((40+2))", []string{"sleep 0.1", "echo number-$((40+2))"}, 0},
		"its own exit code":         {bash, "echo number-$((40+2))\nexit 7\n", []string{"echo number-$((40+2))", "exit 7"}, 7},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			host, port := startShellHost(t, c.shell...)
			n := newNativeSSH(t, host, port, nil)
			out, code := n.pipeInto(c.script)
			ses := n.sealedSession()
			recording, verified, err := readBack(n.pam, ses.ID)
			if !strings.Contains(out, "number-42") || code != c.code {
				t.Errorf("exit code %d:\n%s", code, out)
			}
			if err != nil || !verified || !strings.Contains(recording, "number-42") {
				t.Errorf("the recording: verified %v, %v\n%s", verified, err, recording)
			}
			got := n.commandsOf(ses)
			for i := range got { // a line that comes before the first prompt can be the answer to a question
				if i < len(c.commands) && strings.HasPrefix(got[i], "[REDACTED") {
					got[i] = c.commands[i]
				}
			}
			if !slices.Equal(got, c.commands) || ses.Status != pam.SessionEnded {
				t.Errorf("status %s, logged %q, want %q", ses.Status, got, c.commands)
			}
		})
	}
}

// The connection breaks in the middle of a line. That line must not run, and the session must end at once.
func TestLineThatALostConnectionCutsShortDoesNotRun(t *testing.T) {
	host, port := startShellHost(t, "bash", "--noprofile", "--norc", "-i")
	n := newNativeSSH(t, host, port, nil)
	client := n.dial()
	s, err := client.NewSession()
	if err != nil {
		t.Fatal(err)
	}
	in, _ := s.StdinPipe()
	_ = s.RequestPty("xterm", 24, 80, nil)
	if err := s.Shell(); err != nil {
		t.Fatal(err)
	}
	time.Sleep(700 * time.Millisecond)
	_, _ = io.WriteString(in, "echo cut-$((40+2))")
	time.Sleep(300 * time.Millisecond)
	start := time.Now()
	_ = client.Close()
	ses := n.sealedSession()
	recording, _, err := readBack(n.pam, ses.ID)
	if took := time.Since(start); err != nil || strings.Contains(recording, "cut-42") || took > 5*time.Second || ses.Status != pam.SessionEnded {
		t.Errorf("status %s after %v, %v\n%s", ses.Status, took, err, recording)
	}
}

// A blocked command at the end of a script is blocked too, although Sliprail itself presses Enter for the last line.
func TestLastLineOfAScriptIsChecked(t *testing.T) {
	host, port := startShellHost(t, "bash", "--noprofile", "--norc", "-i")
	n := newNativeSSH(t, host, port, nil)
	if _, err := n.pam.CreateCommandPolicy(context.Background(), n.admin, "", pam.CreateCommandPolicyInput{Name: "no-salary", Pattern: "salary", Action: "kill", Reason: "Salaries stay here"}); err != nil {
		t.Fatal(err)
	}
	out, _ := n.pipeInto("echo hi\necho salary-$((40+2))")
	if ses := n.sealedSession(); ses.Status != pam.SessionKilled || strings.Contains(out, "salary-42") {
		t.Errorf("status %s:\n%s", ses.Status, out)
	}
}

// A program that never ends does not keep the session open for longer than the idle limit.
func TestProgramThatIgnoresTheEndOfInputMeetsTheIdleLimit(t *testing.T) {
	host, port := startShellHost(t, "bash", "--noprofile", "--norc", "-i")
	n := newNativeSSH(t, host, port, func(cfg *config.Config, _ *pam.TargetInput) { cfg.SSHIdleTimeout = 4 * time.Second })
	n.pipeInto("sleep 100\n") // which fails if it takes too long
	if ses := n.sealedSession(); ses.Status != pam.SessionExpired {
		t.Errorf("status %s", ses.Status)
	}
}

// Programs that read until the end of their input get it, and the shell after them too.
func TestEndOfInputReachesTheProgramAndThenTheShell(t *testing.T) {
	host, port := startShellHost(t, "bash", "--noprofile", "--norc", "-i")
	n := newNativeSSH(t, host, port, nil)
	out, code := n.pipeInto("wc -l\none\ntwo\nthree\n")
	if fields := strings.Fields(out); code != 0 || !slices.Contains(fields, "3") {
		t.Errorf("exit code %d:\n%s", code, out)
	}
	if ses := n.sealedSession(); ses.Status != pam.SessionEnded || len(n.commandsOf(ses)) != 4 {
		t.Errorf("status %s, logged %q", ses.Status, n.commandsOf(ses))
	}
}

// A script arrives before the host has shown its first prompt. Its first command must be in the log by its name.
func TestFirstLineWaitsForThePrompt(t *testing.T) {
	for name, c := range map[string]struct {
		prompt time.Duration // after which the host shows it, or never
		want   string
		atMost time.Duration
	}{
		"slow to start":        {time.Second, "deploy --now", 2900 * time.Millisecond},
		"never shows a prompt": {0, "[REDACTED: may be the answer to a question]", 4500 * time.Millisecond},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			arrived := make(chan time.Duration, 1)
			host, port := startHost(t, func(ch ssh.Channel, req *ssh.Request) {
				start := time.Now()
				_ = req.Reply(true, nil)
				if c.prompt > 0 {
					time.AfterFunc(c.prompt, func() { _, _ = io.WriteString(ch, "ops@syd-app-01:~$ ") })
				}
				line, buf := "", make([]byte, 64)
				for !strings.Contains(line, "\n") {
					n, err := ch.Read(buf)
					if err != nil {
						break
					}
					line += string(buf[:n])
					_, _ = io.WriteString(ch, strings.ReplaceAll(string(buf[:n]), "\n", "\r\n"))
				}
				arrived <- time.Since(start)
				_, _ = io.WriteString(ch, "done\r\n")
				_, _ = ch.SendRequest("exit-status", false, []byte{0, 0, 0, 0})
				_ = ch.Close()
			})
			n := newNativeSSH(t, host, port, nil)
			if out, code := n.pipeInto("deploy --now\n"); code != 0 || !strings.Contains(out, "done") {
				t.Errorf("exit code %d:\n%s", code, out)
			}
			if took := <-arrived; took < c.prompt || took > c.atMost {
				t.Errorf("the line arrived after %v", took)
			}
			if got := n.commandsOf(n.sealedSession()); !slices.Equal(got, []string{c.want}) {
				t.Errorf("logged %q, want %q", got, c.want)
			}
		})
	}
}

// Nobody typed Enter, but it accepts the default of a question that comes after the last key of the script.
func TestEnterDoesNotAnswerAQuestionThatNobodyAnswered(t *testing.T) {
	t.Parallel()
	ask := filepath.Join(t.TempDir(), "up")
	if err := os.WriteFile(ask, []byte("read -n 1 -p 'Start the upgrade? [y/N] ' a; echo\nread -p 'Delete the old data? [Y/n] ' b || { echo; echo ABORTED; exit 1; }\ncase \"$b\" in ''|y|Y) echo DELE''TED;; *) echo kept;; esac\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	host, port := startShellHost(t, "bash", "--noprofile", "--norc", "-i")
	n := newNativeSSH(t, host, port, nil)
	out, _ := n.pipeInto("bash " + ask + "\ny")
	if strings.Contains(out, "DELETED") {
		t.Errorf("Sliprail pressed Enter at a question that the script does not answer:\n%s", out)
	}
}

// Input ends while tmux is on the screen, as when ssh gets its input from a pipe that breaks. tmux exists so that work survives that.
func TestEndOfInputLeavesTmuxAlone(t *testing.T) {
	t.Parallel()
	tmux, err := exec.LookPath("tmux")
	if err != nil {
		t.Skip("needs tmux")
	}
	short, err := os.MkdirTemp("/tmp", "slp") // the name of a socket has at most 104 characters
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(short)
	socket := filepath.Join(short, "s")
	run := func(args ...string) string {
		cmd := exec.Command(tmux, append([]string{"-f", "/dev/null", "-S", socket}, args...)...)
		cmd.Env = []string{"PATH=/usr/bin:/bin", "TERM=xterm-256color", "SHELL=/bin/bash", "PS1=host$ ", "BASH_SILENCE_DEPRECATION_WARNING=1"}
		out, _ := cmd.CombinedOutput()
		return strings.TrimSpace(string(out))
	}
	run("new-session", "-d", "-s", "work", "bash --noprofile --norc")
	run("split-window", "-t", "work", "bash --noprofile --norc")
	run("split-window", "-t", "work", "bash --noprofile --norc")
	defer run("kill-server")
	before := strings.Count(run("list-panes", "-s", "-t", "work"), "\n") + 1
	host, port := startShellHost(t, "bash", "--noprofile", "--norc", "-i")
	n := newNativeSSH(t, host, port, func(cfg *config.Config, _ *pam.TargetInput) { cfg.SSHIdleTimeout = 8 * time.Second })
	out, _ := n.pipeInto(tmux + " -S " + socket + " attach -t work\n")
	after := run("list-panes", "-s", "-t", "work")
	if before != 3 || !strings.Contains(out, "\x1b[?1049h") {
		t.Fatalf("INVALID: %d shells before\n%q", before, out)
	}
	if strings.Count(after, "\n") != 2 {
		t.Errorf("%d shells were open in tmux, and now: %s", before, after)
	}
	if ses := n.sealedSession(); ses.Status != pam.SessionExpired {
		t.Errorf("status %s", ses.Status)
	}
}

// The kill switch and a client that goes away still end a session whose input has ended, and nothing stays behind.
func TestEndOfInputEndsWithTheSession(t *testing.T) {
	host, port := startShellHost(t, "bash", "--noprofile", "--norc", "-i")
	for i := range 4 {
		n := newNativeSSH(t, host, port, nil)
		s, err := n.dial().NewSession()
		if err != nil {
			t.Fatal(err)
		}
		in, _ := s.StdinPipe()
		_ = s.RequestPty("xterm", 24, 80, nil)
		if err := s.Shell(); err != nil {
			t.Fatal(err)
		}
		time.Sleep(500 * time.Millisecond)
		_, _ = in.Write([]byte("sleep 60\n"))
		_ = in.Close()
		time.Sleep(1500 * time.Millisecond)
		live, start, want := n.liveSession(), time.Now(), pam.SessionEnded
		if i%2 == 0 {
			want = pam.SessionKilled
			if _, err := n.pam.KillSession(context.Background(), n.admin, "", live.ID, "Stop"); err != nil {
				t.Fatal(err)
			}
		} else {
			_ = s.Close()
		}
		if ses := n.sealedSession(); ses.Status != want || time.Since(start) > 3*time.Second {
			t.Errorf("round %d: %s after %v", i, ses.Status, time.Since(start))
		}
	}
	time.Sleep(time.Second)
	buf := make([]byte, 4<<20)
	if stacks := string(buf[:runtime.Stack(buf, true)]); strings.Contains(stacks, "endOfInput") {
		t.Error("endOfInput is still running")
	}
}
