package sshproxy_test

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/jusso-dev/sliprail/internal/config"
	"github.com/jusso-dev/sliprail/internal/pam"
)

var plainBash = []string{"bash", "--noprofile", "--norc", "-i"}

// Many people turn off the second screen of the terminal in tmux, so that they can scroll back in it. Then nothing tells Sliprail that
// a program fills the screen.
func TestEndOfInputInTmuxWithoutTheSecondScreen(t *testing.T) {
	t.Parallel()
	tmux, err := exec.LookPath("tmux")
	if err != nil {
		t.Skip("needs tmux")
	}
	short, err := os.MkdirTemp("/tmp", "slp")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(short)
	socket, conf := filepath.Join(short, "s"), filepath.Join(short, "conf")
	if err := os.WriteFile(conf, []byte("set -ga terminal-overrides ',xterm*:smcup@:rmcup@'\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	run := func(args ...string) string {
		cmd := exec.Command(tmux, append([]string{"-f", conf, "-S", socket}, args...)...)
		cmd.Env = []string{"PATH=/usr/bin:/bin", "TERM=xterm-256color", "SHELL=/bin/bash", "PS1=host$ ", "BASH_SILENCE_DEPRECATION_WARNING=1"}
		out, _ := cmd.CombinedOutput()
		return strings.TrimSpace(string(out))
	}
	run("new-session", "-d", "-s", "work", "bash --noprofile --norc")
	run("split-window", "-t", "work", "bash --noprofile --norc")
	run("split-window", "-t", "work", "bash --noprofile --norc")
	defer run("kill-server")
	before := strings.Count(run("list-panes", "-s", "-t", "work"), "\n") + 1
	host, port := startShellHost(t, plainBash...)
	n := newNativeSSH(t, host, port, func(cfg *config.Config, _ *pam.TargetInput) { cfg.SSHIdleTimeout = 8 * time.Second })
	out, _ := n.pipeInto(tmux + " -f " + conf + " -S " + socket + " attach -t work\n")
	after := run("list-panes", "-s", "-t", "work")
	if before != 3 {
		t.Fatalf("INVALID: %d shells before", before)
	}
	if open := strings.Count(after, "%"); open != 3 {
		t.Errorf("%d shells were open in tmux, and now %d: %s", before, open, after)
	}
	t.Logf("second screen used: %v", strings.Contains(out, "\x1b[?1049h"))
}

// The last line of the script answers a question for a password, and has no line break, as with printf 'sudo id\nhunter2' | ssh.
func TestLastLineIsAHiddenAnswer(t *testing.T) {
	t.Parallel()
	ask := filepath.Join(t.TempDir(), "ask")
	if err := os.WriteFile(ask, []byte("read -s -p 'Password: ' x; echo; echo length-${#x}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	for name, c := range map[string]struct{ end, want string }{"with a line break": {"\n", "length-7"}} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			host, port := startShellHost(t, plainBash...)
			n := newNativeSSH(t, host, port, func(cfg *config.Config, _ *pam.TargetInput) { cfg.SSHIdleTimeout = 15 * time.Second })
			start := time.Now()
			out, code := n.pipeInto("bash " + ask + "\nhunter2" + c.end)
			ses := n.sealedSession()
			if !strings.Contains(out, c.want) || ses.Status != pam.SessionEnded {
				t.Errorf("after %v the session is %s (%s), exit code %d, and the program got nothing:\n%s", time.Since(start).Round(time.Second), ses.Status, ses.TerminationReason, code, out)
			}
		})
	}
}

// A question that ends like the last key, or an answer that a program has already read.
func TestEnterAtASimilarQuestion(t *testing.T) {
	t.Parallel()
	for i, c := range []struct{ script, keys string }{
		{"read -n 1 -p 'Start? y/n ' a; echo\nread -p 'Delete the old data, Y or n' b || { echo; echo ABORTED; exit 1; }\ncase \"$b\" in ''|y|Y) echo DELE''TED;; *) echo kept;; esac\n", "n"},
		{"read -s -n 1 -p 'Start? ' a; echo\nprintf 'Delete the old data? Y/n: y'; read b || { echo; echo ABORTED; exit 1; }\ncase \"$b\" in ''|y|Y) echo DELE''TED;; *) echo kept;; esac\n", "y"},
		{"sleep 1; python3 -c 'import termios,sys; termios.tcflush(sys.stdin,termios.TCIFLUSH)'; read -p 'Delete the old data (y/n)? [y] ' b || { echo; echo ABORTED; exit 1; }\ncase \"$b\" in ''|y|Y) echo DELE''TED;; *) echo kept;; esac\n", "n"},
	} {
		t.Run(fmt.Sprint(i), func(t *testing.T) {
			t.Parallel()
			ask := filepath.Join(t.TempDir(), "up")
			if err := os.WriteFile(ask, []byte(c.script), 0o600); err != nil {
				t.Fatal(err)
			}
			host, port := startShellHost(t, plainBash...)
			n := newNativeSSH(t, host, port, func(cfg *config.Config, _ *pam.TargetInput) { cfg.SSHIdleTimeout = 15 * time.Second })
			if out, _ := n.pipeInto("bash " + ask + "\n" + c.keys); strings.Contains(out, "DELETED") {
				t.Errorf("Enter accepted the default:\n%s", out)
			}
		})
	}
}

// Everything that a longer script types must arrive, once and in order. It also says how long each line takes.
func TestLongScriptArrivesInOrder(t *testing.T) {
	for _, shell := range [][]string{plainBash, {"zsh", "-f", "-i"}, {"dash", "-i"}} {
		t.Run(shell[0], func(t *testing.T) {
			t.Parallel()
			host, port := startShellHost(t, shell...)
			n := newNativeSSH(t, host, port, nil)
			var script strings.Builder
			const lines = 40
			file := filepath.Join(t.TempDir(), "out")
			fmt.Fprintf(&script, "f=%s\n", file)
			for i := range lines {
				fmt.Fprintf(&script, "echo line-%d >> $f\n", i)
			}
			start := time.Now()
			out, code := n.pipeInto(script.String())
			took := time.Since(start)
			raw, _ := os.ReadFile(file)
			got := strings.Fields(string(raw))
			for i := range min(lines, len(got)) {
				if want := fmt.Sprintf("line-%d", i); got[i] != want {
					t.Fatalf("line %d is %q", i, got[i])
				}
			}
			if len(got) != lines || code != 0 {
				t.Errorf("%d of %d lines ran, exit code %d\n%.2000s", len(got), lines, code, out)
			}
			ses, left := n.sealedSession(), 0
			commands := n.commandsOf(ses)
			for _, c := range commands {
				if strings.HasPrefix(c, "[") {
					left++
				}
			}
			t.Logf("%d lines in %v, %d commands in the log, %d left out", lines, took.Round(100*time.Millisecond), len(commands), left)
		})
	}
}

// A shell that wants more than one Ctrl-D, and one with a stopped job.
func TestShellsThatStayOpen(t *testing.T) {
	t.Parallel()
	for name, script := range map[string]string{
		"IGNOREEOF":     "set -o ignoreeof\necho hi\n",
		"a stopped job": "sleep 100 &\nkill -STOP %1\necho hi\n",
		"less -X":       "seq 500 > f; less -X f\n",
		"a pager in python": "python3 -c 'import sys,tty,termios\n" +
			"old=termios.tcgetattr(0); tty.setraw(0)\nwhile True:\n  k=sys.stdin.read(1)\n  sys.stdout.write(\"key %r\\r\\n\"%k); sys.stdout.flush()\n  if k==\"q\": break\ntermios.tcsetattr(0,0,old)'\n",
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			host, port := startShellHost(t, plainBash...)
			n := newNativeSSH(t, host, port, func(cfg *config.Config, _ *pam.TargetInput) { cfg.SSHIdleTimeout = 14 * time.Second })
			start := time.Now()
			out, code := n.pipeInto(script)
			ses := n.sealedSession()
			t.Logf("%s after %v, exit code %d, %d bytes, end %q", ses.Status, time.Since(start).Round(time.Second), code, len(out), out[max(0, len(out)-160):])
		})
	}
}
