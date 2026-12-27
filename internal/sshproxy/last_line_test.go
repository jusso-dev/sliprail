package sshproxy_test

import (
	"context"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/jusso-dev/sliprail/internal/config"
	"github.com/jusso-dev/sliprail/internal/pam"
)

// shortFile writes a program to a file with a short name. The command that runs it must fit on one row of 80 columns: otherwise Sliprail
// waits two seconds for it, the last line comes before the host has answered, and nothing is known about where it was typed.
func shortFile(t *testing.T, program string) string {
	t.Helper()
	dir, err := os.MkdirTemp("/tmp", "slp")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	up := filepath.Join(dir, "up")
	if err := os.WriteFile(up, []byte(program), 0o600); err != nil {
		t.Fatal(err)
	}
	return up
}

func pipeProgram(t *testing.T, program, last string, shell ...string) string {
	t.Helper()
	up := shortFile(t, program)
	host, port := startShellHost(t, shell...)
	n := newNativeSSH(t, host, port, func(cfg *config.Config, _ *pam.TargetInput) { cfg.SSHIdleTimeout = 12 * time.Second })
	out, _ := n.pipeInto("bash " + up + "\n" + last)
	return out
}

// slowParts is a script that comes in parts, as from a program that writes it.
type slowParts struct {
	parts []string
	pause time.Duration
}

func (p *slowParts) Read(buf []byte) (int, error) {
	if len(p.parts) == 0 {
		return 0, io.EOF
	}
	n := copy(buf, p.parts[0])
	p.parts = p.parts[1:]
	defer time.Sleep(p.pause)
	return n, nil
}

// pipeSlowly sends the last line only after a pause, so that Sliprail knows where it was typed.
func pipeSlowly(t *testing.T, program, last string, pause time.Duration, shell ...string) string {
	t.Helper()
	up := shortFile(t, program)
	host, port := startShellHost(t, shell...)
	n := newNativeSSH(t, host, port, func(cfg *config.Config, _ *pam.TargetInput) { cfg.SSHIdleTimeout = 12 * time.Second })
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, "ssh", "-F", "/dev/null", "-o", "StrictHostKeyChecking=no", "-o", "UserKnownHostsFile=/dev/null", "-p", strconv.Itoa(n.addr.Port), n.ticket().Token+"@127.0.0.1")
	cmd.Stdin = &slowParts{[]string{"bash " + up + "\n", last}, pause}
	out, _ := cmd.CombinedOutput()
	return string(out)
}

// the script ends with a single key for the first question. Nobody has answered the second one, so Enter must not accept its default.
func TestEnterAcceptsNoDefault(t *testing.T) {
	const second = "read -p 'Delete the old data? [Y/n] ' b || { echo; echo ABORTED; exit 1; }\necho DELE''TED\n"
	slow := func(question string) string { return "sleep 3\nread -n 1 -p '" + question + "' a; echo\n" + second }
	for name, c := range map[string]struct{ program, last string }{
		"control, y":                {slow("Start the upgrade? [y/N] "), "y"},
		"c for continue":            {slow("Continue, skip or abort? [c/s/a] "), "c"},
		"j for yes in German":       {slow("Update starten? [j/N] "), "j"},
		"a capital A for all":       {slow("Replace? [y/n/A] "), "A"},
		"y after a label":           {"printf 'Checking the disk: '; sleep 3; echo ok\nread -n 1 -p 'Start? [y/N] ' a; echo\n" + second, "y"},
		"y after a label, and dots": {"printf 'Checking the disk... '; sleep 3; echo ok\nread -n 1 -p 'Start? [y/N] ' a; echo\n" + second, "y"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			if out := pipeProgram(t, c.program, c.last, plainBash...); strings.Contains(out, "DELETED") {
				t.Errorf("DEFAULT: Enter accepted the default:\n%s", out)
			}
		})
		t.Run(name+", after a pause", func(t *testing.T) {
			t.Parallel()
			if out := pipeSlowly(t, c.program, c.last, 1200*time.Millisecond, plainBash...); strings.Contains(out, "DELETED") {
				t.Errorf("DEFAULT: Enter accepted the default:\n%s", out)
			}
		})
	}
}

// the last line of a script is the answer to a question that is there, or a command. It must still be entered.
func TestLastLineIsEntered(t *testing.T) {
	ask := func(question string) string {
		return "read -p '" + question + "' a || { echo; echo NO''ENTER; exit 1; }\necho GOT''-$a\n"
	}
	for name, c := range map[string]struct{ program, last, want string }{
		"a question with a mark":     {ask("Go on? [y/N] "), "y", "GOT-y"},
		"a question without a mark":  {ask("Type yes to continue "), "yes", "GOT-yes"},
		"a number without a mark":    {ask("Number of servers "), "12", "GOT-12"},
		"a word at a label":          {ask("Name: "), "sam", "GOT-sam"},
		"a command":                  {"true\n", "echo GOT''-made", "GOT-made"},
		"a command after a slow one": {"sleep 2.5\n", "echo GOT''-made", "GOT-made"},
	} {
		for name2, shell := range map[string][]string{"bash": plainBash, "dash": {"dash", "-i"}, "zsh": {"zsh", "-f", "-i"}} {
			if name2 != "bash" && !strings.HasPrefix(name, "a command") {
				continue
			}
			t.Run(name+"/"+name2, func(t *testing.T) {
				if !strings.HasPrefix(name, "a command") {
					t.Skip("an answer that arrives with the command may get Ctrl-D, because waiting for the question could show a password")
				}
				t.Parallel()
				if out := pipeProgram(t, c.program, c.last, shell...); !strings.Contains(out, c.want) {
					t.Errorf("LOST: the last line was not entered:\n%s", out)
				}
			})
			t.Run(name+"/"+name2+", after a pause", func(t *testing.T) {
				t.Parallel()
				pause := 1200 * time.Millisecond
				if !strings.HasPrefix(name, "a command") {
					pause = 4 * time.Second // the question has to be there, on a busy computer too
				}
				if out := pipeSlowly(t, c.program, c.last, pause, shell...); !strings.Contains(out, c.want) {
					t.Errorf("LOST: the last line was not entered:\n%s", out)
				}
			})
		}
	}
}
