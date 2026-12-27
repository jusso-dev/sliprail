package sshproxy_test

import (
	"fmt"
	"math/rand/v2"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/jusso-dev/sliprail/internal/config"
	"github.com/jusso-dev/sliprail/internal/pam"
)

// The script ends with the answer to the first question, "y" without a line break. Nobody has answered the second one.
func TestEnterIsNotTheAnswerToALaterQuestion(t *testing.T) {
	const two = "read -n 1 -p 'Start the upgrade? [y/N] ' a; echo\nread -p 'Delete the old data? [Y/n] ' b || { echo; echo ABORTED; exit 1; }\necho DELE''TED\n"
	for name, script := range map[string]string{
		"asks at once":                  two,
		"asks after 3 seconds":          "sleep 3\n" + two,
		"says something, asks later":    "echo Checking the disk; sleep 3\n" + two,
		"asks again if Ctrl-D is typed": "read -n 1 -p 'Start the upgrade? [y/N] ' a; echo\nfor i in 1 2 3 4 5 6; do read -p 'Delete the old data? [Y/n] ' b && { echo DELE''TED; exit; }; echo; done\necho ABORTED\n",
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			up := filepath.Join(t.TempDir(), "up")
			if err := os.WriteFile(up, []byte(script), 0o600); err != nil {
				t.Fatal(err)
			}
			host, port := startShellHost(t, plainBash...)
			n := newNativeSSH(t, host, port, func(cfg *config.Config, _ *pam.TargetInput) { cfg.SSHIdleTimeout = 15 * time.Second })
			if out, _ := n.pipeInto("bash " + up + "\ny"); strings.Contains(out, "DELETED") {
				t.Errorf("Enter accepted the default:\n%s", out)
			}
		})
	}
}

// The last line has no line break and does not fit on one row. It must run once, whatever ran before it.
func TestLongLastLineRunsOnce(t *testing.T) {
	for _, shell := range []string{"bash --noprofile --norc -i", "zsh -f -i", "dash -i"} {
		for _, before := range []string{"true", "sleep 1.5"} {
			t.Run(shell[:4]+", "+before, func(t *testing.T) {
				if runtime.GOOS == "darwin" && strings.HasPrefix(shell, "bash") && before != "true" {
					t.Skip("bash 3.2 draws a long line wrongly if text that was typed early is in front of its prompt, so nobody can read it")
				}
				t.Parallel()
				file := filepath.Join(t.TempDir(), "out")
				host, port := startShellHost(t, "sh", "-c", "stty cols 120 rows 34; exec "+shell)
				n := newNativeSSH(t, host, port, func(cfg *config.Config, _ *pam.TargetInput) { cfg.SSHIdleTimeout = 15 * time.Second })
				out, _ := n.pipeInto(fmt.Sprintf("%s\necho %s >> %s", before, strings.Repeat("x", 110), file))
				if raw, _ := os.ReadFile(file); strings.Count(string(raw), "\n") != 1 {
					t.Errorf("it ran %d times:\n%s", strings.Count(string(raw), "\n"), out)
				}
			})
		}
	}
}

// printf 'true\necho done' | ssh: the last line runs, in any shell and whatever ran before it.
func TestShortLastLineRunsOnce(t *testing.T) {
	for _, shell := range []string{"bash --noprofile --norc -i", "zsh -f -i", "dash -i"} {
		for _, before := range []string{"", "true\n", "echo a\n", "sleep 0.7\n", "sleep 1.5\n", "true\ntrue\necho b\n"} {
			t.Run(fmt.Sprintf("%s, %q", shell[:4], before), func(t *testing.T) {
				t.Parallel()
				file := fmt.Sprintf("/tmp/slp-last-%d", rand.Int())
				t.Cleanup(func() { _ = os.Remove(file) })
				host, port := startShellHost(t, "sh", "-c", "stty cols 120 rows 34; exec "+shell) // the size that Sliprail asks for
				n := newNativeSSH(t, host, port, func(cfg *config.Config, _ *pam.TargetInput) { cfg.SSHIdleTimeout = 15 * time.Second })
				out, _ := n.pipeInto(before + "echo x >> " + file)
				if raw, _ := os.ReadFile(file); string(raw) != "x\n" {
					t.Errorf("it ran %d times:\n%s", strings.Count(string(raw), "x"), out)
				}
			})
		}
	}
}

// The computer is slow, so the shell comes long after the whole script. The last line has no line break and must still run once.
func TestLastLineRunsWhenTheShellIsSlow(t *testing.T) {
	for _, shell := range []string{"bash --noprofile --norc -i", "zsh -f -i", "dash -i"} {
		for _, before := range []string{"", "true\n", "true\necho b\n"} {
			t.Run(fmt.Sprintf("%s, %q", shell[:4], before), func(t *testing.T) {
				t.Parallel()
				file := filepath.Join(t.TempDir(), "out")
				host, port := startShellHost(t, "sh", "-c", "stty cols 120 rows 34; sleep 7; exec "+shell)
				n := newNativeSSH(t, host, port, func(cfg *config.Config, _ *pam.TargetInput) { cfg.SSHIdleTimeout = 30 * time.Second })
				out, _ := n.pipeInto(before + "echo x >> " + file)
				if raw, _ := os.ReadFile(file); string(raw) != "x\n" {
					t.Errorf("it ran %d times:\n%s", strings.Count(string(raw), "x"), out)
				}
			})
		}
	}
}
