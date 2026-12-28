package sshproxy_test

import (
	"os"
	"strings"
	"testing"
	"time"
)

// A program took the last key. A later question ends in the same letter, does not accept Ctrl-D, and is asked again below. Nobody has
// answered it, so Enter must not accept its default.
func TestQuestionAskedAgainAcceptsNoDefault(t *testing.T) {
	for name, c := range map[string]struct{ first, second, last string }{
		"y/n":        {"Keep the logs? y/n", "Delete the old data? Y/n", "n"},
		"1 or 2":     {"Which host, 1 or 2", "Wipe disk 1 or 2", "2"},
		"behind >":   {"Keep the logs > ", "Overwrite 1 or 2 > yes", "yes"},
		"with space": {"Keep the logs? y/n ", "Delete the old data? Y/n ", "n"},
	} {
		for _, early := range []string{"early", "late"} {
			t.Run(name+"/"+early, func(t *testing.T) {
				t.Parallel()
				wait, pause := "sleep 2\n", time.Duration(0)
				if early == "late" {
					wait, pause = "", 2500*time.Millisecond
				}
				up := shortFile(t, wait+"read -n 1 -p '"+c.first+"' a\nwhile :; do echo; read -n 1 -p '"+c.second+"' b\ncase $b in '') echo DELE''TED; break;; [a-z0-9]) echo kept; break;; esac; done\n")
				out, took := pipeParts(t, pipedShells["bash"], pause, "bash "+up+"\n", c.last)
				if strings.Contains(out, "DELETED") {
					t.Errorf("DEFAULT accepted after %v:\n%q", took, out)
				} else {
					t.Logf("%v %q", took, out)
				}
			})
		}
	}
}

// tcsh with a full screen: the prompt is on the last row.
func TestLastLineAtTheBottom(t *testing.T) {
	inEveryShell(t, func(t *testing.T, shell string) {
		skipSlowBusybox(t, "after a slow one", shell)
		file := shortFile(t, "")
		out, took := pipeParts(t, "sh -c 'seq 1 60; sleep 1.7; exec "+shell+"'", 0, "echo x >> "+file)
		if raw, _ := os.ReadFile(file); string(raw) != "x\n" || took >= idleLimit-time.Second {
			t.Errorf("it ran %d times, %v:\n%q", strings.Count(string(raw), "x"), took, out[max(0, len(out)-300):])
		}
	})
}

// A command is silent for a while, so several Ctrl-D wait in the terminal. The session must still end, and what comes after must run once.
func TestSilentCommand(t *testing.T) {
	inEveryShell(t, func(t *testing.T, shell string) {
		file := shortFile(t, "")
		out, took := pipeParts(t, shell, 0, "sleep 4.5; echo x >> "+file+"\n")
		if raw, _ := os.ReadFile(file); string(raw) != "x\n" || took >= idleLimit-time.Second {
			t.Errorf("it ran %d times, %v:\n%q", strings.Count(string(raw), "x"), took, out)
		} else {
			t.Logf("%v %q", took, out)
		}
	})
}

// The same, with two shells inside each other: each must run what follows in the program that started the inner one.
func TestSilentCommandInANestedShell(t *testing.T) {
	inEveryShell(t, func(t *testing.T, shell string) {
		file := shortFile(t, "")
		if strings.HasPrefix(shell, "fish") {
			t.Skip("each fish waits two seconds for an answer about the terminal, so this takes longer than the idle limit here")
		}
		out, took := pipeParts(t, shell, 0, shell+"\n", "sleep 4.5; echo x >> "+file+"\n")
		if raw, _ := os.ReadFile(file); string(raw) != "x\n" || took >= idleLimit-time.Second {
			t.Errorf("it ran %d times, %v:\n%q", strings.Count(string(raw), "x"), took, out)
		} else {
			t.Logf("%v %q", took, out)
		}
	})
}

// A command prints something now and then, and each time Sliprail types Ctrl-D. The last line has no line break, and must still run once. The
// log must have it, or say that something is missing.
func TestLastLineAfterACommandWithOutput(t *testing.T) {
	const loop = "sh -c 'for i in 1 2 3; do sleep 1.4; echo step $i; done'\n"
	for name, last := range map[string]string{"two words": "touch FILE", "one word": "FILE"} {
		t.Run(name, func(t *testing.T) {
			inEveryShell(t, func(t *testing.T, shell string) {
				skipSlowBusybox(t, "after a slow one", shell)
				made := shortFile(t, "") + "-made"
				last := strings.ReplaceAll(last, "FILE", made)
				if name == "one word" {
					last = shortFile(t, "#!/bin/sh\necho x >> "+made+"\n")
					if err := os.Chmod(last, 0o700); err != nil {
						t.Fatal(err)
					}
				}
				loop := loop
				if strings.HasPrefix(shell, "fish") { // it waits two seconds for the terminal before each prompt
					loop = strings.Replace(loop, "1 2 3; do sleep 1.4", "1 2; do sleep 1.1", 1)
				}
				out, took, log, alerts := pipeAndLog(t, shell, loop+last)
				raw, err := os.ReadFile(made)
				if err != nil || took >= idleLimit-time.Second || strings.Count(string(raw), "x") > 1 {
					t.Errorf("it ran: %v, %d times, %v:\n%q", err == nil, strings.Count(string(raw), "x"), took, out)
				}
				if len(log) < 2 { // the output can have landed in the line, and then the log says that it could not be read
					t.Errorf("SILENT: the log has %q, and %d alerts", log, alerts)
				}
			})
		})
	}
	t.Run("blocked", func(t *testing.T) {
		inEveryShell(t, func(t *testing.T, shell string) {
			skipSlowBusybox(t, "after a slow one", shell)
			made := shortFile(t, "") + "-forbidden"
			out, _, _, _ := pipeWithRule(t, "forbidden", shell, loop+"touch "+made)
			if _, err := os.Stat(made); err == nil {
				t.Errorf("RAN: a rule blocks it\n%q", out)
			}
		})
	})
}
