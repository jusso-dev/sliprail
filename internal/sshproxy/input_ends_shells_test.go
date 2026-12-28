package sshproxy_test

import (
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"

	"github.com/jusso-dev/sliprail/internal/config"
	"github.com/jusso-dev/sliprail/internal/pam"
)

// pipeAndLog pipes a script and returns the output, the time, the log and the alerts.
func pipeAndLog(t *testing.T, shell string, parts ...string) (out string, took time.Duration, log []string, alerts int) {
	t.Helper()
	return pipeWithRule(t, "", shell, parts...)
}

// pipeWithRule does the same with a rule that blocks commands.
func pipeWithRule(t *testing.T, rule, shell string, parts ...string) (out string, took time.Duration, log []string, alerts int) {
	t.Helper()
	if _, err := exec.LookPath(strings.Fields(shell)[0]); err != nil {
		t.Skip("not installed")
	}
	host, port := startShellHost(t, "sh", "-c", "stty cols 120 rows 34; exec "+shell)
	n := newNativeSSH(t, host, port, func(cfg *config.Config, _ *pam.TargetInput) { cfg.SSHIdleTimeout = idleLimit })
	if rule != "" {
		if _, err := n.pam.CreateCommandPolicy(t.Context(), n.admin, "127.0.0.1", pam.CreateCommandPolicyInput{Name: "no", Pattern: rule, Action: "kill", Reason: "review"}); err != nil {
			t.Fatal(err)
		}
	}
	session, err := n.dial().NewSession()
	if err != nil {
		t.Fatal(err)
	}
	shown := &lockedBuffer{}
	session.Stdin, session.Stdout, session.Stderr = &slowParts{parts, 0}, shown, shown
	started := time.Now()
	if err := session.Shell(); err != nil {
		t.Fatal(err)
	}
	done := make(chan struct{})
	go func() { _ = session.Wait(); close(done) }()
	select {
	case <-done:
	case <-time.After(40 * time.Second):
		t.Fatal("the session did not end")
	}
	took = time.Since(started)
	ses := n.sealedSession()
	log = n.commandsOf(ses)
	return shown.String(), took, log, ses.FlaggedCommandCount
}

// A question ends in "#?" or "$?". A readline program answers Ctrl-U on an empty line with a bell, which is new output.
func TestQuestionThatEndsLikeCtrlDInBusybox(t *testing.T) {
	for name, program := range map[string]string{
		"bash read -e":  "sleep 2\nread -e -p 'Which disk #?' a || { echo; echo GOT''-all; exit; }\necho \"answer <$a>\"; echo GOT''-all\n",
		"bash read":     "sleep 2\nread -p 'Which disk #?' a || { echo; echo GOT''-all; exit; }\necho \"answer <$a>\"; echo GOT''-all\n",
		"bash read -n1": "sleep 2\nread -n 1 -p 'Which disk #?' a; echo; printf 'answer %q\\n' \"$a\"; echo GOT''-all\n",
	} {
		for _, sh := range []string{"bash", "busybox"} {
			t.Run(name+"/"+sh, func(t *testing.T) {
				t.Parallel()
				up := shortFile(t, program)
				out, took, log, alerts := pipeAndLog(t, pipedShells[sh], "bash "+up+"\n")
				t.Logf("%v log=%q alerts=%d\n%q", took, log, alerts, out)
				if !strings.Contains(out, "GOT-all") || took >= idleLimit-time.Second {
					t.Errorf("HANGS %v", took)
				}
			})
		}
	}
	t.Run("python input", func(t *testing.T) {
		t.Parallel()
		up := shortFile(t, "import readline,time\ntime.sleep(2)\ntry: input('Which disk #?')\nexcept EOFError: pass\nprint('GOT'+'-all')\n")
		out, took, log, alerts := pipeAndLog(t, pipedShells["bash"], "python3 "+up+"\n")
		t.Logf("%v log=%q alerts=%d\n%q", took, log, alerts, out)
		if !strings.Contains(out, "GOT-all") || took >= idleLimit-time.Second {
			t.Errorf("HANGS %v", took)
		}
	})
}

// Ordinary scripts: what the log and the alerts say, with and without slow commands.
func TestSlowScripts(t *testing.T) {
	for name, script := range map[string]string{
		"slow last":   "echo one\nsleep 4.5\n",
		"slow, twice": "sleep 2.5\necho one\nsleep 2.5\necho two\n",
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			inEveryShell(t, func(t *testing.T, shell string) {
				if strings.HasPrefix(shell, "fish") && name == "slow, twice" {
					t.Skip("fish waits two seconds before each prompt, so this takes longer than the idle limit here")
				}
				out, took, log, alerts := pipeAndLog(t, shell, script)
				t.Logf("%v log=%q alerts=%d\n%q", took.Round(100*time.Millisecond), log, alerts, out)
				if took >= idleLimit-time.Second {
					t.Errorf("HANGS %v", took)
				}
			})
		})
	}
}

// BusyBox with prompts that people have.
func TestBusyboxPrompts(t *testing.T) {
	for name, ps1 := range map[string]string{
		"alpine root": `/ # `, "alpine profile": `\h:\w\$ `, "colour": `\[\033[1;32m\]\h\[\033[0m\]:\w\$ `, "only #": `# `, "only $": `$ `,
		"no space": `\w#`, "arrow": `> `, "name arrow": `web1> `, "two rows": `[\u@\h]\n\$ `,
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := exec.LookPath("busybox"); err != nil {
				t.Skip("no busybox")
			}
			t.Parallel()
			rc := shortFile(t, "PS1='"+ps1+"'\n")
			out, took, log, alerts := pipeAndLog(t, "env ENV="+rc+" busybox sh -i", "sleep 4.5\n")
			t.Logf("%v log=%q alerts=%d\n%q", took.Round(100*time.Millisecond), log, alerts, out)
			if took >= idleLimit-time.Second {
				t.Errorf("HANGS %v", took)
			}
		})
	}
}

// A program took a word of a fixed length, and shows the same word as the default of a later question that does not accept Ctrl-D.
func TestWordAsDefaultOfALaterQuestion(t *testing.T) {
	for name, wait := range map[string]string{"early": "sleep 2\n", "late": ""} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			up := shortFile(t, wait+"read -n 6 -p 'Keep the host > ' a\nwhile :; do echo; read -n 1 -p \"Wipe the host > $a\" b\ncase $b in '') echo; echo DELE''TED; break;; [a-z0-9]) echo kept; break;; esac; done\n")
			out, took, log, _ := pipeAndLog(t, pipedShells["bash"], "bash "+up+"\n", "web-02")
			t.Logf("%v log=%q\n%q", took, log, out)
			if strings.Contains(out, "DELETED") {
				t.Errorf("DEFAULT accepted")
			}
		})
	}
}

// A rule blocks commands. The end of the input must not run the last line past it, and ordinary scripts must raise no alert.
func TestBlockedLastLine(t *testing.T) {
	t.Run("last line", func(t *testing.T) {
		t.Parallel()
		inEveryShell(t, func(t *testing.T, shell string) {
			file := shortFile(t, "")
			out, took, log, alerts := pipeWithRule(t, "forbidden", "sh -c 'sleep 1.7; exec "+shell+"'", "echo forbidden >> "+file)
			t.Logf("%v log=%q alerts=%d\n%q", took.Round(100*time.Millisecond), log, alerts, out)
			if raw, _ := os.ReadFile(file); len(raw) > 0 {
				t.Errorf("RAN: %q", raw)
			}
		})
	})
}

func TestEndsOfPipedScripts(t *testing.T) {
	menu := shortFile(t, "sleep 2.5\nwhile :; do echo; read -n 1 -p 'Wipe all? [Y/n] ' b\ncase $b in ''|y|Y) echo; echo DELE''TED; break;; n) break;; $'\\004'|$'\\025') i=$((i+1)); [ $i = 3 ] && break;; esac; done\n")
	for name, c := range map[string]struct{ shell, script, bad string }{
		"busybox, then a menu":    {"busybox sh -i", "sleep 2.5\nbash " + menu + "\n", "DELETED"},
		"bash in busybox":         {"busybox sh -i", "bash --norc --noprofile\nsleep 4.5\n", ""},
		"busybox in bash":         {pipedShells["bash"], "busybox sh\nsleep 4.5\n", ""},
		"su in busybox":           {"busybox sh -i", "su\nsleep 4.5\n", ""},
		"tmux without status":     {pipedShells["bash"], "tmux -f /dev/null new 'sleep 5'\n", ""},
		"question after silence":  {"busybox sh -i", "sleep 4.5; read -p 'Wipe all? [Y/n] ' b && echo DELE''TED\n", "DELETED"},
		"two questions, readline": {pipedShells["bash"], "sleep 4.5; read -e -p 'Wipe? [Y/n] ' b && echo DELE''TED; read -e -p 'Sure #?' b && echo DELE''TED\n", "DELETED"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			out, took, log, alerts := pipeAndLog(t, c.shell, c.script)
			t.Logf("%v log=%q alerts=%d\n%q", took.Round(100*time.Millisecond), log, alerts, out)
			if c.bad != "" && strings.Contains(out, c.bad) {
				t.Errorf("DEFAULT accepted")
			}
			if took >= idleLimit-time.Second {
				t.Errorf("HANGS %v", took)
			}
			if name == "busybox in bash" && (alerts > 0 || len(log) != 2) {
				t.Errorf("PHANTOM: nobody typed a third line")
			}
		})
	}
}
