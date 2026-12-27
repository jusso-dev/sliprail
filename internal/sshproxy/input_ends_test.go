package sshproxy_test

import (
	"bytes"
	"fmt"
	"os"
	"os/exec"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jusso-dev/sliprail/internal/config"
	"github.com/jusso-dev/sliprail/internal/pam"
)

// lockedBuffer takes the output and the errors at the same time.
type lockedBuffer struct {
	mu   sync.Mutex
	text bytes.Buffer
}

func (b *lockedBuffer) Write(data []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.text.Write(data)
}

func (b *lockedBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.text.String()
}

const idleLimit = 12 * time.Second

// pipeParts does the same as "ssh host < script", without the program ssh, and says how long it took.
func pipeParts(t *testing.T, shell string, pause time.Duration, parts ...string) (out string, took time.Duration) {
	t.Helper()
	host, port := startShellHost(t, "sh", "-c", "stty cols 120 rows 34; exec "+shell)
	n := newNativeSSH(t, host, port, func(cfg *config.Config, _ *pam.TargetInput) { cfg.SSHIdleTimeout = idleLimit })
	session, err := n.dial().NewSession()
	if err != nil {
		t.Fatal(err)
	}
	shown := &lockedBuffer{}
	session.Stdin, session.Stdout, session.Stderr = &slowParts{parts, pause}, shown, shown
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
	return shown.String(), time.Since(started)
}

var pipedShells = map[string]string{
	"bash":    "bash --noprofile --norc -i",
	"zsh":     "zsh -f -i",
	"dash":    "dash -i",
	"fish":    "fish --no-config",
	"tcsh":    "tcsh -f -i",
	"busybox": "busybox sh -i",
}

func inEveryShell(t *testing.T, run func(t *testing.T, shell string)) {
	for name, shell := range pipedShells {
		t.Run(name, func(t *testing.T) {
			if _, err := exec.LookPath(strings.Fields(shell)[0]); err != nil {
				t.Skip("not installed")
			}
			t.Parallel()
			run(t, shell)
		})
	}
}

// The input ends while different programs run. The session must end long before the idle limit.
func TestInputEndsInAProgram(t *testing.T) {
	keys := func(n int) string {
		return fmt.Sprintf("import sys,termios,tty,os\nold=termios.tcgetattr(0)\nnew=termios.tcgetattr(0); new[3]&=~termios.ICANON; termios.tcsetattr(0,termios.TCSADRAIN,new)\nfor i in range(%d): os.read(0,1)\ntermios.tcsetattr(0,termios.TCSADRAIN,old)\nprint('GOT'+'-all')\n", n)
	}
	const prints = "import os,termios,tty\nold=termios.tcgetattr(0); tty.setraw(0)\nn=0\nwhile n<3:\n  if os.read(0,1)==b'\\x04': n+=1; os.write(1,b'^D')\ntermios.tcsetattr(0,termios.TCSADRAIN,old)\nprint('GOT'+'-all')\n"
	for name, program := range map[string]string{
		"nothing special":            "print('GOT'+'-all')\n",
		"reads one key":              keys(1),
		"reads three keys":           keys(3),
		"prints ^D itself":           prints,
		"prints ^D as it ends":       "import sys\nsys.stdin.read()\nprint('^D',end='',flush=True)\nimport time; time.sleep(.3)\nprint('GOT'+'-all')\n",
		"prints ^D and asks for it ": "print('Press ^D',end='',flush=True)\nimport sys\nsys.stdin.read()\nprint('GOT'+'-all')\n",
		"bash reads three keys":      "import os; os.system(\"bash -c 'for i in 1 2 3; do read -n 1 x; done; echo GOT-'all\")\n",
	} {
		t.Run(name, func(t *testing.T) {
			inEveryShell(t, func(t *testing.T, shell string) {
				up := shortFile(t, program)
				out, took := pipeParts(t, shell, 0, "python3 "+up+"\n")
				if !strings.Contains(out, "GOT-all") || took >= idleLimit-time.Second {
					t.Errorf("HANGS: %v\n%q", took.Round(100*time.Millisecond), out)
				}
			})
		})
	}
}

func skipSlowBusybox(t *testing.T, name, shell string) {
	t.Helper()
	if name == "after a slow one" && strings.HasPrefix(shell, "busybox") {
		t.Skip("known: BusyBox adds a Ctrl-D that came while the command ran to the line, so nobody can tell that it is the same line")
	}
}

// The last line has no line break. It must run once, in any shell, also if it is a single letter.
func TestLastLineInEveryShell(t *testing.T) {
	for name, before := range map[string]string{"alone": "", "after a command": "true\n", "after a slow one": "sleep 1.5\n"} {
		t.Run(name, func(t *testing.T) {
			inEveryShell(t, func(t *testing.T, shell string) {
				skipSlowBusybox(t, name, shell)
				file := shortFile(t, "")
				out, took := pipeParts(t, shell, 0, before+"echo x >> "+file)
				if raw, _ := os.ReadFile(file); string(raw) != "x\n" || took >= idleLimit-time.Second {
					t.Errorf("it ran %d times, %v:\n%q", strings.Count(string(raw), "x"), took, out)
				}
			})
		})
		t.Run(name+", a single letter", func(t *testing.T) {
			inEveryShell(t, func(t *testing.T, shell string) {
				skipSlowBusybox(t, name, shell)
				if strings.HasPrefix(shell, "tcsh") {
					t.Skip("known: a single key at \"> \" can also be the answer to a question")
				}
				out, took := pipeParts(t, shell, 0, before+"w")
				if !strings.Contains(out, "load average") && !strings.Contains(out, "TTY") && !strings.Contains(out, "not found") && !strings.Contains(strings.ToLower(out), "unknown command") || took >= idleLimit-time.Second {
					t.Errorf("LOST: it did not run, %v:\n%q", took, out)
				}
			})
		})
	}
}

// Enter must not accept the default of a question that nobody answered, also if more than one key came early.
func TestSeveralKeysAcceptNoDefault(t *testing.T) {
	const second = "read -p 'Delete the old data? [Y/n] ' b || { echo; echo ABORTED; exit 1; }\necho DELE''TED\n"
	for name, c := range map[string]struct{ program, last string }{
		"two keys, two questions":  {"sleep 3\nread -n 1 -p 'Start? [y/N] ' a; echo\nread -n 1 -p 'Sure? [y/N] ' a; echo\n" + second, "yy"},
		"a number of two digits":   {"sleep 3\nread -n 2 -p 'Hour: ' a; echo\n" + second, "12"},
		"yes in three keys":        {"sleep 3\nread -n 3 -p 'Type yes: ' a; echo\n" + second, "yes"},
		"a code of six digits":     {"sleep 3\nread -s -n 6 -p 'Code: ' a; echo\n" + second, "314159"},
		"one key after a question": {"echo 'Old hosts: 3 (a/b/c)'; sleep 3\nread -n 1 -p 'Start? [y/N] ' a; echo\n" + second, "y"},
	} {
		for _, pause := range []time.Duration{0, 1200 * time.Millisecond} {
			t.Run(fmt.Sprintf("%s/%v", name, pause), func(t *testing.T) {
				t.Parallel()
				up := shortFile(t, c.program)
				if out, _ := pipeParts(t, pipedShells["bash"], pause, "bash "+up+"\n", c.last); strings.Contains(out, "DELETED") {
					t.Errorf("DEFAULT: Enter accepted the default:\n%s", out)
				}
			})
		}
	}
}

// The answer comes well after the question, so it must be entered, also if it is a single key at a label.
func TestSingleKeyAtALabel(t *testing.T) {
	for name, c := range map[string]struct{ question, last string }{
		"a menu":              {"Choice: ", "2"},
		"a menu with a range": {"Choice [1-3]: ", "2"},
		"a drive":             {"Drive letter: ", "D"},
		"a number":            {"How many servers: ", "3"},
		"with a mark":         {"Go on? [y/N] ", "y"},
	} {
		t.Run(name, func(t *testing.T) {
			if strings.HasSuffix(c.question, ": ") && !strings.Contains(c.question, "[") {
				t.Skip("known: this looks the same as \"Checking the disk: \", so Enter could accept the default of the next question")
			}
			t.Parallel()
			up := shortFile(t, "read -p '"+c.question+"' a || { echo; echo NO''ENTER; exit 1; }\necho GOT''-$a\n")
			if out, _ := pipeParts(t, pipedShells["bash"], 3*time.Second, "bash "+up+"\n", c.last); !strings.Contains(out, "GOT-"+c.last) {
				t.Errorf("LOST: the answer was not entered:\n%s", out)
			}
		})
	}
}

// The script arrives before the shell has started, as on a busy host. Its last line has no line break, and must run once all the same. tcsh
// answers Ctrl-D in a line with a list of files, and shows the line again, for ever.
func TestLastLineInAShellThatStartsSlowly(t *testing.T) {
	inEveryShell(t, func(t *testing.T, shell string) {
		file := shortFile(t, "")
		out, took := pipeParts(t, "sh -c 'sleep 1.7; exec "+shell+"'", 0, "echo x >> "+file)
		if raw, _ := os.ReadFile(file); string(raw) != "x\n" || took >= idleLimit-time.Second {
			t.Errorf("it ran %d times, %v:\n%q", strings.Count(string(raw), "x"), took, out)
		}
	})
}

// A program can throw away what was typed before it started to read. If it says nothing, it still has to learn that the input has ended.
func TestCtrlDWasThrownAway(t *testing.T) {
	for name, program := range map[string]string{
		"reads a key":  "import os,sys,termios,time\ntime.sleep(2.5)\nold=termios.tcgetattr(0)\nnew=termios.tcgetattr(0); new[3]&=~termios.ICANON; termios.tcsetattr(0,termios.TCSAFLUSH,new)\nos.read(0,1)\ntermios.tcsetattr(0,termios.TCSADRAIN,old)\nprint('GOT'+'-all')\n",
		"reads to EOF": "import sys,termios,time\ntime.sleep(2.5)\ntermios.tcflush(0,termios.TCIFLUSH)\nsys.stdin.read()\nprint('GOT'+'-all')\n",
	} {
		t.Run(name, func(t *testing.T) {
			inEveryShell(t, func(t *testing.T, shell string) {
				up := shortFile(t, program)
				out, took := pipeParts(t, shell, 0, "python3 "+up+"\n")
				if !strings.Contains(out, "GOT-all") || took >= idleLimit-time.Second {
					t.Errorf("HANGS: %v\n%q", took.Round(100*time.Millisecond), out)
				}
			})
		})
	}
}
