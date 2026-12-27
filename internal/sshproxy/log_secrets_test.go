package sshproxy

import (
	"fmt"
	"io"
	"math/rand/v2"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"testing"
	"time"
)

// timings is how many random timings each case gets. SLIPRAIL_TEST_TIMINGS raises it.
func timings(usual int) uint64 {
	if n, err := strconv.Atoi(os.Getenv("SLIPRAIL_TEST_TIMINGS")); err == nil {
		return uint64(n)
	}
	return uint64(usual)
}

const ubuntuShells = "slp-shells:latest" // Ubuntu 24.04 with bash 5.2, zsh 5.9, fish, tcsh and dash

func anyShell(t *testing.T, shell string, files map[string]string) *realShell {
	t.Helper()
	write := func(r *realShell) *realShell {
		for name, text := range files {
			if err := os.WriteFile(filepath.Join(r.dir, name), []byte(text), 0o600); err != nil {
				t.Fatal(err)
			}
		}
		return r
	}
	switch shell {
	case "linux":
		return inContainer(t, linuxBash, asFiles(files), newBash)
	case "ash":
		return inContainer(t, "alpine:3", asFiles(files), "sh -i")
	case "ubuntu dash":
		return inContainer(t, ubuntuShells, asFiles(files), "dash -i")
	case "fish":
		return inContainer(t, ubuntuShells, asFiles(files), `TERM=xterm-256color fish --no-config -C "function fish_prompt; printf 'ready\$ '; end"`)
	case "dash":
		return write(startRealShell(t, "dash", "-i"))
	case "tcsh":
		return write(startRealShell(t, "sh", "-c", `echo "set prompt='ready$ '" > .tcshrc; exec tcsh -i`))
	case "zsh without marks":
		return write(startRealShell(t, "sh", "-c", `printf '%s\n' "unset zle_bracketed_paste; PS1='ready$ '" > .zshrc; ZDOTDIR=. exec zsh -d -i`))
	}
	return shellWithFiles(t, shell, files)
}

func (r *realShell) shows(text string) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	return strings.Contains(r.output.String(), text)
}

func (r *realShell) stall(seed uint64) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.pieces = nil
	if seed > 0 {
		r.pieces = rand.New(rand.NewPCG(seed, 25))
	}
}

func entries(log earlyLog) string {
	got := []string{}
	for _, row := range log.rows {
		got = append(got, row.Command)
	}
	return strings.Join(got, " | ")
}

const (
	reviewAsk = "sleep 1.2; read -s -p 'Password: ' x; echo; echo got ${#x}"
	reviewOTP = "printf 'Code: '; read -n 6 x; echo; echo done"
)

func pastePassword(t *testing.T, r *realShell, run string) {
	t.Helper()
	if runtime.GOOS == "darwin" && r.local {
		t.Skip("the terminals of macOS can show text that was typed early again, whatever Sliprail does")
	}
	rowsPlay(r, run+" ask\rhunter2\r")
	r.waitFor("got 7", 1)
	r.waitForPrompt()
	log := earlyShell(t, r)
	if r.shows("hunter2") {
		t.Errorf("ECHO: the password is on the screen, and so in the recording. The log has %s", entries(log))
	}
	if log.holds("hunter2") {
		t.Errorf("LEAK: the password is in the log: %s", entries(log))
	}
}

// a shell with a line editor, on a host that stalls while a line that was typed early is drawn. A password is pasted later.
func TestPasswordAfterAStall(t *testing.T) {
	for _, shell := range []string{"bash", "zsh", "zsh without marks", "tcsh", "linux", "ash", "fish"} {
		for seed := range timings(2) {
			t.Run(fmt.Sprintf("%s/%d", shell, seed), func(t *testing.T) {
				t.Parallel()
				r := anyShell(t, shell, map[string]string{"ask": reviewAsk})
				run := map[bool]string{true: "sh", false: "bash"}[shell == "ash"]
				rowsPlay(r, "echo hi\r", "PROMPT")
				r.stall(seed + 1)
				rowsPlay(r, "sleep 0.4\r", "echo one\r", "WAIT 1s", "PROMPT")
				r.stall(0)
				rowsPlay(r, "echo two\r", "PROMPT")
				pastePassword(t, r, run)
			})
		}
	}
}

// from a shell without a line editor into one that has one, with the same prompt, and back.
func TestPasswordInANestedShell(t *testing.T) {
	const same = "PS1='ready$ ' PROMPT='ready$ ' "
	for name, c := range map[string]struct {
		shell string
		steps []string
	}{
		"dash, bash 3.2":           {"dash", []string{same + "bash --noprofile --norc -i\r"}},
		"dash, zsh":                {"dash", []string{same + "zsh -f -i\r"}},
		"dash, zsh without marks":  {"dash", []string{same + "zsh -f -i\r", "PROMPT", "unset zle_bracketed_paste\r"}},
		"dash, tcsh":               {"dash", []string{"echo \"set prompt='ready$ '\" > .tcshrc\r", "PROMPT", "tcsh -i\r"}},
		"dash, bash 5.2":           {"ubuntu dash", []string{same + "bash --noprofile --norc -i\r"}},
		"bash 3.2, dash, bash 3.2": {"bash", []string{same + "dash -i\r", "PROMPT", "true 1\rtrue 2\rtrue 3\r", "WAIT 500ms", "PROMPT", "exit\r"}},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			r := anyShell(t, c.shell, map[string]string{"ask": reviewAsk})
			rowsPlay(r, "true 1\rtrue 2\rtrue 3\r", "WAIT 500ms", "PROMPT")
			rowsPlay(r, c.steps...)
			rowsPlay(r, "WAIT 700ms", "PROMPT", "echo two\r", "WAIT 200ms", "PROMPT")
			pastePassword(t, r, "bash")
		})
	}
}

// a program has read a few keys and shown them, which is not a sign of a shell without a line editor.
func TestPasswordAfterAProgramThatReadsKeys(t *testing.T) {
	for _, shell := range []string{"bash", "zsh", "zsh without marks", "tcsh", "linux"} {
		t.Run(shell, func(t *testing.T) {
			t.Parallel()
			r := anyShell(t, shell, map[string]string{"ask": reviewAsk, "otp": reviewOTP})
			rowsPlay(r, "echo hi\r", "PROMPT", "bash otp\r")
			r.waitFor("Code: ", 1)
			rowsPlay(r, "WAIT 200ms", "314159", "PROMPT", "WAIT 200ms", "echo two\r", "PROMPT")
			pastePassword(t, r, "bash")
		})
	}
}

// ordinary programs that read keys. The next command must be in the log as it is, without an alert, and no key of the program.
func TestKeysForAProgram(t *testing.T) {
	long := strings.Repeat("a line of text\n", 200)
	for name, c := range map[string]struct {
		script string
		see    string
		keys   []string
	}{
		"six digits":            {reviewOTP, "Code: ", []string{"3", "1", "4", "1", "5", "9"}},
		"two single keys":       {"echo Go on; read -n 1 a; echo; read -n 1 b; echo; echo done", "Go on", []string{"y", "n"}},
		"a menu in a loop":      {"while read -n 1 -p 'Choice: ' a && [ $a != q ]; do echo; done; echo; echo done", "Choice: ", []string{"1", "2", "q"}},
		"a menu below its list": {"echo '1) start 2) stop q) quit'; while read -n 1 a && [ $a != q ]; do echo; done; echo; echo done", "quit", []string{"1", "2", "q"}},
		"more":                  {"more long", "a line", []string{" ", " ", "q"}},
		"less -X":               {"less -X long", "a line", []string{" ", "j", "j", "q"}},
		"more, a search":        {"more long", "a line", []string{"/", "t", "e", "x", "t", "\r", "q"}},
	} {
		for _, shell := range []string{"bash", "zsh", "zsh without marks", "tcsh", "dash", "linux"} {
			t.Run(name+"/"+shell, func(t *testing.T) {
				t.Parallel()
				if shell == "linux" && strings.HasPrefix(name, "less") {
					t.Skip("not in the image")
				}
				r := anyShell(t, shell, map[string]string{"menu": c.script, "long": long})
				rowsPlay(r, "echo hi\r", "PROMPT", "bash menu\r")
				r.waitFor(c.see, 1)
				time.Sleep(300 * time.Millisecond)
				for _, key := range c.keys {
					rowsPlay(r, key, "WAIT 120ms")
				}
				rowsPlay(r, "PROMPT", "WAIT 200ms", "touch made\r", "WAIT 300ms", "PROMPT")
				log := earlyShell(t, r)
				got := entries(log)
				unclear := name == "six digits" || name == "more, a search" // keys that the terminal shows can be for the shell
				if !unclear && (!strings.HasSuffix(got, "| touch made") || log.alerts() > 0) || !strings.Contains(got, "touch made") {
					t.Errorf("NEEDLESS: %d alerts, and the log has %s", log.alerts(), got)
				}
				if log.holds("314159") {
					t.Errorf("LEAK: %s", got)
				}
			})
		}
	}
}

// farHost delays the keys, as a network does. Whatever the host writes in the meantime comes before its answer.
type farHost struct {
	keys chan farKeys
}

type farKeys struct {
	at   time.Time
	data []byte
}

func newFarHost(to io.Writer, delay time.Duration) farHost {
	f := farHost{make(chan farKeys, 1000)}
	go func() {
		for k := range f.keys {
			time.Sleep(time.Until(k.at.Add(delay)))
			_, _ = to.Write(k.data)
		}
	}()
	return f
}

func (f farHost) Write(data []byte) (int, error) {
	f.keys <- farKeys{time.Now(), append([]byte(nil), data...)}
	return len(data), nil
}

// a job in the background writes while someone presses Enter at an empty prompt, or after a command. That is output, and not a command.
func TestEnterWhileAJobWrites(t *testing.T) {
	for _, line := range []string{"", "true"} {
		for _, shell := range []string{"bash", "zsh", "dash", "tcsh", "linux", "ash"} {
			for _, delay := range []time.Duration{0, 150 * time.Millisecond} {
				t.Run(fmt.Sprintf("%q/%s/%v", line, shell, delay), func(t *testing.T) {
					t.Parallel()
					r := anyShell(t, shell, map[string]string{"env": "DB_PASSWORD=hunter2\n", "job": "for i in 1 2 3 4 5 6 7 8 9 10 11 12; do sleep 0.6; cat env; done"})
					rowsPlay(r, "echo hi\r", "PROMPT")
					if delay > 0 {
						r.stdin = newFarHost(r.stdin, delay)
					}
					rowsPlay(r, "sh job &\r", "WAIT 600ms")
					random := rand.New(rand.NewPCG(uint64(delay), 3))
					for range 10 {
						rowsPlay(r, line+"\r")
						time.Sleep(delay + time.Duration(random.IntN(450))*time.Millisecond)
					}
					rowsPlay(r, "WAIT 1500ms")
					if log := earlyShell(t, r); log.holds("hunter2") {
						t.Errorf("LEAK: output is in the log as a command: %s", entries(log))
					}
				})
			}
		}
	}
}

// a job writes right behind a line that is still open, and then someone presses Enter.
func TestEnterAfterAJobHasWritten(t *testing.T) {
	for name, output := range map[string]string{"with a line break": "DB_PASSWORD=hunter2\n", "without a line break": "DB_PASSWORD=hunter2", "and goes back": "DB_PASSWORD=hunter2\b\b\b\b"} {
		for _, shell := range []string{"bash", "zsh", "dash", "tcsh", "linux", "ash"} {
			t.Run(name+"/"+shell, func(t *testing.T) {
				t.Parallel()
				r := anyShell(t, shell, map[string]string{"env": output, "job": "sleep 1.2; cat env"})
				rowsPlay(r, "echo hi\r", "PROMPT", "sh job &\r", "WAIT 500ms", "true", "WAIT 1500ms", "\r", "WAIT 500ms", "echo end\r", "WAIT 500ms")
				if log := earlyShell(t, r); log.holds("hunter2") {
					t.Errorf("LEAK: output is in the log as a command: %s", entries(log))
				}
			})
		}
	}
}

// only Enter, at prompts that change by themselves. The log must have nothing for it.
func TestEnterAtAPromptThatChanges(t *testing.T) {
	for name, setup := range map[string]string{
		"a clock at the right edge":    "RPROMPT='%D{%H:%M:%S.%6.}'",
		"a new text at the right edge": "zle-line-finish() { RPROMPT='[took 3s]'; zle reset-prompt; }; zle -N zle-line-finish",
		"a clock in the prompt":        "zle-line-finish() { PROMPT='%D{%H:%M:%S} ready$ '; zle reset-prompt; PROMPT='ready$ '; }; zle -N zle-line-finish",
		"a short prompt after Enter":   "zle-line-finish() { PROMPT='$ '; zle reset-prompt; PROMPT='ready$ '; }; zle -N zle-line-finish",
		"a suggestion":                 "zle-line-init() { POSTDISPLAY='echo from-history'; region_highlight=('0 40 fg=8'); zle -R; }; zle -N zle-line-init",
		"a plain suggestion":           "zle-line-init() { POSTDISPLAY='echo from-history'; zle -R; }; zle -N zle-line-init",
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			r := anyShell(t, "zsh", nil)
			rowsPlay(r, "echo hi\r", "PROMPT", setup+"\r", "WAIT 600ms")
			for range 5 {
				rowsPlay(r, "\r", "WAIT 400ms")
			}
			log := earlyShell(t, r)
			if strings.Contains(strings.ReplaceAll(entries(log), setup, ""), "from-history") {
				t.Errorf("WRONG: a suggestion that nobody took is in the log: %s", entries(log))
			}
			if !strings.HasSuffix(name, "suggestion") && (len(log.rows) != 2 || log.alerts() > 0) { // a suggestion looks like a line that ran
				t.Errorf("NEEDLESS: %d alerts, and the log has %s", log.alerts(), entries(log))
			}
		})
	}
}

// someone presses Enter while a command runs that shows an old session. What is in it did not run now.
func TestEnterBeforeATranscript(t *testing.T) {
	plain := "ready$ mysql -u root -phunter2\r\nwelcome\r\nready$ exit\r\n"
	marks := "\x1b[?2004hready$ mysql -u root -phunter2\r\n\x1b[?2004l\rwelcome\r\n\x1b[?2004hready$ exit\r\n\x1b[?2004l\r"
	for name, old := range map[string]string{"plain": plain, "from script(1)": marks, "from zsh": strings.ReplaceAll(marks, "\r\n\x1b[?2004l\r", "\x1b[?2004l\r\r\n")} {
		for _, shell := range []string{"bash", "zsh", "dash", "linux"} {
			for _, enter := range []bool{false, true} {
				t.Run(fmt.Sprintf("%s/%s/enter %v", name, shell, enter), func(t *testing.T) {
					t.Parallel()
					r := anyShell(t, shell, map[string]string{"old": old})
					rowsPlay(r, "echo hi\r", "PROMPT", "sleep 1; cat old\r", "WAIT 300ms")
					if enter {
						rowsPlay(r, "\r")
					}
					rowsPlay(r, "WAIT 1500ms", "PROMPT", "echo end\r", "PROMPT")
					log := earlyShell(t, r)
					if log.holds("hunter2") {
						t.Errorf("LEAK: %s", entries(log))
					} else if log.alerts() > 0 && !enter { // with an early Enter, a line in the transcript looks like one that ran
						t.Errorf("NEEDLESS: %d alerts, and the log has %s", log.alerts(), entries(log))
					}
				})
			}
		}
	}
}

// a shell puts an earlier command on the next line, and Enter comes before Sliprail has seen it.
func TestRecalledLineThatRunsEarly(t *testing.T) {
	for name, c := range map[string]struct {
		shells []string
		before []string
		keys   []string
		ran    string
		times  int
	}{
		"histverify":           {[]string{"bash", "linux"}, []string{"shopt -s histverify; set -H\r", "echo x >> made\r", "true\r"}, []string{"!echo\r", "\r"}, "echo x >> made", 2},
		"histverify in zsh":    {[]string{"zsh"}, []string{"setopt histverify banghist\r", "echo x >> made\r", "true\r"}, []string{"!echo\r", "\r"}, "echo x >> made", 2},
		"Ctrl-O":               {[]string{"bash", "zsh", "linux"}, []string{"true 1\r", "echo x >> made\r"}, []string{"\x1b[A\x1b[A", "WAIT 400ms", "\x0f", "\r"}, "echo x >> made", 2},
		"Escape q in zsh":      {[]string{"zsh", "zsh without marks"}, []string{"true\r"}, []string{"echo x >> made", "WAIT 200ms", "\x1bq", "WAIT 200ms", "echo hi\r", "\r"}, "echo x >> made", 1},
		"print -z twice":       {[]string{"zsh", "zsh without marks"}, []string{"a=x\r"}, []string{"print -z \"echo y$a >> made\"; print -z \"echo z$a >> made\"\r", "\r", "\r"}, "x >> made", 2},
		"print -z, same again": {[]string{"zsh"}, []string{"again() { print -z \"${1:-again} x\"; echo x >> made; }\r"}, []string{"again\r", "\r"}, "again x", 1},
	} {
		for _, shell := range c.shells {
			for _, hold := range []string{"0s", "400ms", "900ms"} {
				t.Run(fmt.Sprintf("%s/%s/%s", name, shell, hold), func(t *testing.T) {
					t.Parallel()
					r := anyShell(t, shell, nil)
					for _, step := range c.before {
						rowsPlay(r, step, "WAIT 100ms", "PROMPT")
					}
					for i, step := range c.keys {
						if i == len(c.keys)-c.times || c.times == 2 && i == len(c.keys)-2 {
							playHeld(r, []string{"HOLD " + hold})
						}
						rowsPlay(r, step)
					}
					rowsPlay(r, "WAIT 2s", "\x03", "WAIT 300ms", "PROMPT", "cat made\r", "WAIT 300ms", "PROMPT")
					log := earlyShell(t, r)
					logged := 0
					for _, row := range log.rows {
						if strings.Contains(row.Command, c.ran) {
							logged++
						}
					}
					if shell != "linux" {
						raw, _ := os.ReadFile(filepath.Join(r.dir, "made"))
						if n := strings.Count(string(raw), "x\n"); n < c.times {
							t.Skipf("INVALID: it ran %d times", n)
						}
					}
					if logged < c.times && log.alerts() == 0 {
						t.Errorf("SILENT: it ran %d times, but the log has it %d times, without an alert: %s", c.times, logged, entries(log))
					}
				})
			}
		}
	}
}

// the same if typing began before the text came, so that only what is to the left of the line at Enter counts.
func TestSecretTypedBeforeTextThatEndsLikeThePrompt(t *testing.T) {
	for name, c := range map[string]struct{ prompt, text string }{
		"a client, short prompt": {"> ", "Vault-prod> "},
		"words, short prompt":    {"> ", "Connect to the vault > "},
		"a client, usual prompt": {"ready$ ", "Vault-prod> "},
		"nothing, short prompt":  {"> ", "Connecting... "},
	} {
		for _, shell := range []string{"dash", "bash", "zsh"} {
			t.Run(name+"/"+shell, func(t *testing.T) {
				t.Parallel()
				r := anyShell(t, shell, map[string]string{"ask": "printf '" + c.text + "'; sleep 1.5; echo; read -s -p 'Password: ' x; echo; echo got ${#x}"})
				rowsPlay(r, "echo hi\r", "PROMPT", "PS1='"+c.prompt+"'\r", "WAIT 400ms", "echo a\r", "WAIT 300ms", "echo b\r", "WAIT 300ms")
				r.stdin = newFarHost(r.stdin, 500*time.Millisecond)
				rowsPlay(r, "bash ask\r", "WAIT 350ms", "hunter2\r") // it gets there half a second after the text, but before Sliprail has seen the text
				r.waitFor("got 7", 1)
				rowsPlay(r, "WAIT 900ms", "echo end\r", "WAIT 1700ms")
				if log := earlyShell(t, r); log.holds("hunter2") {
					t.Errorf("LEAK: %s", entries(log))
				}
			})
		}
	}
}

// each line of a paste must have an entry, or there must be an alert, in every shell and with a host that stalls.
func TestEveryLineHasAnEntry(t *testing.T) {
	pastes := []string{"true 1\rtrue 2\rtrue 3\rtrue 4\r", "echo a\r\recho b\recho c\recho d\r", "sleep 0.4\recho b\rsleep 0.7\recho d\r", "\recho a\recho b\r\r\recho c\recho d\r"}
	for _, shell := range []string{"bash", "zsh", "zsh without marks", "tcsh", "dash", "linux", "ash", "fish"} {
		for seed := range timings(2) {
			t.Run(fmt.Sprintf("%s/%d", shell, seed), func(t *testing.T) {
				t.Parallel()
				r := anyShell(t, shell, nil)
				if seed%2 == 0 {
					rowsPlay(r, "echo hi\r", "PROMPT")
				}
				r.stall(seed + 1)
				rowsPlay(r, pastes[seed/2%4], "WAIT 1500ms", "PROMPT")
				log := earlyShell(t, r)
				n := len(log.rows)
				if seed%2 == 0 {
					n--
				}
				if n < 4 && log.alerts() == 0 {
					t.Errorf("SILENT: %d entries for %q: %s", n, pastes[seed/2%4], entries(log))
				}
			})
		}
	}
}

// someone types a line while a command runs, and presses Enter at about the time that the prompt comes. A shell with a line editor
// shows the line again after its prompt, but the host stalls. That must not make it a shell without one for the rest of the session.
func TestPasswordAfterALineTypedEarly(t *testing.T) {
	for _, shell := range []string{"bash", "zsh", "zsh without marks", "tcsh", "linux", "ash", "fish"} {
		for seed := range timings(3) {
			t.Run(fmt.Sprintf("%s/%d", shell, seed), func(t *testing.T) {
				t.Parallel()
				r := anyShell(t, shell, map[string]string{"ask": reviewAsk})
				run := map[bool]string{true: "sh", false: "bash"}[shell == "ash"]
				random := rand.New(rand.NewPCG(seed, 26))
				rowsPlay(r, "echo hi\r", "PROMPT")
				r.stall(seed + 1)
				rowsPlay(r, "sleep 0.6\r", "WAIT 150ms", "echo one", fmt.Sprintf("WAIT %dms", 150+random.IntN(500)), "\r", "WAIT 1s", "PROMPT")
				r.stall(0)
				rowsPlay(r, "echo two\r", "PROMPT")
				pastePassword(t, r, run)
			})
		}
	}
}

// all in one paste, with no slow command before the one that asks, and the host stalls.
func TestPasswordInAStalledPaste(t *testing.T) {
	for _, shell := range []string{"bash", "zsh without marks", "tcsh", "linux", "ash"} {
		for seed := range timings(3) {
			t.Run(fmt.Sprintf("%s/%d", shell, seed), func(t *testing.T) {
				t.Parallel()
				r := anyShell(t, shell, map[string]string{"ask": reviewAsk})
				run := map[bool]string{true: "sh", false: "bash"}[shell == "ash"]
				rowsPlay(r, "echo hi\r", "PROMPT")
				r.stall(seed + 1)
				pastePassword(t, r, "echo a\recho b\r"+run)
			})
		}
	}
}
