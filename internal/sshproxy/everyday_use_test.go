package sshproxy

import (
	"fmt"
	"math/rand/v2"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

// localShell starts a shell of this computer that shows "ready$ ", in more flavours than the other tests have.
func localShell(t *testing.T, shell string, files map[string]string) *realShell {
	t.Helper()
	var r *realShell
	switch shell {
	case "bash without marks": // as bash 4 and older
		r = startRealShell(t, "sh", "-c", `echo 'set enable-bracketed-paste off' > .inputrc; INPUTRC=$PWD/.inputrc exec bash --noprofile --norc -i`)
	case "fish":
		r = startRealShell(t, "sh", "-c", `exec fish --no-config -C "function fish_prompt; printf 'ready\$ '; end"`)
	case "zsh with suggestions": // what zsh-autosuggestions does
		r = startRealShell(t, "sh", "-c", `cat > .zshrc <<'EOF'
PS1='ready$ '
HISTSIZE=100
suggest() { POSTDISPLAY=; region_highlight=(); [[ -n $BUFFER ]] || return 0; local h=${history[(r)${(b)BUFFER}*]}; [[ -n $h ]] || return 0; POSTDISPLAY=${h#$BUFFER}; region_highlight=("$#BUFFER $(($#BUFFER+$#POSTDISPLAY)) fg=8"); }
zle -N zle-line-pre-redraw suggest
finish() { POSTDISPLAY=; region_highlight=(); zle -R }
zle -N zle-line-finish finish
EOF
ZDOTDIR=. exec zsh -d -i`)
	case "zsh with a right prompt":
		r = startRealShell(t, "sh", "-c", `printf '%s\n' "PS1='ready$ '" "RPROMPT='[%*]'" > .zshrc; ZDOTDIR=. exec zsh -d -i`)
	default:
		return anyShell(t, shell, files)
	}
	for name, text := range files {
		if err := os.WriteFile(filepath.Join(r.dir, name), []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return r
}

func onlyLinux(t *testing.T) {
	t.Helper()
	if runtime.GOOS != "linux" {
		t.Skip("needs the terminals and shells of Linux")
	}
}

// A job in the background writes once, after someone has pressed Enter at a recalled or completed line, and before the shell gets that key.
func TestOutputAfterARecalledLine(t *testing.T) {
	onlyLinux(t)
	const delay = 400 * time.Millisecond
	for name, keys := range map[string]string{"Up": "\x1b[A\x1b[A", "Tab": "cat alp\t", "Ctrl-R": "\x12alp", "typed": "cat alpha.txt"} {
		for _, shell := range []string{"bash", "bash without marks", "zsh", "fish"} {
			for seed := range timings(2) {
				t.Run(fmt.Sprintf("%s/%s/%d", name, shell, seed), func(t *testing.T) {
					t.Parallel()
					r := localShell(t, shell, map[string]string{"alpha.txt": "a\n", "env": "DB_PASSWORD=hunter2\n", "job": "sleep 3; cat env"})
					rowsPlay(r, "cat alpha.txt\r", "PROMPT")
					r.stdin = newFarHost(r.stdin, delay)
					r.typeKeys("sh job &\r")
					output := time.Now().Add(delay + 3*time.Second)
					rowsPlay(r, "WAIT 900ms", keys)
					time.Sleep(time.Until(output.Add(-time.Duration(100+100*(seed%3)) * time.Millisecond)))
					rowsPlay(r, "\r", "WAIT 2s")
					log := earlyShell(t, r)
					if log.holds("hunter2") {
						t.Errorf("LEAK: output is in the log as a command: %s", entries(log))
					}
				})
			}
		}
	}
}

// The output of a job in the background ends without a line break, as that of curl often does. Then someone presses Enter.
func TestEnterAfterOutputWithoutALineBreak(t *testing.T) {
	onlyLinux(t)
	for name, keys := range map[string][]string{"only Enter": {"\r"}, "Enter twice": {"\r", "\r"}, "a command": {"true\r"}, "Up": {"\x1b[A", "WAIT 200ms", "\r"}} {
		for _, shell := range []string{"bash", "bash without marks", "zsh", "zsh without marks", "tcsh", "dash", "fish"} {
			t.Run(name+"/"+shell, func(t *testing.T) {
				t.Parallel()
				r := localShell(t, shell, map[string]string{"job": "sleep 1; printf '{\"token\":\"hunter2\"}'"})
				rowsPlay(r, "echo hi\r", "PROMPT", "sh job &\r", "WAIT 1700ms")
				rowsPlay(r, keys...)
				rowsPlay(r, "WAIT 800ms", "echo end\r", "WAIT 500ms")
				if log := earlyShell(t, r); log.holds("hunter2") {
					t.Errorf("LEAK: output is in the log as a command: %s", entries(log))
				}
			})
		}
	}
}

// The paste arrives in two packets, at every place where it can be cut. If the password comes in a packet of its own, a few milliseconds after
// Enter, the terminal shows it, with or without Sliprail. It must still not be in the log.
func TestPasswordInTwoPackets(t *testing.T) {
	onlyLinux(t)
	const paste = "bash ask\rhunter2\r"
	for _, shell := range []string{"bash", "bash without marks", "zsh", "zsh without marks", "tcsh", "fish"} {
		for _, cut := range []int{4, 8, 9, 10, 13, 16} {
			for seed := range timings(1) {
				t.Run(fmt.Sprintf("%s/cut %d/%d", shell, cut, seed), func(t *testing.T) {
					t.Parallel()
					r := localShell(t, shell, map[string]string{"ask": reviewAsk})
					rowsPlay(r, "echo hi\r", "PROMPT")
					r.typeKeys(paste[:cut])
					r.typeKeys(paste[cut:])
					r.waitFor("got 7", 1)
					r.waitForPrompt()
					log := earlyShell(t, r)
					if cut < strings.Index(paste, "hunter2") && r.shows("unter2") {
						t.Errorf("ECHO: %s", entries(log))
					}
					if log.holds("hunter2") {
						t.Errorf("LEAK: %s", entries(log))
					}
				})
			}
		}
	}
}

// One paste goes from a shell without a line editor into one that has one, with the same prompt.
func TestPasswordInOnePasteThroughANestedShell(t *testing.T) {
	onlyLinux(t)
	for name, nested := range map[string]string{
		"bash":               "PS1='ready$ ' bash --noprofile --norc -i",
		"bash without marks": "INPUTRC=$PWD/rc PS1='ready$ ' bash --noprofile --norc -i",
		"zsh":                "PS1='ready$ ' zsh -f -i",
	} {
		for _, lines := range []string{"true 1\rtrue 2\r", "true 1\r"} {
			t.Run(fmt.Sprintf("%s/%d", name, len(lines)), func(t *testing.T) {
				if name == "bash without marks" {
					t.Skip("known: nothing on the screen tells the two shells apart")
				}
				t.Parallel()
				r := localShell(t, "dash", map[string]string{"ask": reviewAsk, "rc": "set enable-bracketed-paste off\n"})
				rowsPlay(r, "echo hi\r", "PROMPT", lines+nested+"\rtrue 3\rbash ask\rhunter2\r")
				r.waitFor("got 7", 1)
				rowsPlay(r, "WAIT 500ms")
				log := earlyShell(t, r)
				if r.shows("hunter2") {
					t.Errorf("ECHO: %s", entries(log))
				}
				if log.holds("hunter2") {
					t.Errorf("LEAK: %s", entries(log))
				}
			})
		}
	}
}

// The same paste in tmux.
func TestPasswordPastedInTmux(t *testing.T) {
	onlyLinux(t)
	for _, inner := range []string{"bash --noprofile --norc -i", "dash -i", "zsh -f -i"} {
		for _, parts := range [][]string{{"bash ask\rhunter2\r"}, {"bash ask\r", "hunter2\r"}} {
			t.Run(fmt.Sprintf("%s/%d", inner[:4], len(parts)), func(t *testing.T) {
				t.Parallel()
				r := localShell(t, "bash", map[string]string{"ask": reviewAsk})
				rowsPlay(r, "echo hi\r", "PROMPT", "tmux -L "+filepath.Base(r.dir)+" -f /dev/null new \"PS1='ready$ ' "+inner+"\"\r", "WAIT 2s", "echo a\r", "WAIT 500ms", "echo b\r", "WAIT 500ms")
				for _, part := range parts {
					r.typeKeys(part)
				}
				rowsPlay(r, "WAIT 3s")
				log := earlyShell(t, r)
				if log.holds("hunter2") {
					t.Errorf("LEAK: %s", entries(log))
				}
				if r.shows("hunter2") {
					t.Logf("ECHO: on the screen (dash echoes by itself)")
				}
			})
		}
	}
}

// Everyday use: type, Tab, Up, Ctrl-R and Enter quickly, on a link with a delay. A hook of the shell notes what really ran.
func TestEverydayUse(t *testing.T) {
	onlyLinux(t)
	hooks := map[string]string{
		"bash":                    `trap 'echo "$BASH_COMMAND" >> ran' DEBUG`,
		"bash without marks":      `trap 'echo "$BASH_COMMAND" >> ran' DEBUG`,
		"zsh":                     `preexec() { print -r -- $1 >> ran }`,
		"zsh with suggestions":    `preexec() { print -r -- $1 >> ran }`,
		"zsh with a right prompt": `preexec() { print -r -- $1 >> ran }`,
		"fish":                    `function hook --on-event fish_preexec; echo $argv >> ran; end`,
	}
	clean := func(line string) string {
		for _, note := range []string{mismatchedNote, confirmedNote, mixedNote, goesOnNote} {
			line = strings.TrimSuffix(line, note)
		}
		return squeeze(line)
	}
	for shell, hook := range hooks {
		for _, delay := range []int{0, 20, 100, 250} {
			for seed := range timings(2) {
				t.Run(fmt.Sprintf("%s/%d/%d", shell, delay, seed), func(t *testing.T) {
					t.Parallel()
					r := localShell(t, shell, map[string]string{"alpha.txt": "a\n", "beta.txt": "b\n", "gamma.txt": "c\n"})
					rowsPlay(r, "echo one\r", "PROMPT", hook+"\r", "WAIT 300ms", "PROMPT", "echo start\r", "WAIT 200ms", "PROMPT")
					r.stdin = newFarHost(r.stdin, time.Duration(delay)*time.Millisecond)
					random := rand.New(rand.NewPCG(seed, uint64(delay)))
					pause := func(from, to int) { time.Sleep(time.Duration(from+random.IntN(to-from)) * time.Millisecond) }
					for i := range 9 {
						var keys []string
						switch random.IntN(8) {
						case 0, 1, 2:
							for _, key := range fmt.Sprintf("echo line %d", i) {
								keys = append(keys, string(key))
							}
						case 3, 4:
							word := []string{"cat alp", "cat bet", "cat gam"}[random.IntN(3)]
							for _, key := range word {
								keys = append(keys, string(key))
							}
							keys = append(keys, "\t")
						case 5, 6:
							for range 1 + random.IntN(3) {
								keys = append(keys, "\x1b[A")
							}
						case 7:
							if random.IntN(2) == 0 {
								keys = []string{"\x12", "l", "i", "n"}
							}
						}
						for _, key := range append(keys, "\r") {
							r.typeKeys(key)
							pause(15, 80)
						}
						if random.IntN(2) == 0 {
							pause(delay+150, delay+500)
						}
					}
					rowsPlay(r, "WAIT 1500ms")
					log := earlyShell(t, r)
					raw, _ := os.ReadFile(filepath.Join(r.dir, "ran"))
					have := map[string]int{}
					extra := 0
					for _, row := range log.rows[min(2, len(log.rows)):] { // without the hook
						have[clean(row.Command)]++
						extra++
					}
					ran, missing := 0, []string{}
					for _, line := range strings.Split(strings.TrimSpace(string(raw)), "\n") {
						if line = squeeze(line); line == "" || strings.HasPrefix(line, squeeze(hook)[:12]) {
							continue
						}
						ran++
						if have[line] > 0 {
							have[line]--
							extra--
						} else {
							missing = append(missing, line)
						}
					}
					fmt.Printf("EVERYDAY\t%s\t%d\tran=%d\tmissing=%d\textra=%d\talerts=%d\tsilent=%v\n", shell, delay, ran, len(missing), extra, log.alerts(), len(missing) > extra)
					if len(missing) > 0 && log.alerts() == 0 {
						t.Errorf("SILENT: %q is not in the log, and there is no alert: %s", missing, entries(log))
					}
				})
			}
		}
	}
}

// fish writes out an abbreviation at the space after it. The log must have the command, or raise an alert.
func TestAbbreviationIsInTheLog(t *testing.T) {
	onlyLinux(t)
	for abbreviation, full := range map[string]string{"k": "true kubectl", "g": "git", "gs": "git status"} {
		t.Run(abbreviation, func(t *testing.T) {
			t.Parallel()
			r := localShell(t, "fish", nil)
			rowsPlay(r, "abbr -a "+abbreviation+" "+full+"\r", "WAIT 300ms", "PROMPT")
			for _, key := range abbreviation + " payroll" {
				r.typeKeys(string(key))
				time.Sleep(40 * time.Millisecond)
			}
			rowsPlay(r, "\r", "WAIT 500ms", "PROMPT")
			log := earlyShell(t, r)
			t.Logf("the log has %s, with %d alerts", entries(log), log.alerts())
			if !log.has(full+" payroll") && log.alerts() == 0 {
				t.Errorf("SILENT: %s", entries(log))
			}
		})
	}
}

// A job in the background writes while someone is in the middle of a line. What the screen shows then is no proof of what was typed.
func TestEnterAfterOutputInsideALine(t *testing.T) {
	onlyLinux(t)
	for name, output := range map[string]string{"with a line break": "DB_PASSWORD=hunter2\n", "without one": "DB_PASSWORD=hunter2"} {
		for where, start := range map[string][]string{"at the prompt": {}, "at a question": {"bash ask\r", "WAIT 300ms"}} {
			for _, shell := range []string{"bash", "bash without marks", "zsh", "dash", "tcsh", "fish"} {
				t.Run(name+"/"+where+"/"+shell, func(t *testing.T) {
					t.Parallel()
					r := localShell(t, shell, map[string]string{"env": output, "job": "sleep 1.8; cat env", "ask": "read -p 'Region [None]: ' x; echo got $x"})
					rowsPlay(r, "echo hi\r", "PROMPT", "sh job &\r", "WAIT 500ms")
					rowsPlay(r, start...)
					rowsPlay(r, "tr", "WAIT 1700ms", "ue", "WAIT 300ms", "\r", "WAIT 500ms", "echo end\r", "WAIT 500ms")
					if log := earlyShell(t, r); log.holds("hunter2") {
						t.Errorf("LEAK: output is in the log: %s", entries(log))
					}
				})
			}
		}
	}
}

// The same with a line that was typed early, between the prompt and the line. A simulated host.
func TestOutputBeforeALineTypedEarly(t *testing.T) {
	t.Skip("not fixed: a theme can put more into the prompt, as in \"➜  repo git:(main) ✗ touch a1\", and that looks the same")
	log := earlyHost(t, "ready$ ", "KEYS:echo hi\r", "hi\r\nready$ ", "KEYS:./deploy\r", "KEYS:true\r", "\r\nready$ ", "DB_PASSWORD=hunter2", "true\r\n", "ready$ ", "WAIT:1600ms")
	log.show(t)
	if log.holds("hunter2") {
		t.Errorf("LEAK: %s", entries(log))
	}
}
