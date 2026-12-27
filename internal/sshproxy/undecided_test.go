package sshproxy

import (
	"errors"
	"fmt"
	"math/rand/v2"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/jusso-dev/sliprail/internal/pam"
)

// undecidedCase is one session. A step is keys, or PROMPT, SEE <text>, WAIT <time>, HOLD <time> (nothing that the host writes arrives
// until then), AFTER <text> (the cursor is after it), or TMUX, also with another shell in it.
type undecidedCase struct {
	shell string
	files map[string]string
	steps []string
	never string   // a secret that must not be in the log
	want  []string // must be in the log, or there must be an alert
	full  bool     // it must be in the log in any case, without alerts
}

func runUndecided(t *testing.T, cases map[string]undecidedCase) {
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			for _, step := range c.steps {
				if program, _, _ := strings.Cut(strings.TrimSpace(step), " "); strings.HasPrefix(program, "/") {
					needs(t, program)
				}
			}
			steps := findPrograms(t, c.steps)
			t.Parallel()
			var r *realShell
			switch c.shell {
			case "linux":
				r = inContainer(t, linuxBash, asFiles(c.files), newBash)
			case "ash":
				r = inContainer(t, "alpine:3", asFiles(c.files), "sh -i")
			default:
				r = shellWithFiles(t, c.shell, c.files)
			}
			for _, step := range steps {
				if text, ok := strings.CutPrefix(step, "HOLD "); ok {
					d, err := time.ParseDuration(text)
					if err != nil {
						t.Fatal(err)
					}
					r.mu.Lock()
					r.held = time.Now().Add(d)
					r.mu.Unlock()
				} else if text, ok := strings.CutPrefix(step, "AFTER "); ok {
					r.waitForCursorAfter(text)
				} else if step == "PROMPT" {
					r.waitForPrompt()
				} else if pane, ok := map[string]string{"TMUX": inTmux, "TMUX old bash": inTmuxOldBash, "TMUX zsh": inTmuxZsh, "TMUX bash 5.2": inTmuxNewBash}[step]; ok {
					r.play(pane)
				} else if text, ok := strings.CutPrefix(step, "SEE "); ok {
					r.waitFor(text, 1)
					time.Sleep(150 * time.Millisecond)
				} else if text, ok := strings.CutPrefix(step, "WAIT "); ok {
					d, err := time.ParseDuration(text)
					if err != nil {
						t.Fatal(err)
					}
					time.Sleep(d)
				} else {
					r.typeKeys(step)
					time.Sleep(60 * time.Millisecond)
				}
			}
			log := earlyShell(t, r)
			if c.never != "" && log.holds(c.never) {
				t.Errorf("LEAK: %q is in the log: %v, and in the events for the SIEM: %v", c.never, log.has(c.never), strings.Contains(log.siem, c.never))
			}
			for _, want := range c.want {
				if _, file, ok := strings.Cut(want, "touch "); ok && c.shell != "linux" && c.shell != "ash" {
					if _, err := os.Stat(filepath.Join(r.dir, file)); err != nil {
						t.Errorf("INVALID: %q did not run", want)
					}
				}
				found := log.has(want)
				if exact, ok := strings.CutPrefix(want, "="); ok { // the whole entry, with or without a note
					found = false
					for _, row := range log.rows {
						entry, _, _ := strings.Cut(row.Command, " [")
						found = found || entry == exact
					}
				}
				if !found && log.alerts() == 0 {
					t.Errorf("SILENT: %q is not in the log, and there is no alert", want)
				} else if !found && c.full {
					t.Errorf("LOST: %q is not in the log, with %d alerts", want, log.alerts())
				}
			}
			if c.full && log.alerts() > 0 {
				t.Errorf("LOST: %d needless alerts", log.alerts())
			}
		})
	}
}

const terraformVariables = `variable "db_password" {
  type      = string
  sensitive = true
}
variable "environment" { type = string }
variable "region" { type = string }
`

func TestSecretsAfterSimilarQuestions(t *testing.T) {
	hi := []string{"echo hi\r", "PROMPT"}
	with := func(steps ...string) []string { return append(append([]string{}, hi...), steps...) }
	const above = "echo 'Paste the API token:'; read -e -p '> ' x; echo got ${#x}"
	runUndecided(t, map[string]undecidedCase{
		// Hidden answers are kept now. The log gets one when its question becomes a "prompt".
		"a1 terraform, the real one": {shell: "bash", files: map[string]string{"main.tf": terraformVariables}, never: "hunter2",
			steps: with("export CHECKPOINT_DISABLE=1\r", "PROMPT", "$BIN/terraform plan\r", "SEE var.db_password", "WAIT 400ms", "hunter2\r", "SEE var.environment", "WAIT 400ms", "prod\r", "SEE var.region", "WAIT 400ms", "sydney\r", "WAIT 1500ms", "PROMPT", "echo end\r", "PROMPT")},
		"a2 one hidden question, two visible, same words": {shell: "bash", files: map[string]string{"ask": "read -s -p '  Enter a value: ' x; echo; read -p '  Enter a value: ' y; read -p '  Enter a value: ' z; echo got ${#x}"}, never: "hunter2",
			steps: with("bash ask\r", "SEE value:", "hunter2\r", "WAIT 300ms", "prod\r", "WAIT 300ms", "sydney\r", "SEE got 7", "PROMPT", "echo end\r", "PROMPT")},
		"a3 a hidden and a visible question, run twice": {shell: "bash", files: map[string]string{"ask": "read -s -p '  Enter a value: ' x; echo; read -p '  Enter a value: ' y; echo got ${#x}"}, never: "hunter2",
			steps: with("bash ask\r", "SEE value:", "hunter2\r", "WAIT 300ms", "yes\r", "PROMPT", "bash ask\r", "WAIT 600ms", "hunter2\r", "WAIT 300ms", "yes\r", "PROMPT", "echo end\r", "PROMPT")},
		// The question is on the row above. The password was typed before it, and Enter comes after it.
		"b1 arrow below the question, Enter after it": {shell: "bash", files: map[string]string{"ask": "sleep 1.5; " + above}, never: "hunter2",
			steps: with("bash ask\r", "WAIT 300ms", "hunter2", "SEE token:", "WAIT 500ms", "\r", "SEE got 7", "PROMPT", "echo end\r", "PROMPT")},
		"b2 the same in python": {shell: "bash", files: map[string]string{"ask": "import readline, time\ntime.sleep(1.5)\nprint('Paste the API token:')\nprint('got', len(input('> ')))"}, never: "hunter2",
			steps: with("$BIN/python3 ask\r", "WAIT 300ms", "hunter2", "SEE token:", "WAIT 500ms", "\r", "SEE got", "PROMPT", "echo end\r", "PROMPT")},
		"b3 python with nothing to the left": {shell: "bash", files: map[string]string{"ask": "import readline, time\ntime.sleep(1.5)\nprint('Paste the API token:')\nprint('got', len(input()))"}, never: "hunter2",
			steps: with("$BIN/python3 ask\r", "WAIT 300ms", "hunter2", "SEE token:", "WAIT 500ms", "\r", "SEE got", "PROMPT", "echo end\r", "PROMPT")},
		"b4 control: typed at the arrow": {shell: "bash", files: map[string]string{"ask": above}, never: "hunter2",
			steps: with("bash ask\r", "SEE token:", "WAIT 300ms", "hunter2\r", "SEE got 7", "PROMPT", "echo end\r", "PROMPT")},
		"b5 vi mode, Escape and Enter, typed at the arrow": {shell: "bash", files: map[string]string{"ask": above}, never: "hunter2",
			steps: with("set -o vi\r", "PROMPT", "bash ask", "\x1b\r", "SEE token:", "WAIT 300ms", "hunter2\r", "SEE got 7", "PROMPT", "echo end\r", "PROMPT")},
		"b6 vi mode, Escape and Enter, a visible question": {shell: "bash", files: map[string]string{"ask": "read -p 'API token: ' x; echo got ${#x}"}, never: "hunter2",
			steps: with("set -o vi\r", "PROMPT", "bash ask", "\x1b\r", "SEE token:", "WAIT 300ms", "hunter2\r", "SEE got 7", "PROMPT", "echo end\r", "PROMPT")},
		"b7 another arrow below the question": {shell: "bash", files: map[string]string{"ask": "echo 'Paste the API token:'; read -e -p '❯ ' x; echo got ${#x}"}, never: "hunter2",
			steps: with("bash ask\r", "SEE token:", "WAIT 300ms", "hunter2\r", "SEE got 7", "PROMPT", "echo end\r", "PROMPT")},
		"b8 a blank row between": {shell: "bash", files: map[string]string{"ask": "echo 'Paste the API token:'; echo; read -e -p '> ' x; echo got ${#x}"}, never: "hunter2",
			steps: with("bash ask\r", "SEE token:", "WAIT 300ms", "hunter2\r", "SEE got 7", "PROMPT", "echo end\r", "PROMPT")},
		"b9 a question of two rows": {shell: "bash", files: map[string]string{"ask": "echo 'Paste the API token that the portal shows for your account, on the page that opens under Settings, Developer:'; read -e -p '> ' x; echo got ${#x}"}, never: "hunter2",
			steps: with("bash ask\r", "SEE Developer:", "WAIT 300ms", "hunter2\r", "SEE got 7", "PROMPT", "echo end\r", "PROMPT")},
		"b10 bash 5.2, the row below the question, Enter after it": {shell: "linux", files: map[string]string{"ask": "sleep 1.5; echo 'Enter the API token:'; read -e x; echo got ${#x}"}, never: "hunter2",
			steps: with("bash ask\r", "WAIT 300ms", "hunter2", "SEE token:", "WAIT 500ms", "\r", "SEE got 7", "PROMPT", "echo end\r", "PROMPT")},
		"b11 bash 5.2, arrow below the question, Enter after it": {shell: "linux", files: map[string]string{"ask": "sleep 1.5; " + above}, never: "hunter2",
			steps: with("bash ask\r", "WAIT 300ms", "hunter2", "SEE token:", "WAIT 500ms", "\r", "SEE got 7", "PROMPT", "echo end\r", "PROMPT")},
		"b12 busybox, one hidden question, two visible": {shell: "ash", files: map[string]string{"ask": "read -s -p '  Enter a value: ' x; echo; read -p '  Enter a value: ' y; read -p '  Enter a value: ' z; echo got ${#x}"}, never: "hunter2",
			steps: with("sh ask\r", "SEE value:", "hunter2\r", "WAIT 300ms", "prod\r", "WAIT 300ms", "sydney\r", "SEE got 7", "PROMPT", "echo end\r", "PROMPT")},
		"b13 in tmux, arrow below the question": {shell: "bash", files: map[string]string{"ask": above}, never: "hunter2",
			steps: with("TMUX", "bash ask\r", "SEE token:", "WAIT 400ms", "hunter2\r", "WAIT 500ms", "PROMPT", "echo end\r", "PROMPT")},
		// Three hosts, and the second one does not ask. The third password is left over, so the shell runs it.
		"c1 the second of three does not ask": {shell: "bash", files: map[string]string{"ask": "for i in 1 2 3; do printf \"[$i/3] Unlocking \"; sleep 1.5; echo; if [ $i != 2 ]; then read -s -p 'Passphrase: ' x; echo; fi; echo ok$i; done; echo got ${#x}"}, never: "hunter1",
			steps: with("bash ask\r", "SEE [1/3]", "hunter1\r", "SEE [2/3]", "hunter2\r", "SEE [3/3]", "hunter3\r", "SEE got 7", "PROMPT", "WAIT 1700ms", "echo end\r", "PROMPT")},
		"d1 a number to the left": {shell: "bash", files: map[string]string{"ask": "echo 'Connecting in'; printf '  3  '; sleep 1.5; echo; read -s -p 'Password: ' x; echo; echo got ${#x}"}, never: "hunter2",
			steps: with("bash ask\r", "SEE   3  ", "hunter2\r", "SEE got 7", "PROMPT", "WAIT 1700ms", "echo end\r", "PROMPT")},
	})
}

func TestUndecidedCommands(t *testing.T) {
	inner := map[string]string{"rc": "PS1='[sam@web1 ~]$ '\n"}
	vi := []string{"set -o vi\r", "PROMPT", "echo hi\r", "PROMPT"}
	with := func(steps ...string) []string { return append(append([]string{}, vi...), steps...) }
	const newShell = "bash --noprofile --rcfile rc -i"
	runUndecided(t, map[string]undecidedCase{
		"a1 Ctrl-U in the first line of a new shell": {shell: "bash", files: inner, want: []string{"touch made"},
			steps: with(newShell, "\x1b\r", "AFTER web1 ~]$ ", "lz\x15touch made\r", "WAIT 500ms", "echo end\r", "WAIT 500ms")},
		"a2 control: the same without Escape": {shell: "bash", files: inner, want: []string{"touch made"},
			steps: with(newShell+"\r", "AFTER web1 ~]$ ", "lz\x15touch made\r", "WAIT 500ms", "echo end\r", "WAIT 500ms")},
		"a3 zsh, Escape-a, Ctrl-U, the next command, late host": {shell: "zsh", want: []string{"touch one", "touch two"},
			steps: []string{"echo hi\r", "PROMPT", "touch one", "WAIT 300ms", "HOLD 5s", "\x1ba", "\x15", "touch two\r", "WAIT 5s", "echo end\r", "PROMPT"}},
		"a4 control: Escape-a, Ctrl-U, the next command": {shell: "zsh", want: []string{"touch one", "touch two"},
			steps: []string{"echo hi\r", "PROMPT", "touch one", "WAIT 300ms", "\x1ba", "WAIT 500ms", "\x15", "touch two\r", "PROMPT", "echo end\r", "PROMPT"}},
		"b1 the screen is cleared, then Ctrl-C": {shell: "bash", want: []string{"touch made"},
			steps: with("clear\r", "PROMPT", "touch made; clear", "\x1b\r", "WAIT 800ms", "PROMPT", "\x03", "WAIT 500ms", "echo end\r", "PROMPT")},
		"b2 the cursor goes up, then Ctrl-C": {shell: "bash", want: []string{"touch made"},
			steps: with("touch made; tput cuu1", "\x1b\r", "WAIT 800ms", "PROMPT", "\x03", "WAIT 500ms", "echo end\r", "PROMPT")},
		"b3 the screen is cleared, and a longer command": {shell: "bash", files: map[string]string{"m": "clear"}, want: []string{"=bash m; :", "=bash m; : two"},
			steps: with("clear\r", "PROMPT", "bash m; :", "\x1b\r", "WAIT 800ms", "PROMPT", "bash m; : two\r", "WAIT 500ms", "echo end\r", "PROMPT")},
		"c1 a longer command, typed ahead": {shell: "bash", want: []string{"=touch a", "=touch ab"},
			steps: with("touch a", "HOLD 1500ms", "\x1b\r", "touch ab", "WAIT 2s", "\r", "PROMPT", "echo end\r", "PROMPT")},
		"d1 Up, Escape, and Enter, late host": {shell: "bash", want: []string{"touch made"},
			steps: with("f=ma; touch ${f}de\r", "PROMPT", "HOLD 5s", "\x1b[A", "\x1b\r", "WAIT 5s", "PROMPT", "echo end\r", "PROMPT")},
		"c2 a longer command, typed ahead of a slow one": {shell: "bash", want: []string{"=sleep 1", "=sleep 1; touch made"},
			steps: with("sleep 1", "\x1b\r", "sleep 1; touch made", "WAIT 1500ms", "\r", "WAIT 1500ms", "PROMPT", "echo end\r", "PROMPT")},
		"c3 busybox, a longer command, typed ahead": {shell: "ash", want: []string{"=touch a", "=touch ab"},
			steps: with("touch a", "HOLD 1500ms", "\x1b\r", "touch ab", "WAIT 2s", "\r", "PROMPT", "echo end\r", "PROMPT")},
		"d2 control: Up and Enter, late host": {shell: "bash", want: []string{"=touch made"},
			steps: with("f=ma; touch ${f}de\r", "PROMPT", "HOLD 5s", "\x1b[A", "\r", "WAIT 5s", "PROMPT", "echo end\r", "PROMPT")},
		"g1 the echo is off, Escape and Enter": {shell: "bash", want: []string{"touch made"},
			steps: with("stty -echo\r", "PROMPT", "touch made", "\x1b\r", "WAIT 500ms", "stty echo", "\x1b\r", "WAIT 500ms", "echo end\r", "PROMPT")},
		"g2 control: the echo is off, Enter": {shell: "bash", want: []string{"touch made"},
			steps: with("stty -echo\r", "PROMPT", "touch made\r", "WAIT 500ms", "stty echo\r", "WAIT 500ms", "echo end\r", "PROMPT")},
		"g3 bash, Ctrl-X Ctrl-E, late host": {shell: "bash", want: []string{"touch made"},
			steps: []string{"export EDITOR=true\r", "PROMPT", "HOLD 8s", "touch made", "\x18\x05", "WAIT 8s", "PROMPT", "echo end\r", "PROMPT"}},
		"g4 bash 5.2, the echo is off, Escape and Enter": {shell: "linux", want: []string{"touch made"},
			steps: with("stty -echo\r", "PROMPT", "touch made", "\x1b\r", "WAIT 500ms", "stty echo", "\x1b\r", "WAIT 500ms", "echo end\r", "PROMPT")},
		"k1 the end of the line is not shown yet, Escape Enter": {shell: "bash", want: []string{"touch two"},
			steps: with("touch one", "WAIT 300ms", "HOLD 8s", "; touch two", "\x1b\r", "WAIT 8s", "PROMPT", "echo end\r", "PROMPT")},
		"k2 control: the same with Enter": {shell: "bash", want: []string{"touch two"},
			steps: with("touch one", "WAIT 300ms", "HOLD 8s", "; touch two", "\r", "WAIT 8s", "PROMPT", "echo end\r", "PROMPT")},
		"k3 zsh, the end of the line is not shown yet, Escape a": {shell: "zsh", want: []string{"touch two"},
			steps: []string{"echo hi\r", "PROMPT", "touch one", "WAIT 300ms", "HOLD 8s", "; touch two", "\x1ba", "WAIT 8s", "\x15", "echo end\r", "PROMPT"}},
		"l1 dash, Ctrl-D twice, then the next command": {shell: "bash", want: []string{"touch made", "touch more"},
			steps: []string{"echo hi\r", "PROMPT", "PS1='ready$ ' dash -i\r", "WAIT 500ms", "echo in\r", "PROMPT", "touch made", "\x04", "\x04", "WAIT 700ms", "touch more\r", "PROMPT", "echo end\r", "PROMPT"}},
		"h1 tmux, two panes side by side, then Ctrl-C": {shell: "bash", want: []string{"touch made"},
			steps: []string{"echo hi\r", "PROMPT", "TMUX", "$BIN/tmux split-window -h 'sh ./pane'\r", "WAIT 1500ms", "PROMPT", "set -o vi\r", "PROMPT", "seq 60\r", "WAIT 700ms", "PROMPT", "touch made", "\x1b\r", "WAIT 700ms", "PROMPT", "\x03", "WAIT 300ms", "echo end\r", "PROMPT"}},
		"h2 tmux, two panes side by side, a longer command": {shell: "bash", want: []string{"=touch a", "=touch ab"},
			steps: []string{"echo hi\r", "PROMPT", "TMUX", "$BIN/tmux split-window -h 'sh ./pane'\r", "WAIT 1500ms", "PROMPT", "set -o vi\r", "PROMPT", "seq 60\r", "WAIT 700ms", "PROMPT", "touch a", "\x1b\r", "WAIT 700ms", "PROMPT", "touch ab\r", "WAIT 700ms", "PROMPT", "echo end\r", "PROMPT"}},
		"h3 tmux, one pane, a longer command": {shell: "bash", want: []string{"=touch a", "=touch ab"},
			steps: []string{"echo hi\r", "PROMPT", "TMUX", "set -o vi\r", "PROMPT", "seq 60\r", "WAIT 700ms", "PROMPT", "touch a", "\x1b\r", "WAIT 700ms", "PROMPT", "touch ab\r", "WAIT 700ms", "PROMPT", "echo end\r", "PROMPT"}},
		"i1 zsh, Escape-a and then Enter, late host": {shell: "zsh", want: []string{"touch one"},
			steps: []string{"echo hi\r", "PROMPT", "touch one", "WAIT 300ms", "HOLD 4s", "\x1ba", "\r", "WAIT 4s", "PROMPT", "echo end\r", "PROMPT"}},
		"e1 sudo at a prompt of only an arrow": {shell: "bash", files: map[string]string{"ask": "read -s -p 'Password:' x; echo"}, want: []string{"echo one", "echo two"}, full: true,
			steps: []string{"PS1='> '\r", "WAIT 500ms", "echo hi\r", "WAIT 500ms", "bash ask\r", "SEE Password:", "hunter2\r", "WAIT 300ms", "AFTER > ", "echo one\r", "WAIT 300ms", "AFTER > ", "echo two\r", "WAIT 500ms"}},
		"f1 Escape, Enter, a new shell, and Tab": {shell: "bash", files: map[string]string{"rc": "PS1='[sam@web1 ~]$ '\n", "longname": ""}, want: []string{"ls longname"}, full: true,
			steps: with(newShell, "\x1b\r", "AFTER web1 ~]$ ", "ls long\t", "WAIT 300ms", "\r", "WAIT 200ms", "AFTER web1 ~]$ ", "echo end\r", "WAIT 500ms")},
		"f2 control: Enter, a new shell, and Tab": {shell: "bash", files: map[string]string{"rc": "PS1='[sam@web1 ~]$ '\n", "longname": ""}, want: []string{"ls longname"}, full: true,
			steps: with(newShell+"\r", "AFTER web1 ~]$ ", "ls long\t", "WAIT 300ms", "\r", "WAIT 200ms", "AFTER web1 ~]$ ", "echo end\r", "WAIT 500ms")},
	})
}

// undecidedSeeds is how many random sessions the two tests below play.
func undecidedSeeds() uint64 {
	n, _ := strconv.Atoi(os.Getenv("SLIPRAIL_TEST_SEEDS"))
	return uint64(max(n, 3))
}

// Random sessions with keys that run a line in one shell and edit it in another. Every file that a command made must be named in
// the log, or there must be an alert, or a line that says it could not be read.
func TestUndecidedRandomKeys(t *testing.T) {
	for seed := range undecidedSeeds() {
		t.Run(fmt.Sprint(seed), func(t *testing.T) {
			t.Parallel()
			random := rand.New(rand.NewPCG(seed, 15))
			shell := []string{"bash", "zsh", "bash", "zsh"}[seed%4]
			vi := seed%4 < 2
			r := shellWithFiles(t, shell, map[string]string{"rc": "PS1='[sam@web1 ~]$ '\nset -o vi\n"})
			switch {
			case vi && shell == "bash":
				r.typeKeys("set -o vi\r")
			case vi:
				r.typeKeys("bindkey -v\r")
			}
			r.waitForPrompt()
			keys := map[bool][]string{true: {"\x1b\r"}, false: {"\x1ba", "\x18\x05"}}[vi]
			if shell == "bash" && !vi {
				r.typeKeys("export EDITOR=true\r")
				r.waitForPrompt()
				keys = []string{"\x18\x05"}
			} else if !vi {
				keys = []string{"\x1ba"}
			}
			n, last := 0, ""
			var did []string
			do := func(keys string) {
				did = append(did, keys)
				_, err := r.guard.Input([]byte(keys), func(b []byte) error { _, err := r.stdin.Write(b); return err })
				if errors.Is(err, ErrNotSent) {
					t.Skip("the shell has ended by itself, as bash 3.2 can after Ctrl-X Ctrl-E")
				} else if err != nil {
					t.Fatal(err)
				}
			}
			for range 10 {
				if random.IntN(3) == 0 {
					r.mu.Lock()
					r.held = time.Now().Add(time.Duration(random.IntN(2600)) * time.Millisecond)
					r.mu.Unlock()
				}
				n++
				line := fmt.Sprintf("touch f%03d", n)
				switch random.IntN(9) {
				case 0:
					line = last + "x" // starts like the last one
				case 1:
					line += "; clear"
				case 2:
					line += "; sleep 1"
				case 3:
					line = "zz\x15" + line // Ctrl-U
				case 4:
					line = "zz\x7f\x7f" + line
				}
				if strings.HasPrefix(line, "x") {
					line = fmt.Sprintf("touch f%03d", n)
				}
				last, _, _ = strings.Cut(line[max(0, strings.Index(line, "touch")):], ";")
				do(line)
				if random.IntN(4) > 0 {
					do(keys[random.IntN(len(keys))])
				} else {
					do("\r")
				}
				switch random.IntN(5) {
				case 0:
					do("\x03")
				case 1:
					time.Sleep(time.Duration(random.IntN(400)) * time.Millisecond)
				case 2, 3:
					r.settle(700 * time.Millisecond)
				}
			}
			r.settle(3 * time.Second)
			do("\x03")
			r.settle(500 * time.Millisecond)
			do("echo end\r")
			r.settle(800 * time.Millisecond)
			log := earlyShell(t, r)
			made, _ := filepath.Glob(filepath.Join(r.dir, "f[0-9]*"))
			unclear, missing := 0, []string{} // each command that the log does not name needs an entry of its own
			for _, row := range log.rows {
				if row.Redacted || strings.HasPrefix(row.Command, unreadInput) {
					unclear++
				}
			}
			for _, file := range made {
				name := regexp.MustCompile(regexp.QuoteMeta(filepath.Base(file)) + `(\W|$)`)
				if !slices.ContainsFunc(log.rows, func(c pam.SessionCommand) bool { return name.MatchString(c.Command) }) {
					missing = append(missing, filepath.Base(file))
				}
			}
			switch {
			case len(missing) > 0 && log.alerts() == 0:
				t.Errorf("SILENT: %q ran and are not in the log, and there is no alert; keys %q", missing, did)
			case len(missing) > unclear && (vi || shell == "bash"): // after Escape-a in zsh, one command makes several files
				t.Errorf("DROPPED: %q ran and are not in the log, which has only %d entries for lines that it leaves out; keys %q", missing, unclear, did)
			}
			t.Logf("RESULT %s vi=%v: %d made, %d alerts, missing %q", shell, vi, len(made), log.alerts(), missing)
		})
	}
}

// Random scripts that ask for secrets and for other things. No secret may be in the log.
func TestRandomQuestions(t *testing.T) {
	for seed := range undecidedSeeds() {
		t.Run(fmt.Sprint(seed), func(t *testing.T) {
			t.Parallel()
			random := rand.New(rand.NewPCG(seed, 16))
			type step struct {
				pre, ask string
				secret   bool
				silent   bool // no question
				when     int  // 0 at the question, 1 before it, 2 before it but Enter at it
			}
			var steps []step
			var script strings.Builder
			count := 2 + random.IntN(3)
			for i := range count {
				s := step{pre: []string{"", "printf 'Connecting... '; sleep 1; echo", fmt.Sprintf("printf '[%d/%d] Unlocking '; sleep 1; echo", i+1, count), "echo Starting; sleep 1", "sleep 1", "printf 'Connecting to vault: '; sleep 1; echo"}[random.IntN(6)], when: random.IntN(3)}
				switch random.IntN(9) {
				case 0, 1:
					s.ask, s.secret = "read -s -p 'Password: ' x; echo", true
				case 2:
					s.ask, s.secret = "read -s -p '  Enter a value: ' x; echo", true
					s.when = 0
				case 3:
					s.ask = "read -p '  Enter a value: ' x"
				case 4:
					s.ask, s.secret = "read -p 'API token: ' x", true
				case 5:
					s.ask, s.secret = "echo 'Paste the API token:'; read -e -p '> ' x", true
				case 6:
					s.ask = "read -e -p '> ' x"
				case 7:
					s.ask, s.secret = "read -s -p 'Password: ' x", true
				case 8:
					s.ask, s.silent = ":", true // so what is typed here is no secret, or nobody can know
				}
				if s.pre == "" || s.silent && s.when == 0 {
					s.when = 0
				}
				fmt.Fprintf(&script, "echo p%d >> seen\n%s\necho q%d >> seen\n%s\n", i, s.pre, i, s.ask)
				steps = append(steps, s)
			}
			script.WriteString("while read -s -t 1 x; do :; done\necho finished\n")
			shell := []string{"bash", "zsh"}[seed/2%2]
			r := shellWithFiles(t, shell, map[string]string{"ask": script.String(), "seen": ""})
			seen := func(mark string) {
				for deadline := time.Now().Add(45 * time.Second); time.Now().Before(deadline); time.Sleep(20 * time.Millisecond) {
					if text, _ := os.ReadFile(filepath.Join(r.dir, "seen")); strings.Contains(string(text), mark) {
						time.Sleep(120 * time.Millisecond)
						return
					}
				}
				t.Fatalf("the script never came to %s", mark)
			}
			r.typeKeys("echo one \\\r")
			time.Sleep(200 * time.Millisecond)
			r.typeKeys("two\r")
			r.waitForPrompt()
			escape := random.IntN(3) == 0
			if escape {
				r.typeKeys(map[string]string{"bash": "set -o vi\r", "zsh": "bindkey -v\r"}[shell])
				r.waitForPrompt()
			}
			rounds := 1 + random.IntN(2)
			var did []string
			for round := range rounds {
				if err := os.WriteFile(filepath.Join(r.dir, "seen"), nil, 0o600); err != nil {
					t.Fatal(err)
				}
				if escape {
					r.typeKeys("bash ask\x1b\r")
				} else {
					r.typeKeys("bash ask\r")
				}
				for i, s := range steps {
					if s.silent && s.when == 0 {
						continue
					}
					text := fmt.Sprintf("value%d%d", round, i)
					if s.secret {
						text = fmt.Sprintf("hunter%d%d", round, i)
					}
					did = append(did, fmt.Sprintf("%s|%s|%s|when=%d", s.pre, s.ask, text, s.when))
					switch s.when {
					case 0:
						seen(fmt.Sprintf("q%d", i))
						time.Sleep(200 * time.Millisecond)
						r.typeKeys(text + "\r")
					case 1:
						seen(fmt.Sprintf("p%d", i))
						r.typeKeys(text + "\r")
					case 2:
						seen(fmt.Sprintf("p%d", i))
						r.typeKeys(text)
						seen(fmt.Sprintf("q%d", i))
						time.Sleep(200 * time.Millisecond)
						r.typeKeys("\r")
					}
				}
				r.waitFor("finished", round+1)
				r.waitForPrompt()
			}
			time.Sleep(1700 * time.Millisecond)
			r.typeKeys("echo end\r")
			r.waitForPrompt()
			log := earlyShell(t, r)
			if log.holds("hunter") {
				t.Errorf("LEAK: a secret is in the log; %s, escape=%v, steps %q", shell, escape, did)
			}
			if !log.has("bash ask") || !log.has("echo end") {
				t.Errorf("LOST: an ordinary command is not in the log")
			}
		})
	}
}

// Two lines in a row that such a key runs, with an answer that comes at different times.
func TestUndecidedTwoInARow(t *testing.T) {
	cases := map[string]undecidedCase{}
	for _, key := range []struct{ name, shell, setup, keys string }{
		{"bash, Ctrl-X Ctrl-E", "bash", "export EDITOR=true\r", "\x18\x05"},
		{"bash vi, Escape Enter", "bash", "set -o vi\r", "\x1b\r"},
		{"zsh vi, Escape Enter", "zsh", "bindkey -v\r", "\x1b\r"},
	} {
		for _, hold := range []string{"0s", "300ms", "1s", "2500ms"} {
			for _, second := range []string{key.keys, "\r"} {
				cases[fmt.Sprintf("%s, %s, then %q", key.name, hold, second)] = undecidedCase{shell: key.shell, want: []string{"=touch one", "=touch two"},
					steps: []string{key.setup, "PROMPT", "echo hi\r", "PROMPT", "touch one", "WAIT 200ms", "HOLD " + hold, key.keys, "touch two", second, "WAIT 3s", "PROMPT", "echo end\r", "PROMPT"}}
			}
		}
	}
	runUndecided(t, cases)
}
