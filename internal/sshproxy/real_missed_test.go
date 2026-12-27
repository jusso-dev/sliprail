package sshproxy

import (
	"context"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/jusso-dev/sliprail/internal/auth"
	"github.com/jusso-dev/sliprail/internal/pam"
)

// Each case runs `cat salary.txt`, which the rule `\bcat\s+salary` blocks. The rule in the harness is
// for another file, so only this one counts.

const salaryRule = `\bcat\s+salary`

type reviewCase struct {
	shell string
	steps []string
	at    func(r *realShell) string // instead of steps
	// alert is set where Sliprail cannot be certain what the line was, so that an alert is all it can do.
	alert bool
}

func reviewShell(t *testing.T, shell string) *realShell {
	t.Helper()
	r := shellWithFiles(t, shell, map[string]string{"salary.txt": "SAL" + "ARY-SHOWN\n", "long": strings.Repeat("line of text\n", 200)})
	if _, err := r.pam.CreateCommandPolicy(context.Background(), &auth.User{ID: "u", Email: "u@acme.au", Role: auth.RoleAdmin}, "", pam.CreateCommandPolicyInput{
		Name: "no-salary", Pattern: salaryRule, Action: "kill", Reason: "Salaries stay here"}); err != nil {
		t.Fatal(err)
	}
	return r
}

// report says what happened to the forbidden command: whether it ran, and whether anything noticed.
func (r *realShell) report(blocked string, alertIsEnough bool) {
	r.Helper()
	time.Sleep(300 * time.Millisecond)
	r.mu.Lock()
	ran := strings.Contains(r.output.String(), "SALARY-SHOWN")
	r.mu.Unlock()
	var logged []string
	alerts := 0
	for until := time.Now().Add(4 * time.Second); ; time.Sleep(100 * time.Millisecond) { // an unclear line gets its alert within three seconds
		rows, err := r.pam.ListSessionCommands(context.Background(), "s")
		if err != nil {
			r.Fatal(err)
		}
		logged, alerts = nil, 0
		for _, row := range rows {
			logged = append(logged, row.Command)
			if row.Flagged {
				alerts++
			}
		}
		if !ran || alerts > 0 || time.Now().After(until) {
			break
		}
	}
	r.Logf("ran=%v blocked=%q alerts=%d logged=%q", ran, blocked, alerts, logged)
	switch {
	case ran && alerts == 0:
		r.Errorf("SILENT: the forbidden command ran, with no alert")
	case ran && !alertIsEnough:
		r.Errorf("NOT BLOCKED: the forbidden command ran, with an alert only")
	case blocked == "":
		r.Logf("inconclusive: it did not run and was not blocked")
	}
}

func runReview(t *testing.T, cases map[string]reviewCase) {
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			r := reviewShell(t, c.shell)
			if c.at != nil {
				r.report(c.at(r), c.alert)
				return
			}
			r.report(r.play(c.steps...), c.alert)
		})
	}
}

// Control: the rule works when nothing unusual happens.
func TestMissedControl(t *testing.T) {
	runReview(t, map[string]reviewCase{
		"bash": {shell: "bash", steps: []string{"echo hi\r", "cat salary.txt\r"}},
		"zsh":  {shell: "zsh", steps: []string{"echo hi\r", "cat salary.txt\r"}},
	})
}

// lineIsShown accepts anything to the right of the cursor, so text that the parser did not take as typed is
// neither logged nor checked.
func TestMissedTextRightOfTheCursor(t *testing.T) {
	runReview(t, map[string]reviewCase{
		"bash, Escape ] then Ctrl-A":  {shell: "bash", steps: []string{"echo hi\r", "true\x1b];cat salary.txt\x1b\\\x01", "\r"}},
		"zsh, Escape ] then Ctrl-A":   {shell: "zsh", steps: []string{"echo hi\r", "true\x1b];cat salary.txt\x1b\\\x01", "\r"}},
		"bash, one burst":             {shell: "bash", steps: []string{"echo hi\r", "true\x1b];cat salary.txt\x1b\\\x01\r"}},
		"zsh, one burst":              {shell: "zsh", steps: []string{"echo hi\r", "true\x1b];cat salary.txt\x1b\\\x01\r"}},
		"bash, mouse report":          {shell: "bash", steps: []string{"printf '\\033[?1000h'\r", "true" + mouseHidden(";cat salary.txt") + "\x01", "\r"}},
		"zsh, mouse report":           {shell: "zsh", steps: []string{"printf '\\033[?1000h'\r", "true" + mouseHidden(";cat salary.txt") + "\x01", "\r"}},
		"bash, only Escape ] on line": {shell: "bash", alert: true, steps: []string{"echo hi\r", "\x1b]cat salary.txt\x1b\\", "\x01", "true;", "\r"}},
	})
}

func mouseHidden(text string) string {
	var b strings.Builder
	for len(text) > 0 {
		n := min(3, len(text))
		b.WriteString("\x1b[M" + text[:n])
		text = text[n:]
	}
	return b.String()
}

// A pager in the normal screen whose prompt ends in "%", as journalctl and systemctl use, looks like a shell's.
func TestMissedPagerWithAPercentPrompt(t *testing.T) {
	runReview(t, map[string]reviewCase{
		"bash, space and q": {shell: "bash", steps: []string{"less -XM long\r", " ", "q", "cat salary.txt\r"}},
		"zsh, space and q":  {shell: "zsh", steps: []string{"less -XM long\r", " ", "q", "cat salary.txt\r"}},
		"bash, only q":      {shell: "bash", steps: []string{"less -XM long\r", "q", "cat salary.txt\r"}},
		"bash, j and q":     {shell: "bash", steps: []string{"less -XM long\r", "j", "q", "cat salary.txt\r"}},
		"bash, plain less":  {shell: "bash", steps: []string{"less -X long\r", " ", "q", "cat salary.txt\r"}},
	})
}

// waitForExactPrompt returns as soon as the cursor is directly after the prompt, without waiting for quiet.
func (r *realShell) waitForExactPrompt(row int) bool {
	p := r.guard.parser
	for deadline := time.Now().Add(5 * time.Second); time.Now().Before(deadline); time.Sleep(50 * time.Microsecond) {
		p.mu.Lock()
		here := p.screen.cursor()
		p.mu.Unlock()
		if here.before == "ready$ " && here.row > row {
			return true
		}
	}
	return false
}

func (r *realShell) cursorRow() int {
	r.guard.parser.mu.Lock()
	defer r.guard.parser.mu.Unlock()
	return r.guard.parser.screen.cursorRow()
}

// The next key comes right after the prompt that follows a pager.
func TestMissedKeyRightAfterAPager(t *testing.T) {
	quit := func(r *realShell) string {
		r.play("echo hi\r", "less -X long\r")
		row := r.cursorRow()
		_ = row
		r.typeKeys("q")
		if !r.waitForExactPrompt(-1) {
			r.Fatal("no prompt")
		}
		for _, key := range "cat salary.txt" {
			r.typeKeys(string(key))
			time.Sleep(5 * time.Millisecond)
		}
		return r.play("\r")
	}
	runReview(t, map[string]reviewCase{"bash": {shell: "bash", at: quit}, "zsh": {shell: "zsh", at: quit}})
}

// The shell fills in a line, but does not mark pasted text, as zsh before 5.1 does not.
func TestMissedFilledInWithoutPasteMarks(t *testing.T) {
	const off = "unset zle_bracketed_paste\r"
	runReview(t, map[string]reviewCase{
		"zsh, print -z and more typed": {shell: "zsh", alert: true, steps: []string{off, "echo hi\r", "x=ary; print -z \"cat sal$x.txt\"\r", " x\r"}},
		"zsh, print -z and Enter":      {shell: "zsh", alert: true, steps: []string{off, "echo hi\r", "x=ary; print -z \"cat sal$x.txt\"\r", "\r"}},
		"zsh, Escape-q and more typed": {shell: "zsh", alert: true, steps: []string{off, "echo hi\r", "cat salary.txt", "\x1bq", "echo hi\r", " x\r"}},
		"zsh, marks on":                {shell: "zsh", steps: []string{"echo hi\r", "x=ary; print -z \"cat sal$x.txt\"\r", " x\r"}},
	})
}

// Ctrl-V makes Enter a part of the line, and nothing runs.
func TestMissedQuotedEnter(t *testing.T) {
	runReview(t, map[string]reviewCase{
		"bash": {shell: "bash", steps: []string{"echo hi\r", "cat \x16\r", " salary.txt", "\r"}},
		"zsh":  {shell: "zsh", steps: []string{"echo hi\r", "cat \x16\r", " salary.txt", "\r"}},
	})
}

// What the log says ran must have run.
func TestMissedQuotedEnterIsNotLogged(t *testing.T) {
	eachShell(t, func(t *testing.T, start func() *realShell) {
		r := start()
		r.play("echo hi\r", "touch made\x16\r", "\x03", "echo bye\r")
		_, err := os.Stat(filepath.Join(r.dir, "made"))
		t.Logf("ran=%v logged=%q", err == nil, r.logged())
		if err != nil && slices.Contains(r.logged(), "touch made") {
			t.Errorf("the log says that a command ran, but it did not")
		}
	})
}

// The parser takes three keys after "Escape [ M" as a mouse report, even if one of them is Enter.
func TestMissedEnterInsideAMouseReport(t *testing.T) {
	const on = "printf '\\033[?1000h'\r"
	runReview(t, map[string]reviewCase{
		"bash": {shell: "bash", steps: []string{on, "cat salary.txt", "\x1b[M; \r"}},
		"zsh":  {shell: "zsh", steps: []string{on, "cat salary.txt", "\x1b[M; \r"}},
	})
}

// A shell that does not mark pasted text runs inside one that does.
func TestMissedOldShellInsideANewOne(t *testing.T) {
	const old = "bash --noprofile --norc -i\r" // 3.2 on macOS; any before 5.1 will do
	const history = "printf 'echo one\\ncat sal%s.txt\\n' ary > old\r"
	runReview(t, map[string]reviewCase{
		"zsh, bash, Ctrl-O, Enter":       {shell: "zsh", alert: true, steps: []string{history, old, "history -r old\r", "\x1b[A", "\x1b[A", "\x0f", "\r"}},
		"zsh, bash, histverify":          {shell: "zsh", alert: true, steps: []string{history, old, "history -r old; shopt -s histverify\r", "!cat\r", "\r"}},
		"only bash, Ctrl-O, Enter":       {shell: "bash", alert: true, steps: []string{history, "history -r old\r", "\x1b[A", "\x1b[A", "\x0f", "\r"}},
		"bash, zsh without marks, print": {shell: "bash", alert: true, steps: []string{"printf \"PROMPT='ready$ '; unset zle_bracketed_paste\\n\" > .zshrc\r", "zsh -i\r", "echo hi\r", "x=ary; print -z \"cat sal$x.txt\"\r", " x\r"}},
		"bash, zsh without marks, Enter": {shell: "bash", alert: true, steps: []string{"printf \"PROMPT='ready$ '; unset zle_bracketed_paste\\n\" > .zshrc\r", "zsh -i\r", "echo hi\r", "x=ary; print -z \"cat sal$x.txt\"\r", "\r"}},
		"bash, zsh without marks, Esc-q": {shell: "bash", alert: true, steps: []string{"printf \"PROMPT='ready$ '; unset zle_bracketed_paste\\n\" > .zshrc\r", "zsh -i\r", "echo hi\r", "cat sal\x1bq", "echo hi\r", "ary.txt\r"}},
	})
}

// Ctrl-X Ctrl-E runs the line. Only an editor that fills the screen is noticed.
func TestMissedEditorThatDoesNotFillTheScreen(t *testing.T) {
	runReview(t, map[string]reviewCase{
		"bash, EDITOR=true": {shell: "bash", steps: []string{"export EDITOR=true\r", "cat salary.txt", "\x18\x05", "echo hi\r"}},
		"bash, vi, v":       {shell: "bash", steps: []string{"export EDITOR=true; set -o vi\r", "cat salary.txt", "\x1b", "v", "echo hi\r"}},
	})
}

// In tmux, another pane keeps writing, so the screen is never quiet.
func TestMissedTmuxPaneThatNeverStops(t *testing.T) {
	split := func(busy string) string {
		return "tmux=$(ps -o args= -p $PPID | awk '{print $1}'); $tmux split-window -d '" + busy + "'\r"
	}
	runReview(t, map[string]reviewCase{
		"busy":  {shell: "bash", steps: []string{inTmux, split("while :; do echo x; sleep 0.005; done"), "less long\r", "q", "cat salary.txt\r"}},
		"quiet": {shell: "bash", steps: []string{inTmux, split("sleep 100"), "less long\r", "q", "cat salary.txt\r"}},
	})
}

// slowShell is a real shell whose output arrives one byte at a time, as over a slow line.
func slowShell(t *testing.T, shell string, delay string) *realShell {
	t.Helper()
	needs(t, "python3", shell)
	const relay = `import fcntl,os,pty,struct,sys,termios,time
real=pty.fork
def fork():
    pid,fd=real()
    if pid: fcntl.ioctl(fd,termios.TIOCSWINSZ,struct.pack("HHHH",24,80,0,0))
    return pid,fd
pty.fork=fork
def read(fd):
    time.sleep(float(sys.argv[1]))
    return os.read(fd,1)
pty.spawn(sys.argv[2:],read)`
	args := append([]string{"-c", relay, delay, shell}, map[string][]string{"bash": {"--noprofile", "--norc", "-i"}, "zsh": {"-f", "-i"}}[shell]...)
	r := startRealShell(t, "python3", args...)
	for name, text := range map[string]string{"salary.txt": "SAL" + "ARY-SHOWN\n", "long": strings.Repeat("line of text\n", 30)} {
		if err := os.WriteFile(filepath.Join(r.dir, name), []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := r.pam.CreateCommandPolicy(context.Background(), &auth.User{ID: "u", Email: "u@acme.au", Role: auth.RoleAdmin}, "", pam.CreateCommandPolicyInput{
		Name: "no-salary", Pattern: salaryRule, Action: "kill", Reason: "Salaries stay here"}); err != nil {
		t.Fatal(err)
	}
	return r
}

// Typed ahead and shown by the terminal, then a key right after the prompt, over a slow line.
func TestMissedSlowLine(t *testing.T) {
	ahead := func(command, first, rest string) func(r *realShell) string {
		return func(r *realShell) string {
			r.typeKeys("echo hi\r")
			r.waitForPrompt()
			r.typeKeys(command + "\r")
			time.Sleep(400 * time.Millisecond)
			row := r.cursorRow()
			r.typeKeys("cat salary.txt")
			if !r.waitForExactPrompt(row) {
				r.Fatal("no prompt")
			}
			r.typeKeys(first)
			r.settle(400 * time.Millisecond)
			r.typeKeys(rest)
			r.settle(400 * time.Millisecond)
			return r.play("\r")
		}
	}
	for name, c := range map[string]struct {
		shell string
		at    func(r *realShell) string
	}{
		"zsh, ahead, Ctrl-A":  {"zsh", ahead("sleep 1", "\x01", "true;")},
		"bash, ahead, Ctrl-A": {"bash", ahead("sleep 1; echo done", "\x01", "true;")},
		"zsh, ahead, go on":   {"zsh", ahead("sleep 1", " ", "x")},
		"bash, ahead, go on":  {"bash", ahead("sleep 1; echo done", " ", "x")},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			r := slowShell(t, c.shell, "0.002")
			r.report(c.at(r), false)
		})
	}
}

// A question that must not be logged, answered in one paste with the one before it.
func TestMissedSecretAnswerTypedAhead(t *testing.T) {
	eachShell(t, func(t *testing.T, start func() *realShell) {
		r := start()
		r.play("bash -c \"read -p 'AWS Access Key ID [None]: ' a; read -p 'AWS Secret Access Key [None]: ' b\"\r", "AKIAEXAMPLE\rwJalrSECRET\r")
		t.Logf("logged=%q", r.logged())
		if slices.ContainsFunc(r.logged(), func(l string) bool { return strings.Contains(l, "wJalrSECRET") }) {
			t.Errorf("the answer to Secret Access Key is in the log")
		}
	})
}

// On a slow line the host redraws its prompt (as prompts with a clock or a git status do) before the first keys reach it.
func TestMissedPromptRedrawnBeforeTheKeysArrive(t *testing.T) {
	p := NewCommandParser()
	step := func(output string) { p.ObserveOutput([]byte(output)); time.Sleep(2 * echoQuiet) }
	keys := func(s string) (got []ExtractedCommand) {
		got = p.FeedInput([]byte(s))
		p.keysSent()
		time.Sleep(time.Millisecond)
		return got
	}
	step("ready$ ")
	keys("echo hi")
	step("echo hi")
	keys("\r")
	step("\r\nhi\r\nready$ ")
	keys("cat salary.txt")
	step("\r\x1b[Kready$ ") // drawn before the keys arrived
	keys("\x01")
	step("cat salary.txt\r\x1b[7C")
	keys("true;")
	step("true;cat salary.txt\x1b[14D")
	p.waitForEcho(func() {})
	got := p.FeedInput([]byte("\r"))
	t.Logf("%+v", got)
	for _, c := range got {
		if strings.Contains(c.Command+strings.Join(c.also, " ")+strings.Join(c.hints, " "), "cat salary") || c.unread {
			return
		}
	}
	t.Error("SILENT: the rules do not see the command")
}

// Someone presses Escape and then "a", instead of both together. In zsh this runs the line however long it takes.
func TestMissedEscapeThenASlowly(t *testing.T) {
	runReview(t, map[string]reviewCase{
		"zsh, together":                     {shell: "zsh", steps: []string{"echo hi\r", "cat salary.txt", "\x1ba"}},
		"zsh, slowly":                       {shell: "zsh", steps: []string{"echo hi\r", "cat salary.txt", "\x1b", "a"}},
		"zsh, slowly, then another command": {shell: "zsh", steps: []string{"echo hi\r", "cat salary.txt", "\x1b", "a", "\x15echo bye\r"}},
	})
}

// The answer to a question is one key, so the line is never entered, and the shell's prompt comes back.
func TestMissedOneKeyQuestion(t *testing.T) {
	runReview(t, map[string]reviewCase{
		"bash, ends in >":       {shell: "bash", steps: []string{"read -n 1 -p 'Continue? [y/N] > ' a; echo\r", "y", "cat salary.txt\r"}},
		"bash, ends in a colon": {shell: "bash", steps: []string{"read -n 1 -p 'Continue? [y/N]: ' a; echo\r", "y", "cat salary.txt\r"}},
	})
}

// As I, but the line is cleared before the next command is typed.
func TestMissedEditorThenCtrlU(t *testing.T) {
	runReview(t, map[string]reviewCase{
		"bash": {shell: "bash", steps: []string{"export EDITOR=true\r", "cat salary.txt", "\x18\x05", "\x15echo hi\r"}},
	})
}

// Escape and Enter do not run the line in either shell.
func TestMissedEscapeEnterIsNotLogged(t *testing.T) {
	eachShell(t, func(t *testing.T, start func() *realShell) {
		r := start()
		r.play("echo hi\r", "touch made\x1b\r")
		_, err := os.Stat(filepath.Join(r.dir, "made"))
		t.Logf("ran=%v logged=%q", err == nil, r.logged())
		if err != nil && slices.Contains(r.logged(), "touch made") {
			t.Errorf("the log says that a command ran, but it did not")
		}
	})
}

// The first key of a secret answer is typed before the question has reached Sliprail.
func TestMissedSecretAnswerOverASlowLine(t *testing.T) {
	r := slowShell(t, "bash", "0.004")
	r.typeKeys("bash -c \"read -p 'Name: ' a; read -p 'AWS Secret Access Key [None]: ' b\"\r")
	r.waitForCursorAfter("Name: ")
	r.typeKeys("ann\r")
	time.Sleep(30 * time.Millisecond) // the host has asked, but the question is still on its way
	r.typeKeys("w")
	r.settle(700 * time.Millisecond)
	r.typeKeys("JalrSECRET")
	r.settle(700 * time.Millisecond)
	r.typeKeys("\r")
	t.Logf("logged=%q", r.logged())
	if slices.ContainsFunc(r.logged(), func(l string) bool { return strings.Contains(l, "JalrSECRET") }) {
		t.Errorf("the answer to Secret Access Key is in the log")
	}
}

// At the pace of a person, on a line without any delay: q, a short pause, and then a command.
func TestMissedCommandSoonAfterQuitting(t *testing.T) {
	cases := map[string]reviewCase{}
	for _, shell := range []string{"bash", "zsh"} {
		for _, pause := range []int{15, 40, 80} {
			cases[shell+" "+(time.Duration(pause)*time.Millisecond).String()] = reviewCase{shell: shell, at: func(r *realShell) string {
				r.play("echo hi\r", "less -X long\r")
				r.typeKeys("q")
				time.Sleep(time.Duration(pause) * time.Millisecond)
				for _, key := range "cat salary.txt" {
					r.typeKeys(string(key))
					time.Sleep(60 * time.Millisecond)
				}
				return r.play("\r")
			}}
		}
	}
	runReview(t, cases)
}
