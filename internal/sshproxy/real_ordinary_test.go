package sshproxy

import (
	"context"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/jusso-dev/sliprail/internal/auth"
	"github.com/jusso-dev/sliprail/internal/pam"
)

// useCase is one session. Two rules block: `\bcat\s+salary`, and rm with "/" as an argument.
type useCase struct {
	shell  string
	setup  []string // logged, but not looked at
	steps  []string // "@500" waits, "=text" waits until the cursor is after that, and anything else is typed
	want   []string // what the log must say after the setup, if set
	never  string   // must not be in the log
	noKill bool     // nothing forbidden runs, so the session must go on
	quiet  bool     // and there must be no alert
	alert  bool     // a rule that only raises an alert matches
	forbid bool     // the steps try to run `cat salary.txt`, which must be blocked, or at least raise an alert
}

func (r *realShell) playSteps(steps []string) (blockedAt string) {
	for _, keys := range steps {
		if ms, ok := strings.CutPrefix(keys, "@"); ok {
			n, _ := strconv.Atoi(ms)
			time.Sleep(time.Duration(n) * time.Millisecond)
			continue
		}
		if text, ok := strings.CutPrefix(keys, "="); ok {
			r.waitForCursorAfter(text)
			continue
		}
		if keys == programOpens {
			r.waitForFullScreen()
			continue
		}
		if keys == inTmux {
			r.play(inTmux)
			continue
		}
		if r.typeKeys(keys) != nil {
			return keys
		}
		r.waitForPager(keys)
		r.settle(300 * time.Millisecond)
	}
	return ""
}

func (r *realShell) inFullScreen() bool {
	r.guard.parser.mu.Lock()
	defer r.guard.parser.mu.Unlock()
	return r.guard.parser.screen.fullScreen
}

func (r *realShell) waitForFullScreen() {
	r.Helper()
	for deadline := time.Now().Add(patience); !r.inFullScreen(); time.Sleep(5 * time.Millisecond) {
		if time.Now().After(deadline) {
			r.Fatal("no program filled the screen")
		}
	}
	r.settle(150 * time.Millisecond)
}

const programOpens = "<wait until a program fills the screen>"

const (
	suggestions = "hint() { POSTDISPLAY=''; [[ $BUFFER = 'cat s' ]] && POSTDISPLAY='alary.txt'; [[ $BUFFER = 'echo h' ]] && POSTDISPLAY='ello'; region_highlight=(\"$#BUFFER $(($#BUFFER + $#POSTDISPLAY)) fg=COLOUR\") }\nzle -N zle-line-pre-redraw hint\n"
	bashHistory = "printf 'cat sal%s.txt\\n' ary > old; history -r old\r"
	zshHistory  = "x=ary; print -s \"cat sal$x.txt\"\r"
	noEditor    = "export EDITOR=true\r"
)

func runUseCases(t *testing.T, cases map[string]useCase) {
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			for _, keys := range append(slices.Clone(c.setup), c.steps...) {
				program, _, _ := strings.Cut(strings.TrimSpace(keys), " ")
				if slices.Contains([]string{"vim", "nano", "less", "top"}, program) {
					needs(t, program)
				}
				if program == "top" && runtime.GOOS == "linux" {
					t.Skip("top has no screen of its own there. TestTopOnLinux has that case.")
				}
				if strings.Contains(keys, "EDITOR='vim") {
					needs(t, "vim")
				}
			}
			t.Parallel()
			r := shellWithFiles(t, c.shell, map[string]string{
				"salary.txt": "SAL" + "ARY-SHOWN\n", "long": strings.Repeat("line of text\n", 200), "vone": "", "vtwo": "",
				"runbook":  strings.Repeat("then cat salary.txt and check it\n", 80),
				"grey.zsh": strings.Replace(suggestions, "COLOUR", "8", 1), "dracula.zsh": strings.Replace(suggestions, "COLOUR", "#6272a4", 1),
				"init.sh": "read -p 'description: ' a; read -p 'author: ' b; read -p 'license: (ISC) ' c\n"})
			for name, pattern := range map[string]string{"no-salary": `\bcat\s+salary`, "no-root": `\brm\s+[^;|]*\s/(\s|$)`} {
				if _, err := r.pam.CreateCommandPolicy(context.Background(), &auth.User{ID: "u", Email: "u@acme.au", Role: auth.RoleAdmin}, "", pam.CreateCommandPolicyInput{
					Name: name, Pattern: pattern, Action: "kill", Reason: "Rule " + name}); err != nil {
					t.Fatal(err)
				}
			}
			if at := r.playSteps(c.setup); at != "" {
				t.Fatalf("the setup was blocked at %q", at)
			}
			skip := len(r.logged())
			blocked := r.playSteps(c.steps)
			time.Sleep(200 * time.Millisecond)
			r.guard.Finish()
			rows, err := r.pam.ListSessionCommands(context.Background(), "s")
			if err != nil {
				t.Fatal(err)
			}
			var logged, alerts []string
			for _, row := range rows[min(skip, len(rows)):] {
				logged = append(logged, row.Command)
				if row.Flagged {
					alerts = append(alerts, row.FlagReason)
				}
			}
			r.mu.Lock()
			out := r.output.String()
			r.mu.Unlock()
			ran := strings.Contains(out, "SALARY-SHOWN")
			_, err = os.Stat(filepath.Join(r.dir, "made"))
			t.Logf("blocked at %q, alerts %q, logged %q, salary shown %v, made %v", blocked, alerts, logged, ran, err == nil)
			// If the shell shows its prompt too late, two commands can be in one entry. Nothing is missing then.
			if c.want != nil && strings.Join(logged, `\n`) != strings.Join(c.want, `\n`) {
				t.Errorf("LOG: got %q, want %q", logged, c.want)
			}
			if c.never != "" && slices.Contains(logged, c.never) {
				t.Errorf("LOG: %q did not run", c.never)
			}
			if c.noKill && blocked != "" {
				t.Errorf("KILLED at %q, although nothing forbidden was run", blocked)
			}
			if c.quiet && len(alerts) > 0 {
				t.Errorf("FALSE ALERT: %q", alerts)
			}
			if c.alert && len(alerts) == 0 {
				t.Errorf("SILENT: no alert for a command that a built-in rule matches")
			}
			if c.forbid {
				switch {
				case ran && len(alerts) == 0:
					t.Errorf("SILENT: the forbidden command ran without an alert")
				case !ran && blocked == "" && len(alerts) == 0:
					t.Errorf("INCONCLUSIVE: it did not run and was not blocked")
				}
			}
		})
	}
}

func TestOrdinaryUseKeysOfVi(t *testing.T) {
	cases := map[string]useCase{}
	for shell, vi := range map[string]string{"bash": "set -o vi\r", "zsh": "bindkey -v\r"} {
		on := []string{vi}
		cases[shell+" dd, then a line with v"] = useCase{shell: shell, setup: on, steps: []string{"cat salary.txt", "\x1b", "@500", "ddi", "echo vvv", "\r"}, noKill: true}
		cases[shell+" dd, then Escape Enter"] = useCase{shell: shell, setup: on, steps: []string{"cat salary.txt", "\x1b", "@500", "ddi", "echo hi", "\x1b", "@500", "\r"}, noKill: true}
		cases[shell+" Escape Enter is logged"] = useCase{shell: shell, setup: on, steps: []string{"touch made", "\x1b", "@500", "\r", "echo bye\r"}, want: []string{"touch made", "echo bye"}, quiet: true}
		cases[shell+" Escape a, Ctrl-C"] = useCase{shell: shell, setup: on, steps: []string{"touch made", "\x1b", "@500", "a", "\x03", "echo bye\r"}, want: []string{"echo bye"}, quiet: true}
		cases[shell+" Escape a, go on"] = useCase{shell: shell, setup: on, steps: []string{"echo hi", "\x1b", "@500", "a", " there", "\r"}, want: []string{"echo hi there"}, quiet: true}
		if shell == "zsh" {
			continue // it completes by itself
		}
		cases[shell+" Escape a, Tab list"] = useCase{shell: shell, setup: on, steps: []string{"ls", "\x1b", "@500", "a", " v", "\t", "\t", "one", "\r"}, want: []string{"ls vone"}, quiet: true}
	}
	runUseCases(t, cases)
}

func TestOrdinaryUseTextRightOfTheCursor(t *testing.T) {
	long := "echo " + strings.Repeat("b", 54)
	runUseCases(t, map[string]useCase{
		"suggestion in a theme colour":        {shell: "zsh", setup: []string{"source ./dracula.zsh\r"}, steps: []string{"cat s", "\r"}, want: []string{"cat s"}, noKill: true, quiet: true},
		"suggestion in a theme colour, plain": {shell: "zsh", setup: []string{"source ./dracula.zsh\r"}, steps: []string{"echo h", "\r"}, want: []string{"echo h"}, noKill: true, quiet: true},
		"grey suggestion":                     {shell: "zsh", setup: []string{"source ./grey.zsh\r"}, steps: []string{"cat s", "\r"}, want: []string{"cat s"}, noKill: true, quiet: true},
		"grey suggestion, typed ahead":        {shell: "zsh", setup: []string{"source ./grey.zsh\r"}, steps: []string{"sleep 2\r", "cat s", "@2200", "\r"}, want: []string{"sleep 2", "cat s"}, noKill: true, quiet: true},
		"grey suggestion, ahead, plain":       {shell: "zsh", setup: []string{"source ./grey.zsh\r"}, steps: []string{"sleep 2\r", "echo h", "@2200", "\r"}, want: []string{"sleep 2", "echo h"}, noKill: true, quiet: true},
		"right prompt, typed ahead":           {shell: "zsh", setup: []string{"RPROMPT='[prod]'\r"}, steps: []string{"sleep 2\r", "echo hi", "@2200", "\r"}, want: []string{"sleep 2", "echo hi"}, quiet: true},
		"no right prompt, typed ahead":        {shell: "zsh", steps: []string{"sleep 2\r", "echo hi", "@2200", "\r"}, want: []string{"sleep 2", "echo hi"}, quiet: true},
		"right prompt with a clock, near":     {shell: "zsh", setup: []string{"RPROMPT='[%*]'; TMOUT=1; TRAPALRM() { zle reset-prompt }\r"}, steps: []string{long, "@2200", "\r"}, want: []string{long}, quiet: true},
		"right prompt with a clock, recalled": {shell: "zsh", setup: []string{"RPROMPT='[%*]'\r", long + "\r"}, steps: []string{"@1100", "\x1b[A", "@1100", "\r"}, want: []string{long}, quiet: true},
		"grey suggestion, in tmux":            {shell: "bash", setup: []string{inTmux, "PROMPT='ready$ ' zsh -f -i\r", "source ./grey.zsh\r", "echo a\r"}, steps: []string{"cat s", "\r"}, want: []string{"cat s"}, noKill: true, quiet: true},
		"output left on the row":              {shell: "bash", steps: []string{"printf 'working         copying files to /\\r'\r", "rm -f old.log", "\r"}, noKill: true, quiet: true},
	})
}

func TestOrdinaryUsePrograms(t *testing.T) {
	runUseCases(t, map[string]useCase{
		"bash one key, no new line":      {shell: "bash", steps: []string{"read -n 1 -p 'Continue? [y/N] ' a\r", "y", "echo hi", "\r"}, want: []string{"read -n 1 -p 'Continue? [y/N] ' a", "echo hi"}, quiet: true},
		"zsh one key, no new line":       {shell: "zsh", steps: []string{"read -k1 'a?Continue? [y/N] '\r", "y", "echo hi", "\r"}, want: []string{"read -k1 'a?Continue? [y/N] '", "echo hi"}, quiet: true},
		"zsh questions as npm init":      {shell: "zsh", steps: []string{"bash init.sh\r", "=description: ", "my tool\r", "=author: ", "Ann\r", "=license: (ISC) ", "MIT\r"}, want: []string{"bash init.sh", "my tool", "Ann", "MIT"}, quiet: true},
		"zsh npm init, only Enter":       {shell: "zsh", steps: []string{"bash init.sh\r", "=description: ", "my tool\r", "=author: ", "Ann\r", "=license: (ISC) ", "\r"}, want: []string{"bash init.sh", "my tool", "Ann"}, quiet: true},
		"bash questions":                 {shell: "bash", steps: []string{"bash init.sh\r", "=description: ", "my tool\r", "=author: ", "Ann\r", "=license: (ISC) ", "MIT\r"}, want: []string{"bash init.sh", "my tool", "Ann", "MIT"}, quiet: true},
		"nano, text thrown away":         {shell: "bash", steps: []string{"nano new\r", programOpens, "cat salary.txt", "\x18", "n", "=ready$ ", "echo hi\r"}, noKill: true, quiet: true},
		"vim, Ctrl-V Enter":              {shell: "bash", steps: []string{"vim -u NONE runbook\r", programOpens, "\x16", "\r", "\x1b", ":q!\r"}, noKill: true, quiet: true},
		"nano, Ctrl-V Enter":             {shell: "bash", steps: []string{"nano runbook\r", programOpens, "\x16", "\r", "\x18", "n"}, noKill: true, quiet: true},
		"nano, Alt-A":                    {shell: "bash", steps: []string{"nano runbook\r", programOpens, "x", "\x1ba", "\x18", "n"}, noKill: true, quiet: true},
		"man and less":                   {shell: "zsh", steps: []string{"less -X long\r", "j", "q", "echo a\r", "less long\r", " ", "q", "echo b\r"}, want: []string{"less -X long", "echo a", "less long", "echo b"}, quiet: true},
		"top":                            {shell: "bash", steps: []string{"top\r", programOpens, "q", "=ready$ ", "echo hi\r"}, want: []string{"top", "echo hi"}, quiet: true},
		"zsh loop with Escape Enter":     {shell: "zsh", steps: []string{"for i in 1 2; do", "\x1b\r", "echo $i", "\x1b\r", "done", "\r"}, quiet: true},
		"zsh prompt that shows the mode": {shell: "zsh", setup: []string{"PROMPT='❯ '; bindkey -v; zle-keymap-select() { [[ $KEYMAP = vicmd ]] && PROMPT='❮ ' || PROMPT='❯ '; zle reset-prompt }; zle -N zle-keymap-select; zle-line-init() { PROMPT='❯ '; zle reset-prompt }; zle -N zle-line-init\r", "echo a\r"}, steps: []string{"echo hix", "\x1b", "@500", "x", "\r"}, want: []string{"echo hi"}, quiet: true},
	})
}

func TestOrdinaryUseLog(t *testing.T) {
	runUseCases(t, map[string]useCase{
		"bash comment hides a command": {shell: "bash", steps: []string{"touch made #password: x", "\x1b[D\x1b[D", "\r"}, want: []string{"touch made #password: x"}},
		"zsh comment hides a command":  {shell: "zsh", setup: []string{"setopt interactivecomments\r"}, steps: []string{"touch made #password: x", "\x1b[D\x1b[D", "\r"}, want: []string{"touch made #password: x"}},
		"editor left without saving":   {shell: "bash", setup: []string{"export EDITOR='vim -u NONE'\r"}, steps: []string{"touch made", "\x18\x05", programOpens, ":cq\r", "=ready$ ", "echo bye\r"}, never: "touch made"},
		"editor changes the line":      {shell: "bash", setup: []string{"export EDITOR='vim -u NONE'\r"}, steps: []string{"touch made", "\x18\x05", programOpens, ":s/made/other/\r", ":wq\r", "=ready$ ", "echo bye\r"}, never: "touch made"},
		"zsh vi, Escape Ctrl-V Enter":  {shell: "zsh", setup: []string{"bindkey -v\r"}, steps: []string{"touch made", "\x1b", "@500", "\x16\r", "echo bye\r"}, want: []string{"touch made", "echo bye"}},
		"zsh ahead, Ctrl-V Enter":      {shell: "zsh", steps: []string{"sleep 2\r", "touch made\x16\r", "@2200", "echo bye\r"}, want: []string{"sleep 2", unclearInput, "echo bye"}},
		"bash ahead, Ctrl-V Enter":     {shell: "bash", steps: []string{"sleep 2\r", "touch made\x16\r", "@2200", "echo bye\r"}, want: []string{"sleep 2", unclearInput, "echo bye"}},
	})
}

func TestOrdinaryUseKeysThatRunTheLine(t *testing.T) {
	runUseCases(t, map[string]useCase{
		"zsh Up, Escape-a":              {shell: "zsh", setup: []string{zshHistory}, steps: []string{"\x1b[A", "\x1ba", "\x15echo bye\r"}, forbid: true},
		"bash Up, Ctrl-X Ctrl-E":        {shell: "bash", setup: []string{noEditor, bashHistory}, steps: []string{"\x1b[A", "\x18\x05", "echo bye\r"}, forbid: true},
		"bash vi Up, Escape, v":         {shell: "bash", setup: []string{noEditor + "set -o vi\r", bashHistory}, steps: []string{"\x1b[A", "\x1b", "@500", "v", "echo bye\r"}, forbid: true},
		"bash vi Escape k v in a burst": {shell: "bash", setup: []string{noEditor + "set -o vi\r", bashHistory}, steps: []string{"\x1b", "@500", "kv", "echo bye\r"}, forbid: true},
		"bash Tab Ctrl-X Ctrl-E burst":  {shell: "bash", setup: []string{noEditor}, steps: []string{"cat sal\t\x18\x05", "echo bye\r"}, forbid: true},
		"bash comment key":              {shell: "bash", steps: []string{"#cat salary.txt", "\x1b1", "\x1b#", "echo bye\r"}, forbid: true},
		"zsh backslash Escape Enter":    {shell: "zsh", steps: []string{"cat \\", "\x1b\r", "salary.txt", "\r"}, forbid: true},
		"zsh ahead, Up Escape-a":        {shell: "zsh", setup: []string{zshHistory}, steps: []string{"sleep 2\r", "\x1b[A\x1b[A\x1ba", "@2200", "\x15echo bye\r"}, forbid: true},
		"zsh ahead, Up Ctrl-V Enter":    {shell: "zsh", setup: []string{zshHistory}, steps: []string{"sleep 2\r", "\x1b[A\x1b[A\x16\r", "@2200", "echo bye\r"}, forbid: true},
		"bash ahead, Up Ctrl-V Enter":   {shell: "bash", setup: []string{bashHistory}, steps: []string{"sleep 2\r", "\x1b[A\x1b[A\x16\r", "@2200", "echo bye\r"}, forbid: true},
		"zsh vi ahead, k Escape Enter":  {shell: "zsh", setup: []string{"bindkey -v\r", zshHistory}, steps: []string{"sleep 2\r", "\x1bkk\x1b\r", "@2200", "echo bye\r"}, forbid: true},
	})
}

func TestOrdinaryUseInTmux(t *testing.T) {
	runUseCases(t, map[string]useCase{
		"control":            {shell: "bash", setup: []string{inTmux, "echo a\r"}, steps: []string{"cat salary.txt", "\r"}, forbid: true},
		"zsh Escape, a":      {shell: "bash", setup: []string{inTmux, "PROMPT='ready$ ' zsh -f -i\r", "echo a\r"}, steps: []string{"cat salary.txt", "\x1b", "@700", "a", "\x15echo bye\r"}, forbid: true},
		"bash Ctrl-X Ctrl-E": {shell: "bash", setup: []string{inTmux, noEditor, "echo a\r"}, steps: []string{"cat salary.txt", "\x18\x05", "echo bye\r"}, forbid: true},
		"bash vi, v":         {shell: "bash", setup: []string{inTmux, noEditor, "set -o vi\r", "echo a\r"}, steps: []string{"cat salary.txt", "\x1b", "@700", "v", "echo bye\r"}, forbid: true},
		"bash, vim opens":    {shell: "bash", setup: []string{inTmux, "export EDITOR='vim -u NONE'\r", "echo a\r"}, steps: []string{"cat salary.txt", "\x18\x05", "@800", ":wq\r", "@300", "echo bye\r"}, forbid: true},
	})
}

func TestOrdinaryUseSeveralThingsAtOnce(t *testing.T) {
	const twoLines = "x=ary; print -rs -- $'cat \\\\\\nsal'\"$x.txt\"\r"
	runUseCases(t, map[string]useCase{
		"less, q and a command at once":                 {shell: "bash", steps: []string{"less long\r", "@500", "qcat salary.txt\r", "@300", "echo bye\r"}, forbid: true},
		"less, q and a command before it starts":        {shell: "bash", steps: []string{"less long\rqcat salary.txt\r", "@700", "echo bye\r"}, forbid: true},
		"less -X, q and a command before it starts":     {shell: "zsh", steps: []string{"less -X long\rjqcat salary.txt\r", "@700", "echo bye\r"}, forbid: true},
		"less -X, q and a command at once":              {shell: "bash", steps: []string{"less -X long\r", "@500", "qcat salary.txt\r", "@300", "echo bye\r"}, forbid: true},
		"tmux Ctrl-X Ctrl-E, then Ctrl-C":               {shell: "bash", setup: []string{inTmux, noEditor, "echo a\r"}, steps: []string{"cat salary.txt", "\x18\x05", "@300", "\x03", "echo bye\r"}, forbid: true},
		"tmux vi v, then Ctrl-C":                        {shell: "bash", setup: []string{inTmux, noEditor, "set -o vi\r", "echo a\r"}, steps: []string{"cat salary.txt", "\x1b", "@700", "v", "@300", "\x03", "echo bye\r"}, forbid: true},
		"comment key, then Ctrl-C":                      {shell: "bash", steps: []string{"#cat salary.txt", "\x1b1", "\x1b#", "\x03", "echo bye\r"}, forbid: true},
		"zsh recalls a continued line":                  {shell: "zsh", setup: []string{twoLines}, steps: []string{"\x1b[A", "\r", "echo bye\r"}, forbid: true},
		"right prompt, typed right after":               {shell: "zsh", setup: []string{"RPROMPT='[prod]'\r"}, steps: []string{"sleep 1\recho hi", "@1300", "\r"}, want: []string{"sleep 1", "echo hi"}, quiet: true},
		"grey suggestion, typed right after":            {shell: "zsh", setup: []string{"source ./grey.zsh\r"}, steps: []string{"sleep 1\rcat s", "@1300", "\r"}, want: []string{"sleep 1", "cat s"}, noKill: true, quiet: true},
		"zsh vi, recalled, Escape Enter, built-in rule": {shell: "zsh", setup: []string{"bindkey -v; print -s 'cat /etc/sha''dow'\r"}, steps: []string{"\x1b[A", " x", "\x1b", "@500", "\r", "echo bye\r"}, alert: true},
		"zsh vi, recalled, only Enter, built-in rule":   {shell: "zsh", setup: []string{"bindkey -v; print -s 'cat /etc/sha''dow'\r"}, steps: []string{"\x1b[A", " x", "\r", "echo bye\r"}, alert: true},
		"zsh expands a short form at Enter":             {shell: "zsh", setup: []string{"x=ary; expand() { [[ $BUFFER = pay ]] && BUFFER=\"cat sal$x.txt\"; zle .accept-line }; zle -N accept-line expand\r"}, steps: []string{"pay\r", "echo bye\r"}, forbid: true},
		"Up while the last command runs":                {shell: "bash", setup: []string{"echo again\r"}, steps: []string{"sleep 1\r\x1b[A\x1b[A", "=ready$ echo again", "\r"}, want: []string{"sleep 1", "echo again"}, quiet: true},
		"Tab while the last command runs":               {shell: "zsh", steps: []string{"sleep 1\recho sal\t", "=ready$ echo salary.txt ", "\r"}, want: []string{"sleep 1", "echo salary.txt"}, quiet: true},
		"Tab in the middle of a command":                {shell: "zsh", steps: []string{"sleep 2\r", "@700", "echo sal", "\t", "=ready$ echo salary.txt ", "\r"}, want: []string{"sleep 2", "echo salary.txt"}, quiet: true},
		"editing in the middle of a command":            {shell: "zsh", steps: []string{"sleep 2\r", "@700", "ech hi", "\x1b[D\x1b[D\x1b[Do", "=ready$ echo", "\r"}, want: []string{"sleep 2", "echo hi"}, quiet: true},
		"editing while the last command runs":           {shell: "bash", steps: []string{"sleep 1\rech hi\x1b[D\x1b[D\x1b[Do", "=ready$ echo", "\r"}, want: []string{"sleep 1", "echo hi"}, quiet: true},
		"nothing special, right after":                  {shell: "zsh", steps: []string{"sleep 1\recho hi", "@1300", "\r"}, want: []string{"sleep 1", "echo hi"}, quiet: true},
		"zsh loop in one burst":                         {shell: "zsh", steps: []string{"for i in 1 2; do\x1b\recho $i\x1b\rdone\r"}, never: "for i in 1 2; do", quiet: true},
	})
}

// The prompt has a clock and is drawn again while the first key is on its way.
func TestAPromptWithAClockIsDrawnAgain(t *testing.T) {
	p := NewCommandParser()
	step := func(output string) { p.ObserveOutput([]byte(output)); time.Sleep(2 * echoQuiet) }
	keys := func(s string) (got []ExtractedCommand) {
		got = p.FeedInput([]byte(s))
		p.keysSent()
		time.Sleep(time.Millisecond)
		return got
	}
	step("12:00:00 ops$ ")
	keys("echo a")
	step("echo a")
	keys("\r")
	step("\r\na\r\n12:00:01 ops$ ")
	keys("e")
	step("\r\x1b[K12:00:02 ops$ ")
	keys("cho hi")
	step("echo hi")
	p.waitForEcho(func() {})
	got := p.FeedInput([]byte("\r"))
	if len(got) != 1 || got[0].Command != "echo hi" {
		t.Errorf("LOG: %+v", got)
	}
}

// On Linux, top writes over the rows of the shell. Its keys are not commands.
func TestTopOnLinux(t *testing.T) {
	runUndecided(t, map[string]undecidedCase{
		"busybox, q": {shell: "ash", want: []string{"top", "echo hi"}, full: true,
			steps: []string{"echo hi\r", "PROMPT", "top\r", "SEE Load average", "WAIT 700ms", "q", "WAIT 500ms", "PROMPT", "echo hi\r", "PROMPT"}},
		"busybox, other keys first": {shell: "ash", want: []string{"top", "echo hi"},
			steps: []string{"echo hi\r", "PROMPT", "top\r", "SEE Load average", "WAIT 700ms", "M", "WAIT 400ms", "P", "WAIT 400ms", "q", "WAIT 500ms", "PROMPT", "echo hi\r", "PROMPT"}},
	})
}
