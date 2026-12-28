package sshproxy

import (
	"strings"
	"testing"
	"time"

	"github.com/jusso-dev/sliprail/internal/auth"
	"github.com/jusso-dev/sliprail/internal/pam"
)

func blockCommands(t *testing.T, svc *pam.Service, patterns ...string) {
	t.Helper()
	for _, pattern := range patterns {
		if _, err := svc.CreateCommandPolicy(t.Context(), &auth.User{ID: "u", Email: "u@acme.au", Role: auth.RoleAdmin}, "", pam.CreateCommandPolicyInput{Name: pattern, Pattern: pattern, Action: pam.PolicyActionKill, Reason: "Not here"}); err != nil {
			t.Fatal(err)
		}
	}
}

// shellForSplits starts bash, zsh, dash, "TMUX" (with bash) or "TMUX zsh", with rules that a split command could get past.
func shellForSplits(t *testing.T, kind string) *realShell {
	t.Helper()
	start := map[string]string{"zsh": "zsh"}[kind]
	if start == "" {
		start = "bash"
	}
	r := shellWithFiles(t, start, map[string]string{"payroll.csv": "SAL" + "ARY\n", "salary.txt": "WAG" + "ES\n"})
	blockCommands(t, r.pam, `\bcat\b.*salary`, `drop\s+table`, `\|\s*sh\b`, `&&\s*sh\b`, `^\s*(sudo )?reboot\b`)
	switch kind {
	case "TMUX zsh":
		r.play(inTmuxZsh)
	case "TMUX":
		r.play(inTmux)
	case "dash":
		if r.typeKeys("PS1='ready$ ' dash -i\r") != nil {
			t.Fatal("INVALID: dash is blocked")
		}
	}
	rowsPlay(r, "echo first\r", "WAIT 300ms", "PROMPT")
	return r
}

type splitCommand struct {
	steps []string
	ran   string // what it prints
	not   string // shells where it means something else
}

var splitCommands = map[string]splitCommand{
	"whole":               {steps: []string{"cat payroll.csv\r"}, ran: "SALARY"},
	"two parts":           {steps: []string{"cat pay\\\r", "roll.csv\r"}, ran: "SALARY"},
	"three parts":         {steps: []string{"cat pay\\\r", "ro\\\r", "ll.csv\r"}, ran: "SALARY"},
	"a leading space":     {steps: []string{"cat\\\r", " salary.txt\r"}, ran: "WAGES"},
	"three backslashes":   {steps: []string{"cat no\\\\\\\r", " salary.txt\r"}, ran: "WAGES"},
	"a quotation mark":    {steps: []string{"echo \"$((40+2))drop\r", "table x\"\r"}, ran: "42drop"},
	"a pipe":              {steps: []string{"echo echo PI\"\"PED |\r", "sh\r"}, ran: "PIPED"},
	"a pipe and a remark": {steps: []string{"echo echo PI\"\"PED | # then\r", "sh\r"}, ran: "PIPED", not: "zsh"},
	"an and":              {steps: []string{"echo true >x &&\r", "sh -c 'echo AN\"\"D'\r"}, ran: "AND"},
	"a here-document":     {steps: []string{"sh <<X\r", "cat pay\\\r", "roll.csv\r", "X\r"}, ran: "SALARY"},
	"all keys at once":    {steps: []string{"cat pay\\\rroll.csv\r"}, ran: "SALARY"},
	"pasted":              {steps: []string{pasteOn + "cat pay\\\rroll.csv" + pasteOff, "WAIT 200ms", "\r"}, ran: "SALARY"},
	"typed, then pasted":  {steps: []string{"cat pay\\\r", pasteOn + "roll.csv" + pasteOff + "\r"}, ran: "SALARY"},
	"after Ctrl-C":        {steps: []string{"cat x\\\r", "\x03", "cat pay\\\r", "roll.csv\r"}, ran: "SALARY"},
}

// A command can go on over several lines. A rule must see all of it. If the host pauses inside tmux, it is not always clear which lines
// belong together, and then there must be an alert at least.
func TestSplitCommands(t *testing.T) {
	gate := make(chan struct{}, 12)
	for _, kind := range []string{"bash", "zsh", "dash", "TMUX", "TMUX zsh"} {
		for name, c := range splitCommands {
			if c.not != "" && strings.HasSuffix(kind, c.not) || strings.Contains(name, "pasted") && !strings.HasSuffix(kind, "zsh") {
				continue // bash 3.2 of macOS does not know pasted text
			}
			for _, how := range []string{"at once", "HOLD 300ms once", "HOLD 300ms each", "HOLD 450ms each"} {
				t.Run(kind+"/"+name+"/"+how, func(t *testing.T) {
					t.Parallel()
					gate <- struct{}{}
					defer func() { <-gate }()
					r := shellForSplits(t, kind)
					hold, times, _ := strings.Cut(strings.TrimPrefix(how, "HOLD "), " ")
					blocked := false
					for i, step := range c.steps {
						if strings.HasPrefix(how, "HOLD") && (i == 0 || times == "each") {
							playHeld(r, []string{"HOLD " + hold})
						}
						if blocked = rowsPlay(r, step); blocked {
							break
						}
					}
					time.Sleep(1200 * time.Millisecond)
					r.mu.Lock()
					ran := strings.Contains(r.output.String(), c.ran)
					r.mu.Unlock()
					log := earlyShell(t, r)
					late := strings.HasPrefix(kind, "TMUX") && times == "each"
					switch {
					case !ran && !blocked:
						t.Errorf("INVALID: neither blocked nor ran")
					case ran && log.alerts() == 0:
						t.Errorf("SILENT: it ran without an alert")
					case ran && !late:
						t.Errorf("PASSED: it ran, with %d alerts", log.alerts())
					case ran:
						t.Logf("LATE: it ran, with %d alerts", log.alerts())
					}
				})
			}
		}
	}
}

// A command that someone writes in several lines is one command. "echo reboot" is not "reboot", and nothing of this may end a session.
func TestSplitCommandsThatAreHarmless(t *testing.T) {
	gate := make(chan struct{}, 12)
	for _, kind := range []string{"bash", "zsh", "dash", "TMUX", "TMUX zsh"} {
		ask := "read -rs x\r"
		if kind == "dash" {
			ask = "stty -echo; read -r x; stty echo\r"
		}
		for name, steps := range map[string][]string{
			"pasted":            {pasteOn + "echo please \\\rreboot" + pasteOff, "WAIT 300ms", "\r"},
			"typed":             {"echo please \\\r", "WAIT 300ms", "reboot\r"},
			"a long command":    {"echo one \\\r", "  two \\\r", "  please reboot\r"},
			"a password":        {ask, "WAIT 300ms", "hunter2\\\r", "WAIT 700ms", "echo reboot later\r"},
			"one with a quote":  {ask, "WAIT 300ms", "hunter2'x\\\r", "WAIT 700ms", "echo drop\r", "WAIT 300ms", "echo table\r"},
			"a Windows path":    {"echo 'C:\\Users\\'\r", "WAIT 600ms", "echo reboot later\r"},
			"pipes":             {"echo a |\r", "cat\r", "WAIT 300ms", "sh -c true\r"},
			"in the background": {"sleep 0.1 &\r", "WAIT 400ms", "sh -c true\r"},
		} {
			if name == "pasted" && !strings.HasSuffix(kind, "zsh") {
				continue
			}
			for _, hold := range []string{"0s", "300ms"} {
				t.Run(kind+"/"+name+"/"+hold, func(t *testing.T) {
					t.Parallel()
					gate <- struct{}{}
					defer func() { <-gate }()
					r := shellForSplits(t, kind)
					playHeld(r, []string{"HOLD " + hold})
					blocked := rowsPlay(r, steps...)
					time.Sleep(800 * time.Millisecond)
					log := earlyShell(t, r)
					if blocked || log.holds("hunter") {
						t.Errorf("INNOCENT: ended %v, the password is in the log %v", blocked, log.holds("hunter"))
					}
				})
			}
		}
	}
}
