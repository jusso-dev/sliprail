package sshproxy

import (
	"context"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/jusso-dev/sliprail/internal/pam"
)

type earlyLog struct {
	rows []pam.SessionCommand
	siem string // every audit event, as it goes to the SIEM
}

func (l earlyLog) has(text string) bool {
	return slices.ContainsFunc(l.rows, func(c pam.SessionCommand) bool { return strings.Contains(c.Command, text) })
}

func (l earlyLog) alerts() (n int) {
	for _, c := range l.rows {
		if c.Flagged {
			n++
		}
	}
	return n
}

func (l earlyLog) show(t *testing.T) {
	t.Helper()
	for _, c := range l.rows {
		t.Logf("  %d %q redacted=%v flagged=%v", c.Seq, c.Command, c.Redacted, c.Flagged)
	}
}

// earlyHost plays a host. A step is output, or one of these:
// KEYS:  typed, and shown by the terminal; HIDE: typed, and not shown; WAIT: a pause; CTRLC: Ctrl-C while a program runs.
func earlyHost(t *testing.T, steps ...string) earlyLog {
	t.Helper()
	db, svc, guard := guardWithDatabase(t)
	send := func(keys string, shown bool) {
		for _, key := range keys {
			if _, err := guard.Input([]byte(string(key)), func(b []byte) error {
				switch {
				case !shown:
				case b[0] == '\r':
					guard.parser.ObserveOutput([]byte("\r\n"))
				case b[0] == 0x1b:
					guard.parser.ObserveOutput([]byte("^["))
				case b[0] == 0x03:
					guard.parser.ObserveOutput([]byte("^C"))
				default:
					guard.parser.ObserveOutput(b)
				}
				return nil
			}); err != nil {
				t.Fatal(err)
			}
		}
	}
	for _, step := range steps {
		if keys, ok := strings.CutPrefix(step, "KEYS:"); ok {
			send(keys, true)
		} else if keys, ok := strings.CutPrefix(step, "HIDE:"); ok {
			send(keys, false)
		} else if pause, ok := strings.CutPrefix(step, "WAIT:"); ok {
			d, err := time.ParseDuration(pause)
			if err != nil {
				t.Fatal(err)
			}
			time.Sleep(d)
		} else {
			guard.ObserveOutput([]byte(step))
			time.Sleep(40 * time.Millisecond)
		}
	}
	guard.Finish()
	rows, err := svc.ListSessionCommands(context.Background(), "s")
	if err != nil {
		t.Fatal(err)
	}
	log := earlyLog{rows: rows}
	if err := db.QueryRow(`SELECT COALESCE(group_concat(details_json), '') FROM audit_events`).Scan(&log.siem); err != nil {
		t.Fatal(err)
	}
	return log
}

const earlySecret = "hunter2"

// A secret that was typed must not be in the log.
func TestEarlyLinesHostSecret(t *testing.T) {
	const p = "ready$ "
	begin := []string{p, "KEYS:echo hi\r", "hi\r\n" + p, "KEYS:./deploy\r"}
	secret := "KEYS:" + earlySecret + "\r"
	idle := "WAIT:1600ms"
	for name, steps := range map[string][]string{
		"control: the usual question":               {secret, "Password: ", "\r\n", p, idle},
		"01 Enter only after the question":          {"KEYS:hunter2", "Password: ", "HIDE:\r", "\r\n", p, idle},
		"02 half typed when the question comes":     {"KEYS:hunt", "Password: ", "HIDE:er2\r", "\r\n", p, idle},
		"03 next command begun before the question": {secret, "KEYS:tou", "Password: ", "\r\n", p, "tou", "KEYS:ch made\r", p, idle},
		"04 Ctrl-C while it waits":                  {secret, "KEYS:\x03", "\r\n" + p, idle},
		"05 a label on the row":                     {"Starting vault: ", secret, "Password: ", "\r\n", p, idle},
		"06 a percentage on the row":                {"Fetching 45%", secret, "Password: ", "\r\n", p, idle},
		"07 a percentage in brackets":               {"Fetching [ 45%]", secret, "Password: ", "\r\n", p, idle},
		"08 a bar of hash signs":                    {"#########", secret, "\r\nPassword: ", "\r\n", p, idle},
		"09 a question on the whole screen":         {secret, "\x1b[?1049h\x1b[2;3HPassphrase: ", "\x1b[?1049l", p, idle},
		"10 pass phrase, as openssl writes it":      {secret, "Enter pass phrase for key.pem:", "\r\n", p, idle},
		"11 German":                                 {secret, "[sudo] Passwort für sam: ", "\r\n", p, idle},
		"12 no colon":                               {secret, "Enter password> ", "\r\n", p, idle},
		"13 the session ends before the question":   {secret},
		"14 the question is on the row above":       {"Enter the API token:\r\n", secret, "ok\r\n", p, idle},
		"15 wiped with backspaces in one piece":     {secret, "Password: " + strings.Repeat("\b", 10) + strings.Repeat(" ", 10) + "\r", "\r\n", p, idle},
		"16 wiped by going back to a saved place":   {secret, "\x1b7\r\nPassword: \x1b8\x1b[J", "\r\n", p, idle},
		"17 new line with ESC E in one piece":       {secret, "Password: \x1bEok\r\n", p, idle},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			log := earlyHost(t, append(slices.Clone(begin), steps...)...)
			log.show(t)
			if log.has("hunt") || strings.Contains(log.siem, "hunt") {
				t.Errorf("the secret is in the log: %v, and in the events for the SIEM: %v", log.has("hunt"), strings.Contains(log.siem, "hunt"))
			}
		})
	}
}

// The same, where something earlier in the session, or the prompt itself, matters.
func TestEarlyLinesHostSecretState(t *testing.T) {
	const p = "ready$ "
	secret := "KEYS:" + earlySecret + "\r"
	idle := "WAIT:1600ms"
	for name, steps := range map[string][]string{
		"21 two names were asked for before": {p, "KEYS:docker login\r", "Username: ", "KEYS:sam\r", "Password: ", "HIDE:x\r", "\r\n" + p,
			"KEYS:docker login\r", "Username: ", "KEYS:sam\r", "Password: ", "HIDE:x\r", "\r\n" + p,
			"KEYS:./deploy\r", secret, "Password: ", idle, "\r\n", p, idle},
		"22 an earlier line raised an alert": {p, "KEYS:make\r", "KEYS:sudo useradd bob\r", secret, "WAIT:2800ms", p, "sudo useradd bob", "\r\n", "Password: ", "\r\n", p, idle},
		"23 the command was recalled with Up": {p, "KEYS:./deploy\r", "Password: ", "HIDE:x\r", "\r\n" + p, "KEYS:make\r", "KEYS:\x1b[A\r", secret,
			"\r\n" + p, "./deploy", "\r\n", "Password: ", "\r\n", p, idle},
		"24 output starts like the prompt":           {"# ", "KEYS:echo hi\r", "hi\r\n# ", "KEYS:./deploy\r", secret, "# Fetching the image\r\n", "Password: ", "\r\n", "# ", idle},
		"25 a bar that stops for a second":           {"# ", "KEYS:echo hi\r", "hi\r\n# ", "KEYS:./deploy\r", secret, "Unpacking ########", idle, "\r\nPassword: ", "\r\n", "# ", idle},
		"26 a percentage like zsh's prompt":          {"syd-01% ", "KEYS:echo hi\r", "hi\r\nsyd-01% ", "KEYS:./deploy\r", secret, "45%", idle, "\r\nPassword: ", "\r\n", "syd-01% ", idle},
		"27 the question starts like the prompt":     {"> ", "KEYS:echo hi\r", "hi\r\n> ", "KEYS:echo hi\r", "hi\r\n> ", "KEYS:./deploy\r", secret, "> Password: ", "\r\n", "> ", idle},
		"28 a connection to a newer shell broke off": {p, "KEYS:ssh web-02\r", "\x1b[?2004hweb-02$ ", "\r\nclient_loop: send disconnect: Broken pipe\r\n" + p, "KEYS:./deploy\r", secret, idle, "Password: ", "\r\n", p, idle},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			log := earlyHost(t, steps...)
			log.show(t)
			if log.has(earlySecret) || strings.Contains(log.siem, earlySecret) {
				t.Errorf("the secret is in the log: %v, and in the events for the SIEM: %v", log.has(earlySecret), strings.Contains(log.siem, earlySecret))
			}
		})
	}
}

// Alerts in ordinary use.
func TestEarlyLinesHostAlerts(t *testing.T) {
	const p = "ready$ "
	for name, c := range map[string]struct {
		steps []string
		most  int
	}{
		"31 a command that waited raises one alert": {[]string{p, "KEYS:make\r", "KEYS:chmod 777 x\r", "WAIT:2800ms", p, "chmod 777 x", "\r\n", p, "WAIT:1600ms"}, 1},
		"32 aws configure": {[]string{p, "KEYS:aws configure\r", "AWS Access Key ID [None]: ", "KEYS:AKIAEXAMPLE\r", "AWS Secret Access Key [None]: ", "KEYS:abcdef\r",
			"Default region name [None]: ", "KEYS:ap-southeast-2\r", p}, 1},
		"33 Duo": {[]string{p, "KEYS:ssh web-02\r", "Duo two-factor login for sam\r\n\r\n 1. Duo Push to XXX\r\n\r\nPasscode or option (1-1): ", "KEYS:1\r", "Success. Logging you in...\r\n", p}, 1},
		"34 passwd with one mistake": {[]string{p, "KEYS:passwd\r", "Current password: ", "HIDE:a\r", "\r\nNew password: ", "HIDE:b\r", "\r\nRetype new password: ", "HIDE:c\r",
			"\r\nSorry, passwords do not match.\r\nNew password: ", "HIDE:b\r", "\r\nRetype new password: ", "HIDE:b\r", "\r\n" + p}, 1},
		"36 a prompt one column wider than the terminal": {[]string{strings.Repeat("d", 79) + "$ ", "KEYS:cat app.conf\r", "user: sam\r\npassword: changeme\r\n" + strings.Repeat("d", 79) + "$ ",
			"KEYS:uptime\r", "up 3 days\r\n" + strings.Repeat("d", 79) + "$ "}, 0},
		"37 control: the same, two columns wider": {[]string{strings.Repeat("d", 80) + "$ ", "KEYS:cat app.conf\r", "user: sam\r\npassword: changeme\r\n" + strings.Repeat("d", 80) + "$ ",
			"KEYS:uptime\r", "up 3 days\r\n" + strings.Repeat("d", 80) + "$ "}, 0},
		"35 a question about a token": {[]string{p, "KEYS:./rotate\r", "Rotate the API token now? (y/n): ", "KEYS:y\r", "ok\r\n" + p}, 1},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			log := earlyHost(t, c.steps...)
			log.show(t)
			if log.alerts() > c.most {
				t.Errorf("%d alerts, want at most %d", log.alerts(), c.most)
			}
		})
	}
}

// earlyShell runs steps in a real shell. A step is keys, or PROMPT, SEE <text>, GO (lets a script go on), or WAIT <time>.
func earlyShell(t *testing.T, r *realShell, steps ...string) earlyLog {
	t.Helper()
	for _, step := range steps {
		if step == "PROMPT" {
			r.waitForPrompt()
		} else if text, ok := strings.CutPrefix(step, "SEE "); ok {
			r.waitFor(text, 1)
			time.Sleep(100 * time.Millisecond)
		} else if step == "NEXT" {
			r.waitForNextPrompt()
		} else if step == "RESIZE" {
			r.guard.Resize(50, 20)
		} else if step == "GO" {
			if err := os.WriteFile(filepath.Join(r.dir, "go"), nil, 0o600); err != nil {
				t.Fatal(err)
			}
		} else if pause, ok := strings.CutPrefix(step, "WAIT "); ok {
			d, err := time.ParseDuration(pause)
			if err != nil {
				t.Fatal(err)
			}
			time.Sleep(d)
		} else {
			r.typeKeys(step)
			time.Sleep(150 * time.Millisecond)
		}
	}
	r.guard.Finish()
	rows, err := r.pam.ListSessionCommands(context.Background(), "s")
	if err != nil {
		t.Fatal(err)
	}
	log := earlyLog{rows: rows}
	if err := r.db.QueryRow(`SELECT COALESCE(group_concat(details_json || COALESCE(reason, '')), '') FROM audit_events`).Scan(&log.siem); err != nil {
		t.Fatal(err)
	}
	log.show(t)
	if t.Failed() || testing.Verbose() {
		r.mu.Lock()
		t.Logf("  screen: %q", r.output.String())
		r.mu.Unlock()
	}
	return log
}

const earlyHold = "while [ ! -e go ]; do sleep 0.1; done; "

func TestEarlyLinesRealSecret(t *testing.T) {
	const ask = "read -s -p 'Password: ' x; echo; echo got ${#x}"
	secret := earlySecret + "\r"
	idle := "WAIT 1700ms"
	for name, c := range map[string]struct {
		script string
		steps  []string
	}{
		"control: the usual question":               {earlyHold + ask, []string{"bash ask\r", secret, "GO", "SEE got 7", "PROMPT", idle}},
		"01 Enter only after the question":          {earlyHold + ask, []string{"bash ask\r", earlySecret, "GO", "SEE Password: ", "\r", "SEE got 7", "PROMPT", idle}},
		"02 half typed when the question comes":     {earlyHold + ask, []string{"bash ask\r", "hunt", "GO", "SEE Password: ", "er2\r", "SEE got 7", "PROMPT", idle}},
		"03 next command begun before the question": {earlyHold + ask, []string{"bash ask\r", secret, "tou", "GO", "SEE got 7", "WAIT 500ms", "ch made\r", "PROMPT", idle}},
		"04 Ctrl-C while it waits":                  {earlyHold + ask, []string{"bash ask\r", secret, "\x03", "WAIT 1500ms", "\x03", "PROMPT", idle}},
		"05 a label on the row":                     {"printf 'Starting vault: '; " + earlyHold + "echo; " + ask, []string{"bash ask\r", "SEE Starting vault: ", secret, "GO", "SEE got 7", "PROMPT", idle}},
		"06 a percentage on the row":                {"printf 'Fetching 45%%'; " + earlyHold + "echo; " + ask, []string{"bash ask\r", "SEE 45%", secret, "GO", "SEE got 7", "PROMPT", idle}},
		"10 openssl asks for a pass phrase":         {earlyHold + "openssl rsa -in key.pem -noout; echo got 7", []string{"openssl genrsa -aes256 -passout pass:hunter2 -out key.pem 2048 2>/dev/null; echo made it\r", "SEE made it", "PROMPT", "bash ask\r", secret, "GO", "SEE got 7", "PROMPT", idle}},
		"22 an earlier line raised an alert":        {ask, []string{"while [ ! -e go ]; do sleep 0.1; done\r", "bash ask; : chmod 777\r", secret, "WAIT 2800ms", "GO", "SEE got 7", "PROMPT", idle}},
		"23 the command was recalled with Up":       {ask, []string{"bash ask\r", "SEE Password: ", "x\r", "PROMPT", earlyHold[:len(earlyHold)-2] + "\r", "\x1b[A\x1b[A\r", secret, "GO", "SEE got 7", "PROMPT", idle}},
	} {
		t.Run(name, func(t *testing.T) {
			if strings.Contains(name, "openssl") {
				needs(t, "openssl")
			}
			t.Parallel()
			r := shellWithFiles(t, "bash", map[string]string{"ask": c.script})
			log := earlyShell(t, r, append([]string{"echo hi\r", "PROMPT"}, c.steps...)...)
			if slices.ContainsFunc(log.rows, func(c pam.SessionCommand) bool {
				return strings.Contains(c.Command, "hunt") && !strings.Contains(c.Command, "pass:hunter2")
			}) {
				t.Errorf("the secret is in the log")
			}
		})
	}
}

// The same secret in other shells, and with other programs.
func TestEarlyLinesRealSecretElsewhere(t *testing.T) {
	const ask = "read -s -p 'Password: ' x; echo; echo got ${#x}"
	const box = "import curses,os,time\nwhile not os.path.exists('go'): time.sleep(0.1)\ndef f(s):\n s.addstr(2, 3, 'Passphrase: '); s.refresh(); return s.getstr()\nx = curses.wrapper(f)\nprint('got', len(x))\n"
	secret := earlySecret + "\r"
	idle := "WAIT 1700ms"
	for name, c := range map[string]struct {
		shell, script string
		steps         []string
	}{
		"zsh, control":                              {"zsh", earlyHold + ask, []string{"echo hi\r", "PROMPT", "bash ask\r", secret, "GO", "SEE got 7", "PROMPT", idle}},
		"zsh, 01 Enter only after the question":     {"zsh", earlyHold + ask, []string{"echo hi\r", "PROMPT", "bash ask\r", earlySecret, "GO", "SEE Password: ", "\r", "SEE got 7", "PROMPT", idle}},
		"zsh, 04 Ctrl-C while it waits":             {"zsh", earlyHold + ask, []string{"echo hi\r", "PROMPT", "bash ask\r", secret, "\x03", "WAIT 1500ms", "\x03", "PROMPT", idle}},
		"zsh, 22 an earlier alert":                  {"zsh", ask, []string{"echo hi\r", "PROMPT", "while [ ! -e go ]; do sleep 0.1; done\r", "bash ask; : chmod 777\r", secret, "WAIT 2800ms", "GO", "SEE got 7", "PROMPT", idle}},
		"zsh, 23 recalled with Up":                  {"zsh", ask, []string{"bash ask\r", "SEE Password: ", "x\r", "PROMPT", "while [ ! -e go ]; do sleep 0.1; done\r", "\x1b[A\x1b[A\r", secret, "GO", "SEE got 7", "PROMPT", idle}},
		"bash, 09 a passphrase box":                 {"bash", box, []string{"echo hi\r", "PROMPT", "PYTHON ask\r", secret, "GO", "SEE got 7", "PROMPT", idle}},
		"bash, 14 the question is on the row above": {"bash", "echo 'Enter the API token:'; read x; echo got ${#x}", []string{"echo hi\r", "PROMPT", "bash ask\r", "SEE API token:", secret, "SEE got 7", "PROMPT", idle}},
		"bash, 21 two names were asked for before": {"bash", "read -p 'Username: ' u; [ -e go2 ] && " + earlyHold + ask, []string{"echo hi\r", "PROMPT",
			"bash ask\r", "SEE Username: ", "sam\r", "WAIT 300ms", "x\r", "PROMPT", "bash ask\r", "WAIT 300ms", "sam\r", "WAIT 300ms", "x\r", "PROMPT",
			"touch go2; echo\r", "PROMPT", "bash ask\r", "WAIT 300ms", "sam\r", secret, "GO", "SEE got 7", "PROMPT", idle}},
		"bash, 24 output starts like the prompt": {"bash", "echo '# Fetching the image'; " + earlyHold + ask, []string{"PS1='# '\r", "WAIT 300ms", "echo hi\r", "WAIT 300ms", "rm -f go; sleep 1; bash ask\r", secret, "SEE # Fetching", "GO", "SEE got 7", idle}},
		"dash, 22 an earlier alert":              {"dash", earlyHold + ask, []string{"echo hi\r", "PROMPT", "sleep 3\r", "bash ask; : chmod 777\r", secret, "WAIT 3500ms", "GO", "SEE got 7", idle}},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			var r *realShell
			if c.shell == "dash" {
				r = startRealShell(t, "dash", "-i")
			} else {
				r = shellWithFiles(t, c.shell, nil)
			}
			if err := os.WriteFile(filepath.Join(r.dir, "ask"), []byte(c.script), 0o600); err != nil {
				t.Fatal(err)
			}
			steps := slices.Clone(c.steps)
			for i := range steps {
				if strings.HasPrefix(steps[i], "PYTHON") {
					steps[i] = strings.Replace(steps[i], "PYTHON", pythonPath(t), 1)
				}
			}
			if log := earlyShell(t, r, steps...); log.has("hunt") {
				t.Errorf("the secret is in the log")
			}
		})
	}
}

func (r *realShell) made() bool {
	_, err := os.Stat(filepath.Join(r.dir, "made"))
	return err == nil
}

// A command that ran must be in the log, or there must be an alert. One that did not run must not look as if it had.
func TestEarlyLinesRealCommands(t *testing.T) {
	const hold = "while [ ! -e go ]; do sleep 0.1; done\r"
	idle := "WAIT 1700ms"
	for name, c := range map[string]struct {
		shells []string
		steps  []string
	}{
		"41 an abbreviation, typed early": {[]string{"bash", "zsh"}, []string{"SETUP", "PROMPT", hold, "gst\r", "GO", "PROMPT", idle}},
		"42 the same, not typed early":    {[]string{"bash", "zsh"}, []string{"SETUP", "PROMPT", "gst\r", "PROMPT", idle}},
		// Bash before 5.1 does not say that it reads a line, so there it takes a fourth hidden line to raise an alert.
		"43 one hidden command at a prompt like a question": {[]string{"zsh"}, []string{"PS1='Password: '; PROMPT='Password: '; stty -echo\r", "WAIT 300ms", "touch made\r", "WAIT 300ms",
			"stty echo; PS1='ready$ '; PROMPT='ready$ '\r", "PROMPT", "echo end\r", "PROMPT", idle}},
		"44 typed early, then Ctrl-C": {[]string{"bash", "zsh", "dash"}, []string{"echo hi\r", "PROMPT", "sleep 20\r", "touch made\r", "\x03", "PROMPT", idle}},
	} {
		for _, shell := range c.shells {
			t.Run(name+", "+shell, func(t *testing.T) {
				t.Parallel()
				var r *realShell
				if shell == "dash" {
					r = startRealShell(t, "dash", "-i")
				} else {
					r = shellWithFiles(t, shell, nil)
				}
				steps := slices.Clone(c.steps)
				for i := range steps {
					if steps[i] == "SETUP" {
						steps[i] = map[string]string{"bash": "bind '\"gst\": \"touch ma\\144e\"'\r", "zsh": "bindkey -s gst 'touch ma\\x64e'\r"}[shell]
					}
				}
				log := earlyShell(t, r, steps...)
				ran := r.made()
				t.Logf("  it ran: %v", ran)
				if ran && !log.has("touch made") && log.alerts() == 0 {
					t.Errorf("the command ran, but it is not in the log and there is no alert")
				}
				if !ran && log.has("touch made") {
					t.Errorf("the command never ran, but the log has it as if it had")
				}
			})
		}
	}
}

// Commands typed early at many kinds of prompts must be in the log, in order, and without an alert.
func TestEarlyLinesRealPrompts(t *testing.T) {
	const hold = "while [ ! -e go ]; do sleep 0.1; done"
	long := "echo " + strings.Repeat("abcdefgh ", 25)
	early := []string{"echo one", "touch made; echo 100%", "echo 'password: x'", strings.TrimSpace(long), "echo five"}
	for name, c := range map[string]struct{ shell, setup string }{
		"bash, plain":             {"bash", ""},
		"zsh, plain":              {"zsh", ""},
		"bash, colours":           {"bash", `PS1='\[\e[1;32m\]sam@syd\[\e[0m\]:\[\e[34m\]\W\[\e[0m\]\$ '`},
		"zsh, colours":            {"zsh", `PROMPT='%B%F{green}sam@syd%f%b %~ %# '`},
		"bash, two lines":         {"bash", `PS1='\n\[\e[1m\]sam@syd \w\[\e[0m\]\n> '`},
		"zsh, two lines":          {"zsh", `PROMPT=$'\n%~\n❯ '`},
		"zsh, right prompt":       {"zsh", `PROMPT='syd%# '; RPROMPT='[%D{%H:%M:%S}]'`},
		"bash, a clock":           {"bash", `PS1='\t $ '`},
		"bash, exit status":       {"bash", `PS1='[$?] $ '`},
		"bash, a prompt of a $":   {"bash", `PS1='$ '`},
		"zsh, no prompt":          {"zsh", `PROMPT=''`},
		"bash, no prompt":         {"bash", `PS1=''`},
		"bash, resized meanwhile": {"bash", ""},
		"zsh, pasted while busy":  {"zsh", ""},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			r := shellWithFiles(t, c.shell, nil)
			steps := []string{}
			if c.setup != "" {
				steps = append(steps, c.setup+"\r", "WAIT 400ms")
			}
			steps = append(steps, "echo hi\r", "WAIT 400ms")
			if strings.Contains(name, "resized") {
				steps = append(steps, hold+"; stty cols 50 rows 20\r")
			} else {
				steps = append(steps, hold+"\r")
			}
			if strings.Contains(name, "pasted") {
				steps = append(steps, strings.Join(early, "\r")+"\r")
			} else {
				for _, line := range early {
					steps = append(steps, line+"\r")
				}
			}
			if strings.Contains(name, "resized") {
				steps = append(steps, "RESIZE")
			}
			steps = append(steps, "GO", "SEE five")
			if !strings.Contains(name, "no prompt") {
				steps = append(steps, "NEXT") // on a busy computer it takes a while to run all of them
			}
			steps = append(steps, "WAIT 2500ms", "echo end\r", "WAIT 500ms")
			log := earlyShell(t, r, steps...)
			if log.alerts() > 0 && (name == "bash, no prompt" || strings.Contains(name, "resized")) {
				return // there is nothing to recognise the lines by, and the alert says that they are not in the log
			}
			var got []string
			for _, row := range log.rows {
				got = append(got, row.Command)
				if row.Flagged {
					t.Errorf("an alert for %q", row.Command)
				}
			}
			at := 0
			for _, line := range early {
				i := slices.Index(got[at:], line)
				if i < 0 {
					t.Errorf("%q is not in the log, or not in its place", line)
					continue
				}
				at += i + 1
			}
		})
	}
}

// Someone connects to a second host and types ahead. That host has a prompt that this session has not seen.
func TestEarlyLinesRealNewPrompt(t *testing.T) {
	t.Parallel()
	r := shellWithFiles(t, "bash", map[string]string{"app.conf": "user: sam\npassword: changeme\n", "rc": "while [ ! -e go ]; do sleep 0.1; done; PS1='[root@web-02 ~]# '\n"})
	log := earlyShell(t, r, "echo hi\r", "PROMPT", "bash --noprofile --rcfile rc -i\r", "cat app.conf\r", "echo lo''aded\r", "GO", "SEE loaded", "WAIT 1700ms", "echo end\r", "WAIT 500ms")
	if !log.has("cat app.conf") {
		t.Errorf("an ordinary command is not in the log")
	}
}

// A rule stops a line while others wait.
func TestEarlyLinesKilledWhileLinesWait(t *testing.T) {
	t.Parallel()
	r := shellWithFiles(t, "bash", nil)
	r.typeKeys("echo hi\r")
	r.waitForPrompt()
	r.typeKeys("sleep 20\r")
	time.Sleep(300 * time.Millisecond)
	r.typeKeys("touch made\r")
	time.Sleep(300 * time.Millisecond)
	if r.typeKeys("cat payroll.csv\r") == nil {
		t.Fatal("not blocked")
	}
	log := earlyShell(t, r)
	if len(log.rows) != 4 || !log.rows[2].Redacted || !log.rows[2].Flagged || !log.has("cat payroll.csv") {
		t.Errorf("a line is missing, or the log does not say that it left one out")
	}
}

// An alert must not wait for the next line, on a host that is slow and then shows nothing.
func TestEarlyLinesAlertTime(t *testing.T) {
	t.Parallel()
	_, svc, guard := guardWithDatabase(t)
	input := func(keys string, delay time.Duration) {
		if _, err := guard.Input([]byte(keys), func(b []byte) error {
			shown := []byte(strings.ReplaceAll(string(b), "\r", "\r\n"))
			if delay > 0 {
				time.AfterFunc(delay, func() { guard.ObserveOutput(shown) })
			}
			return nil
		}); err != nil {
			t.Fatal(err)
		}
	}
	guard.ObserveOutput([]byte("ready$ "))
	time.Sleep(50 * time.Millisecond)
	input("sleep 9\r", 1600*time.Millisecond)
	time.Sleep(1700 * time.Millisecond)
	input("chmod 777 x\r", 1600*time.Millisecond)
	entered := time.Now()
	done := make(chan struct{})
	go func() { defer close(done); time.Sleep(100 * time.Millisecond); input("next one\r", 0) }()
	took := time.Duration(0)
	for took == 0 && time.Since(entered) < 15*time.Second {
		rows, err := svc.ListSessionCommands(context.Background(), "s")
		if err != nil {
			t.Fatal(err)
		}
		if slices.ContainsFunc(rows, func(c pam.SessionCommand) bool { return c.Flagged }) {
			took = time.Since(entered)
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Logf("the alert took %v", took)
	if took == 0 || took > 3500*time.Millisecond {
		t.Errorf("the alert took %v, want about three seconds", took)
	}
	<-done
	guard.Finish()
}

// The questions of common programs, for a secret that was typed before the question came.
func TestEarlyLinesWhichQuestions(t *testing.T) {
	const p = "ready$ "
	for program, question := range map[string]string{
		"sudo on Linux": "[sudo] password for sam: ", "sudo on macOS, su, docker login": "Password: ", "ssh": "sam@web-02's password: ", "ssh key": "Enter passphrase for key '/home/sam/.ssh/id_ed25519': ",
		"mysql": "Enter password: ", "psql": "Password for user sam: ", "kinit": "Password for sam@ACME.AU: ", "git over https": "Password for 'https://sam@git.example.com': ",
		"openssl": "Enter pass phrase for key.pem:", "ansible -K": "BECOME password: ", "ansible-vault": "Vault password: ", "vault login": "Token (will be hidden): ",
		"passwd": "New password: ", "a script": "DB_PASSWORD: ", "a one-time code": "Verification code: ",
	} {
		for when, steps := range map[string][]string{
			"Enter before it": {"KEYS:" + earlySecret + "\r", question, "\r\n"},
			"Enter after it":  {"KEYS:" + earlySecret, question, "HIDE:\r", "\r\n"},
		} {
			t.Run(program+", "+when, func(t *testing.T) {
				t.Parallel()
				log := earlyHost(t, append(append([]string{p, "KEYS:echo hi\r", "hi\r\n" + p, "KEYS:./deploy\r", "WAIT:100ms"}, steps...), p, "WAIT:1600ms")...)
				if log.has("hunt") || strings.Contains(log.siem, "hunt") {
					log.show(t)
					t.Errorf("the secret is in the log")
				}
			})
		}
	}
}

// The log must not lose commands only because the prompt is unusual.
func TestUnusualPrompts(t *testing.T) {
	const on, off = "\x1b[?2004h", "\x1b[?2004l"
	for name, c := range map[string]struct {
		steps  []string
		want   []string
		alerts int
	}{
		"only words, and used twice":          {[]string{"web01 ~ ", "KEYS:uptime\r", "up 3 days\r\nweb01 ~ ", "KEYS:cat app.conf\r", "password: x\r\nweb01 ~ "}, []string{"uptime", "cat app.conf"}, 0},
		"only words, and used once":           {[]string{"web01 ~ ", "KEYS:uptime\r", "up 3 days\r\nweb01 ~ "}, []string{unclearInput}, 1},
		"the shell says that it reads a line": {[]string{on + "web01 ~ ", "KEYS:uptime\r", off + "up 3 days\r\npassword: x\r\n" + on + "web01 ~ "}, []string{"uptime"}, 0},
		"the same, with an empty prompt":      {[]string{on, "KEYS:uptime\r", off + "password: x\r\n" + on}, []string{"uptime"}, 0},
		"the number of the command":           {[]string{"sam 1% ", "KEYS:uptime\r", "up\r\nsam 2% ", "KEYS:id\r", "password: x\r\nsam 3% ", "KEYS:w\r", "sam 4% "}, []string{"uptime", "id", "w"}, 0},
		"a debugger":                          {[]string{"(gdb) ", "KEYS:run\r", "ok\r\n(gdb) ", "KEYS:bt\r", "ok\r\n(gdb) "}, []string{"run", "bt"}, 0},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			log := earlyHost(t, c.steps...)
			log.show(t)
			var got []string
			for _, row := range log.rows {
				got = append(got, row.Command)
			}
			if !slices.Equal(got, c.want) || log.alerts() != c.alerts {
				t.Errorf("got %q with %d alerts, want %q with %d", got, log.alerts(), c.want, c.alerts)
			}
		})
	}
}

// The screen is cleared, so the rows are counted from the top again.
func TestCommandTypedAheadOfAClearedScreen(t *testing.T) {
	const p = "ready$ "
	log := earlyHost(t, p, "KEYS:ls -R\r", strings.Repeat("file\r\n", 30)+p, "KEYS:clear\r", "KEYS:uptime\r", "\x1b[H\x1b[2J"+p, "uptime", "\r\n", "up 3 days\r\n"+p, "WAIT:1600ms")
	log.show(t)
	if !log.has("uptime") || log.alerts() != 0 {
		t.Errorf("got %d alerts", log.alerts())
	}
}

// A script shows the same words each time, and each time someone types the password before the question comes.
func TestWordsAreNotAPromptBecauseTheyComeTwice(t *testing.T) {
	const p = "ready$ "
	for _, words := range []string{"Connecting ", "Starting vault: ", "Connecting... "} {
		t.Run(words, func(t *testing.T) {
			t.Parallel()
			steps := []string{p}
			for range 3 {
				steps = append(steps, "KEYS:./deploy\r", words, "KEYS:hunter2\r", "Password: ", "\r\n"+p)
			}
			log := earlyHost(t, append(steps, "WAIT:1600ms")...)
			if log.has("hunter2") || strings.Contains(log.siem, "hunter2") {
				log.show(t)
				t.Errorf("the secret is in the log")
			}
		})
	}
}

// Python waits for the rest of a loop at "... ". A script that ends a message like that is not Python.
func TestDotsAreNotPython(t *testing.T) {
	const p = "ready$ "
	log := earlyHost(t, p, "KEYS:python3\r", ">>> ", "KEYS:for i in x:\r", "... ", "KEYS:  print(i)\r", "... ", "KEYS:\r", ">>> ", "KEYS:quit()\r", p,
		"KEYS:./deploy\r", "Connecting... ", "KEYS:hunter2\r", "Passwort für sam: ", "\r\n"+p, "WAIT:1600ms")
	log.show(t)
	if log.has("hunter2") || !log.has("print(i)") {
		t.Errorf("the secret is in the log, or a line of the loop is not")
	}
}

// The answers to questions that anyone can see are in the log, but not the secret.
func TestVisibleAnswersAreLogged(t *testing.T) {
	const p = "ready$ "
	log := earlyHost(t, p, "KEYS:docker login\r", "Username: ", "KEYS:sam\r", "Password: ", "HIDE:hunter2\r", "\r\nLogin Succeeded\r\n"+p,
		"KEYS:apt upgrade\r", "Do you want to continue? [Y/n] ", "KEYS:y\r", "done\r\n"+p, "WAIT:1600ms")
	log.show(t)
	if !log.has("sam") || !log.has("y") || log.has("hunter2") || log.alerts() != 0 {
		t.Errorf("got %d alerts", log.alerts())
	}
}

// Someone types a file into a program. The log says so, without an alert for each line.
func TestTextTypedIntoAProgram(t *testing.T) {
	const p = "ready$ "
	steps := []string{p, "KEYS:cat > app.env\r"}
	for range 20 {
		steps = append(steps, "KEYS:DB_KEY=hunter2\r")
	}
	log := earlyHost(t, append(steps, "KEYS:\x04", "\r\n"+p, "WAIT:1600ms", "KEYS:uptime\r", p)...)
	if log.has("hunter2") || !log.has("uptime") || len(log.rows) != 22 || log.alerts() < 1 || log.alerts() > 4 {
		log.show(t)
		t.Errorf("%d lines and %d alerts", len(log.rows), log.alerts())
	}
}

// A rule matches a line that was typed early. The alert cannot wait, but the log cannot show the line yet. Once a shell has
// shown it, the log has it too, without another alert.
func TestEarlyLineIsAddedToTheLogLater(t *testing.T) {
	const p = "ready$ "
	log := earlyHost(t, p, "KEYS:make\r", "KEYS:chmod 777 x\r", "WAIT:2800ms", p, "chmod 777 x", "\r\n", p, "WAIT:1600ms")
	log.show(t)
	if len(log.rows) != 3 || log.rows[1].Command != unclearInput || log.rows[2].Command != "chmod 777 x"+confirmedNote || log.alerts() != 1 {
		t.Errorf("got %d lines and %d alerts", len(log.rows), log.alerts())
	}
}

// A very long line is logged in parts, but not if it goes to a program.
func TestLongTextTypedIntoAProgram(t *testing.T) {
	p := NewCommandParser()
	p.ObserveOutput([]byte("ready$ "))
	time.Sleep(2 * echoQuiet)
	enterLine(p, "cat > key", "cat > key")
	p.ObserveOutput([]byte("\r\n"))
	time.Sleep(2 * echoQuiet)
	for range maxLineRunes/64 + 2 {
		part := strings.Repeat("hunter2.", 8)
		commands := p.FeedInput([]byte(part))
		p.ObserveOutput([]byte(part))
		p.keysSent()
		for _, c := range commands {
			if strings.Contains(c.Command, "hunter2") {
				t.Fatalf("a part of it is logged")
			}
		}
	}
}
