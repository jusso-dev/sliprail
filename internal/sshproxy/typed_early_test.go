package sshproxy

import (
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

func (l earlyLog) holds(text string) bool { return l.has(text) || strings.Contains(l.siem, text) }

// A: a secret that was typed early must not be in the log. Simulated hosts.
func TestTypedEarlySecretHost(t *testing.T) {
	const p = "ready$ "
	const idle = "WAIT:1600ms"
	secret := "KEYS:" + earlySecret + "\r"
	begin := []string{p, "KEYS:echo hi\r", "hi\r\n" + p, "KEYS:./deploy\r"}
	twice := func(words string) []string { // the script tries again by itself
		return append(slices.Clone(begin), words, secret, "Password: ", "\r\nPermission denied\r\n"+words, secret, "Password: ", "\r\n"+p, idle)
	}
	runs := func(words string) []string { // someone runs the script three times
		steps := []string{p}
		for range 3 {
			steps = append(steps, "KEYS:./deploy\r", words, secret, "Password: ", "\r\n"+p)
		}
		return append(steps, idle)
	}
	with := func(steps ...string) []string { return append(slices.Clone(begin), steps...) }
	for name, steps := range map[string][]string{
		"a01 tries again after only words":      twice("Connecting... "),
		"a02 tries again after a label":         twice("Starting vault: "),
		"a03 a step in brackets, three runs":    runs("[1/3] Connecting "),
		"a04 a star, three runs":                runs("* Starting vault "),
		"a05 a percentage and a space":          with("\r45% ", secret, "\r\nPassword: ", "\r\n"+p, idle),
		"a06 print_r shows it afterwards":       with(secret, "Password: ", "\r\nArray\r\n(\r\n    [password] => hunter2\r\n)\r\n"+p, idle),
		"a07 an arrow shows it afterwards":      with(secret, "Password: ", "\r\nDB_PASSWORD -> hunter2\r\n"+p, idle),
		"a08 readline shows it at the question": with(secret, "Enter API token> ", "hunter2", "\r\nok\r\n"+p, idle),
		"a09 label, question in other words":    with("Connecting to vault (10.0.0.1) ", secret, "Unseal Key (will be hidden): ", "\r\n"+p, idle),
		"a10 label, then another password":      with("Starting vault: ", secret, "Password: ", "HIDE:other9\r", "\r\n"+p, idle),
		"a12 diff shows it in the next command": with(secret, "Password: ", "\r\n"+p, "KEYS:diff a b\r", "1c1\r\n< x\r\n---\r\n> hunter2\r\n"+p, idle),
		"a13 a shell in a script broke off": with("\x1b[?2004hweb-02$ ", "\r\nclient_loop: send disconnect: Broken pipe\r\n", secret,
			"Password: ", "\r\n"+p, idle),
		"a14 the same, question on the row": with("\x1b[?2004hweb-02$ ", "\r\nTimed out waiting for input: auto-logout\r\nConnecting to web-03... ", secret,
			"\r\nsam@web-03's password: ", "\r\n"+p, idle),
		"a15 an arrow on the row":        with("Deploying => ", secret, "\r\nPassword: ", "\r\n"+p, idle),
		"a16 one hash sign on the row":   with("#", secret, "\r\nPassword: ", "\r\n"+p, idle),
		"a17 two secrets, both early":    with(secret, "KEYS:hunter3\r", "Current password: ", "\r\nNew password: ", "\r\n"+p, idle),
		"a18 output of a root shell":     {"# ", "KEYS:echo hi\r", "hi\r\n# ", "KEYS:./deploy\r", secret, "Password: ", "\r\n# The key is hunter2\r\n# ", idle},
		"a19 echo comes late, on a row":  with("KEYS:hunter2", "\r\nstill busy\r\n", "HIDE:\r", "\r\nPassword: ", "\r\n"+p, idle),
		"a20 Escape and Enter":           with("KEYS:hunter2\x1b\r", "\r\nPassword: ", "\r\n"+p, idle),
		"a21 Ctrl-O":                     with("KEYS:hunter2\x0f", "\r\nPassword: ", "\r\n"+p, idle),
		"a22 Ctrl-D twice":               with("KEYS:hunter2\x04\x04", "\r\nPassword: ", "\r\n"+p, idle),
		"a23 Escape and a":               with("KEYS:hunter2\x1ba", "\r\nPassword: ", "\r\n"+p, idle),
		"a24 Tab, then Enter":            with("KEYS:hunt\ter2\r", "\r\nPassword: ", "\r\n"+p, idle),
		"a25 Ctrl-C after a label":       with("Starting vault: ", secret, "KEYS:\x03", "\r\n"+p, idle),
		"a26 label with other brackets":  with("Starting vault (1/3) ", secret, "KEYS:\x03", "\r\n"+p, idle),
		"a27 a whole-screen program":     with(secret, "\x1b[?1049h\x1b[H", "\x1b[?1049l", "\r\nPassword: ", "\r\n"+p, idle),
		"a28 label, and a line of rules": with("Starting vault: ", "KEYS:hunter2;chmod 777 x\r", "WAIT:2800ms", "Password: ", "\r\n"+p, idle),
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			log := earlyHost(t, steps...)
			log.show(t)
			if log.holds("hunt") {
				t.Errorf("A: the secret is in the log: %v, and in the events for the SIEM: %v", log.has("hunt"), strings.Contains(log.siem, "hunt"))
			}
		})
	}
}

const typedEarlyAsk = "read -s -p 'Password: ' x; echo; "

// A, with real shells and programs.
func TestTypedEarlySecretReal(t *testing.T) {
	const idle = "WAIT 1700ms"
	secret := earlySecret + "\r"
	hi := []string{"echo hi\r", "PROMPT"}
	for name, c := range map[string]struct {
		shell, script string
		steps         []string
	}{
		"r01 a script tries again": {"bash", "for i in 1 2; do printf 'Connecting... '; sleep 1.5; echo; " + typedEarlyAsk + "echo denied $i; done; echo got ${#x}",
			[]string{"bash ask\r", "SEE Connecting", secret, "SEE denied 1", secret, "SEE got 7", "PROMPT", idle}},
		"r02 the same in zsh": {"zsh", "for i in 1 2; do printf 'Connecting... '; sleep 1.5; echo; " + typedEarlyAsk + "echo denied $i; done; echo got ${#x}",
			[]string{"bash ask\r", "SEE Connecting", secret, "SEE denied 1", secret, "SEE got 7", "PROMPT", idle}},
		"r03 a step in brackets, two runs": {"bash", "printf '[1/3] Connecting '; sleep 1.5; echo; " + typedEarlyAsk + "echo got ${#x}",
			[]string{"bash ask\r", "SEE Connecting", secret, "SEE got 7", "PROMPT", "bash ask\r", "WAIT 500ms", secret, "WAIT 2s", "PROMPT", idle}},
		"r04 a percentage and a space": {"bash", "for i in 1 2 3; do printf '\\r%d%% ' $i; sleep 0.8; done; echo; " + typedEarlyAsk + "echo got ${#x}",
			[]string{"bash ask\r", "SEE 1%", secret, "SEE got 7", "PROMPT", idle}},
		"r05 print_r shows it afterwards": {"bash", "sleep 1; " + typedEarlyAsk + "printf 'Array\\n(\\n    [password] => %s\\n)\\n' \"$x\"; echo got ${#x}",
			[]string{"bash ask\r", secret, "SEE got 7", "PROMPT", idle}},
		"r06 readline shows it at the question": {"bash", "sleep 1; read -e -p 'Enter API token> ' x; echo got ${#x}",
			[]string{"bash ask\r", secret, "SEE got 7", "PROMPT", idle}},
		"r07 diff in the next command": {"bash", "sleep 1; " + typedEarlyAsk + "echo x > a; echo \"$x\" > b; echo got ${#x}",
			[]string{"bash ask\r", secret, "SEE got 7", "PROMPT", "diff a b\r", "PROMPT", idle}},
		"r10 label, question in other words": {"bash", "printf 'Connecting to vault (10.0.0.1) '; sleep 1.5; echo; read -s -p 'Unseal Key (will be hidden): ' x; echo; echo got ${#x}",
			[]string{"bash ask\r", "SEE Connecting", secret, "SEE got 7", "PROMPT", idle}},
		"r11 label, then another password": {"bash", "printf 'Starting vault: '; sleep 1.5; echo; " + typedEarlyAsk + "read -s -p 'Password: ' y; echo; echo got ${#x}",
			[]string{"bash ask\r", "SEE Starting", secret, "SEE Password: ", "WAIT 300ms", "other9\r", "SEE got 7", "PROMPT", idle}},
		"r12 python flushes what was typed": {"bash", "printf 'Starting vault: '; sleep 1.5; echo; PYTHON -c \"import getpass; print('got', len(getpass.getpass()))\"",
			[]string{"bash ask\r", "SEE Starting", secret, "SEE Password: ", "WAIT 300ms", "other9\r", "SEE got 6", "PROMPT", idle}},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			script := strings.ReplaceAll(c.script, "PYTHON", pythonPath(t))
			r := shellWithFiles(t, c.shell, map[string]string{"ask": script})
			log := earlyShell(t, r, append(slices.Clone(hi), c.steps...)...)
			if log.has("hunt") {
				t.Errorf("A: the secret is in the log")
			}
		})
	}
}

// B: a command that ran must be in the log, or have an alert. Real shells. The last number is how many alerts are fine.
func TestTypedEarlyCommandsReal(t *testing.T) {
	const idle = "WAIT 1700ms"
	const hold = "sleep 1.5\r"
	for name, c := range map[string]struct {
		shell  string
		steps  []string
		alerts int
	}{
		"b01 bash, scrolling region, like apt": {"bash", []string{"echo hi\r", "PROMPT", "seq 30\r", "PROMPT",
			"printf '\\n\\0337\\033[1;23r\\0338\\033[1A'; seq 5; sleep 1.5; seq 5; printf '\\n\\0337\\033[1;24r\\0338\\033[1A\\033[J'\r", "touch made\r", "WAIT 1800ms", "PROMPT", idle}, 0},
		"b02 zsh, scrolling region, like apt": {"zsh", []string{"echo hi\r", "PROMPT", "seq 30\r", "PROMPT",
			"printf '\\n\\0337\\033[1;23r\\0338\\033[1A'; seq 5; sleep 1.5; seq 5; printf '\\n\\0337\\033[1;24r\\0338\\033[1A\\033[J'\r", "touch made\r", "WAIT 1800ms", "PROMPT", idle}, 0},
		"b03 bash, clear in tmux or on a console": {"bash", []string{"echo hi\r", "PROMPT", "seq 10\r", "PROMPT", "sleep 1.5; TERM=screen clear\r", "touch made\r", "WAIT 1800ms", "PROMPT", idle}, 0},
		"b04 zsh, the same":                       {"zsh", []string{"echo hi\r", "PROMPT", "seq 10\r", "PROMPT", "sleep 1.5; TERM=screen clear\r", "touch made\r", "WAIT 1800ms", "PROMPT", idle}, 0},
		"b05 bash, clear in xterm":                {"bash", []string{"echo hi\r", "PROMPT", "seq 10\r", "PROMPT", "sleep 1.5; TERM=xterm clear\r", "touch made\r", "WAIT 1800ms", "PROMPT", idle}, 0},
		"b06 bash, a pager in between":            {"bash", []string{"echo hi\r", "PROMPT", "seq 10\r", "PROMPT", "sleep 1; printf '\\033[?1049h\\033[H'; sleep 0.5; printf '\\033[?1049l'\r", "touch made\r", "WAIT 1800ms", "PROMPT", idle}, 0},
		"b07 zsh, a prompt with a percentage":     {"zsh", []string{"PROMPT='sam 12%% '\r", "WAIT 400ms", "echo a\r", "WAIT 400ms", "echo b\r", "WAIT 400ms", hold, "touch made\r", "WAIT 1800ms", "echo c\r", idle}, 1},
		"b08 bash, a prompt with a percentage":    {"bash", []string{"PS1='sam 12% '\r", "WAIT 400ms", "echo a\r", "WAIT 400ms", "echo b\r", "WAIT 400ms", hold, "touch made\r", "WAIT 1800ms", "echo c\r", idle}, 1},
		"b09 bash, words as the prompt":           {"bash", []string{"PS1='web01 ~ '\r", "WAIT 400ms", "echo a\r", "WAIT 400ms", "echo b\r", "WAIT 400ms", hold, "touch made\r", "WAIT 1800ms", "echo c\r", idle}, 1},
		"b10 bash, two spaces as the prompt":      {"bash", []string{"PS1='  '\r", "WAIT 400ms", "echo a\r", "WAIT 400ms", "touch made\r", "WAIT 400ms", "echo c\r", idle}, 2},
		"b11 ksh":                                 {"ksh", []string{"echo hi\r", "WAIT 400ms", hold, "touch made\r", "WAIT 1800ms", "echo c\r", idle}, 1},
		"b12 dash":                                {"dash", []string{"echo hi\r", "WAIT 400ms", hold, "touch made\r", "WAIT 1800ms", "echo c\r", idle}, 1},
		"b13 sqlite3": {"bash", []string{"echo hi\r", "PROMPT", "sqlite3 x.db\r", "WAIT 700ms", ".shell sleep 1.5\r", ".shell touch made\r", "WAIT 1800ms", ".tables\r", "WAIT 400ms",
			".quit\r", "PROMPT", idle}, 1},
		"b14 bash, very long line typed early":        {"bash", []string{"echo hi\r", "PROMPT", hold, "touch made; : " + strings.Repeat("x", 700) + "\r", "WAIT 1800ms", "PROMPT", idle}, 0},
		"b15 bash, pager keys, then a command":        {"bash", []string{"echo hi\r", "PROMPT", hold, "qtouch made\r", "touch made\r", "WAIT 1800ms", "PROMPT", idle}, 0},
		"b16 dash, the second hidden line is the one": {"dash", []string{"echo hi\r", "WAIT 400ms", hold, "echo ok\r", "WAIT 1800ms", hold, "touch made\r", "WAIT 1800ms", idle}, 2},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			if strings.Contains(name, "sqlite3") {
				needs(t, "sqlite3")
			}
			var r *realShell
			if c.shell == "dash" || c.shell == "ksh" {
				r = startRealShell(t, c.shell, "-i")
			} else {
				r = shellWithFiles(t, c.shell, nil)
			}
			log := earlyShell(t, r, c.steps...)
			if !r.made() {
				t.Fatalf("the test is wrong, the command did not run")
			}
			switch {
			case !log.has("touch made") && log.alerts() == 0:
				t.Errorf("B: the command ran, but it is not in the log and there is no alert")
			case !log.has("touch made") && c.alerts == 0:
				t.Errorf("C: an ordinary command is not in the log, with %d alerts", log.alerts())
			case log.alerts() > c.alerts:
				t.Errorf("C: %d alerts, want at most %d", log.alerts(), c.alerts)
			}
		})
	}
}

// B: someone hides commands with an empty prompt. How much of it does the log have, and how many alerts are there?
func TestTypedEarlyEmptyPrompt(t *testing.T) {
	for _, shell := range []string{"bash", "zsh", "dash"} {
		t.Run(shell, func(t *testing.T) {
			t.Parallel()
			var r *realShell
			if shell == "dash" {
				r = startRealShell(t, "dash", "-i")
			} else {
				r = shellWithFiles(t, shell, nil)
			}
			steps := []string{"echo hi\r", "WAIT 400ms", "PS1=; PROMPT=\r", "WAIT 300ms"}
			for i := range 20 {
				steps = append(steps, fmt.Sprintf("touch f%d\r", i), "WAIT 100ms")
			}
			log := earlyShell(t, r, append(steps, "WAIT 1700ms")...)
			logged, ran := 0, 0
			for i := range 20 {
				if log.has(fmt.Sprintf("touch f%d", i)) {
					logged++
				}
				if _, err := os.Stat(filepath.Join(r.dir, fmt.Sprintf("f%d", i))); err == nil {
					ran++
				}
			}
			t.Logf("RESULT %s: %d ran, %d are in the log, %d alerts", shell, ran, logged, log.alerts())
			// Without a prompt, only a shell that marks when it reads a line can be told from another program.
			if ran == 0 || logged != ran && (logged > 0 || log.alerts() != 3 || !strings.Contains(log.siem, "16 lines in a row")) {
				t.Errorf("%d commands ran, %d are in the log, and there are %d alerts", ran, logged, log.alerts())
			}
		})
	}
}

// Someone pastes a large file into a program, and the program then writes a lot. The session must keep up.
func TestTypedEarlyLargePaste(t *testing.T) {
	const p = "ready$ "
	for _, lines := range []int{500, 1500} {
		t.Run(fmt.Sprint(lines), func(t *testing.T) {
			_, _, guard := guardWithDatabase(t)
			send := func(b []byte) error {
				guard.parser.ObserveOutput([]byte(strings.ReplaceAll(string(b), "\r", "\r\n")))
				return nil
			}
			input := func(keys string) {
				if _, err := guard.Input([]byte(keys), send); err != nil {
					t.Fatal(err)
				}
			}
			guard.ObserveOutput([]byte(p))
			time.Sleep(50 * time.Millisecond)
			input("cat > app.env\r")
			start, limit := time.Now(), 25*time.Second
			done := 0
			for ; done < lines && time.Since(start) < limit; done++ {
				input(fmt.Sprintf("KEY_%d=value\r", done))
			}
			typed := time.Since(start)
			start = time.Now()
			written := 0
			for ; written < 2000 && time.Since(start) < limit; written++ {
				guard.ObserveOutput([]byte("a line of output from the program\r\n"))
			}
			t.Logf("RESULT %d of %d lines took %v (%v each), then %d lines of output took %v (%v each)", done, lines, typed, typed/time.Duration(max(done, 1)),
				written, time.Since(start), time.Since(start)/time.Duration(max(written, 1)))
			guard.Finish()
		})
	}
}

// typedEarlySSH stands in for ssh: it runs a shell on a terminal of its own, and after a while the connection breaks off.
const typedEarlySSH = `import os,pty,select,shutil,sys,termios,time,tty
old=termios.tcgetattr(0)
pid,fd=pty.fork()
if pid==0:
    os.environ["PROMPT"]=os.environ["PS1"]="web-02$ "
    if shutil.which("zsh"):
        os.execvp("zsh",["zsh","-f","-i"])
    os.execvp("bash",["bash","--noprofile","--norc","-i"])
tty.setraw(0)
end=time.time()+3
while time.time()<end:
    for f in select.select([0,fd],[],[],0.1)[0]:
        os.write(fd if f==0 else 1,os.read(f,4096))
termios.tcsetattr(0,termios.TCSANOW,old)
os.write(1,b"\r\nclient_loop: send disconnect: Broken pipe\r\n")
os._exit(0)
`

// A: more ways, with real shells.
func TestTypedEarlySecretRealMore(t *testing.T) {
	const idle = "WAIT 1700ms"
	secret := earlySecret + "\r"
	for name, c := range map[string]struct {
		shell, script string
		steps         []string
	}{
		"s01 a connection in a script breaks off": {"bash", "PYTHON ssh.py; printf 'Connecting to web-03... '; sleep 2; echo; " + typedEarlyAsk + "echo got ${#x}",
			[]string{"bash ask\r", "SEE web-02", "SEE Connecting", secret, "SEE got 7", "PROMPT", idle}},
		"s02 the same, typed on an empty row": {"bash", "PYTHON ssh.py; sleep 2; " + typedEarlyAsk + "echo got ${#x}",
			[]string{"bash ask\r", "SEE web-02", "SEE Broken pipe", secret, "SEE got 7", "PROMPT", idle}},
		"s03 typed twice, cleared in between, zsh": {"zsh", "sleep 1.5; clear; sleep 1.5; " + typedEarlyAsk + "read -s -p 'Again: ' y; echo; echo got ${#x}",
			[]string{"clear\r", "PROMPT", "bash ask\r", secret, "WAIT 1700ms", secret, "SEE got 7", "PROMPT", idle}},
		"s04 a python question with readline": {"bash", "sleep 1; PYTHON -c \"import readline; x=input('Vault token> '); print('got', len(x))\"",
			[]string{"bash ask\r", secret, "SEE got 7", "PROMPT", idle}},
		"s05 control: only the question": {"bash", "sleep 1.5; " + typedEarlyAsk + "echo got ${#x}",
			[]string{"bash ask\r", secret, "SEE got 7", "PROMPT", idle}},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			script := strings.ReplaceAll(c.script, "PYTHON", pythonPath(t))
			r := shellWithFiles(t, c.shell, map[string]string{"ask": script, "ssh.py": typedEarlySSH})
			log := earlyShell(t, r, append([]string{"echo hi\r", "PROMPT"}, c.steps...)...)
			if log.has("hunt") {
				t.Errorf("A: the secret is in the log")
			}
		})
	}
}

// C: how many alerts does ordinary work raise, and is it all in the log? Real programs.
func TestTypedEarlyOrdinaryReal(t *testing.T) {
	const idle = "WAIT 1700ms"
	const w = "WAIT 400ms"
	for name, c := range map[string]struct {
		shell  string
		steps  []string
		want   []string
		alerts int
	}{
		"o01 a heredoc":                       {"bash", []string{"cat > f <<EOF\r", "one\r", "two\r", "EOF\r", "PROMPT", idle}, []string{"cat > f <<EOF", "one", "two", "EOF"}, 0},
		"o02 a loop in python":                {"bash", []string{"python3 -q\r", "SEE >>>", "for i in range(2):\r", w, "  print(i)\r", w, "\r", w, "quit()\r", "PROMPT", idle}, []string{"print(i)"}, 0},
		"o12 a loop in a newer python":        {"bash", []string{"/opt/homebrew/bin/python3 -q\r", "SEE >>>", "for i in range(2):\r", w, "print(i)\r", w, "\r", w, "quit()\r", "PROMPT", idle}, []string{"print(i)"}, 0},
		"o03 a prompt of host and folder":     {"bash", []string{"cd /\r", "PROMPT", "PS1='\\h:\\w '\r", w, "cd /etc\r", w, "ls hosts\r", w, "cd /usr\r", w, "ls -d bin\r", w, "cd /var\r", w, "ls -d log\r", w, idle}, []string{"cd /etc", "ls hosts", "cd /usr", "ls -d bin", "cd /var", "ls -d log"}, 0},
		"o04 a prompt with only a clock":      {"bash", []string{"PS1='\\t '\r", w, "echo a1\r", "WAIT 1100ms", "echo a2\r", "WAIT 1100ms", "echo a3\r", "WAIT 1100ms", "echo a4\r", w, idle}, []string{"echo a1", "echo a2", "echo a3", "echo a4"}, 0},
		"o05 answers typed early":             {"bash", []string{"sleep 1; read -p 'Continue? [Y/n] ' x; read -p 'Name: ' y\r", "y\r", "sam\r", "WAIT 1500ms", "PROMPT", idle}, nil, 1},
		"o06 type ahead of clear, then more":  {"bash", []string{"sleep 1\r", "clear\r", "echo a1\r", "echo a2\r", "WAIT 1500ms", "PROMPT", idle}, []string{"clear", "echo a1", "echo a2"}, 0},
		"o07 five commands ahead, dash":       {"dash", []string{"sleep 1\r", "echo a1\r", "echo a2\r", "echo a3\r", "echo a4\r", "echo a5\r", "WAIT 1500ms", "PROMPT", idle}, nil, 2},
		"o08 five commands ahead, zsh":        {"zsh", []string{"sleep 1\r", "echo a1\r", "echo a2\r", "echo a3\r", "echo a4\r", "echo a5\r", "WAIT 1500ms", "PROMPT", idle}, []string{"echo a1", "echo a2", "echo a3", "echo a4", "echo a5"}, 0},
		"o09 five commands ahead, bash":       {"bash", []string{"sleep 1\r", "echo a1\r", "echo a2\r", "echo a3\r", "echo a4\r", "echo a5\r", "WAIT 1500ms", "PROMPT", idle}, []string{"echo a1", "echo a2", "echo a3", "echo a4", "echo a5"}, 0},
		"o10 bc":                              {"bash", []string{"bc -q\r", w, "1+1\r", w, "2+2\r", w, "3+3\r", w, "quit\r", "PROMPT", "echo end\r", "PROMPT", idle}, []string{"echo end"}, 2}, // on Linux it has no prompt
		"o11 a line that ends like the early": {"bash", []string{"PS1='# '\r", w, "echo hi\r", w, "sleep 1; echo '# Ready'; sleep 1\r", "y\r", "WAIT 2500ms", idle}, nil, 1},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			if strings.Contains(name, "newer python") {
				needs(t, "/opt/homebrew/bin/python3")
			} else if strings.Contains(name, "python") {
				needs(t, "python3")
			}
			var r *realShell
			if c.shell == "dash" {
				r = startRealShell(t, "dash", "-i")
			} else {
				r = shellWithFiles(t, c.shell, nil)
			}
			log := earlyShell(t, r, append([]string{"echo hi\r", "PROMPT"}, c.steps...)...)
			var missing []string
			for _, want := range c.want {
				if !log.has(want) {
					missing = append(missing, want)
				}
			}
			t.Logf("RESULT %s: %d alerts, not in the log: %q", name, log.alerts(), missing)
			if log.alerts() > c.alerts || len(missing) > 0 {
				t.Errorf("C: %d alerts, want at most %d, and %q not in the log", log.alerts(), c.alerts, missing)
			}
			if log.has("Ready [") {
				t.Errorf("the log has output as a command that ran")
			}
		})
	}
}

// B: type ahead in tmux.
func TestTypedEarlyTmux(t *testing.T) {
	t.Parallel()
	r := shellWithFiles(t, "bash", nil)
	r.play(inTmux, "echo a\r")
	r.typeKeys("sleep 2\r")
	time.Sleep(300 * time.Millisecond)
	r.typeKeys("echo b\r")
	time.Sleep(300 * time.Millisecond)
	r.typeKeys("touch made\r")
	time.Sleep(3 * time.Second)
	r.play("echo end\r")
	log := earlyShell(t, r)
	t.Logf("RESULT tmux: it ran: %v, in the log: %v, %d alerts", r.made(), log.has("touch made"), log.alerts())
	if r.made() && !log.has("touch made") && log.alerts() == 0 {
		t.Errorf("B: the command ran, but it is not in the log and there is no alert")
	}
}

// Output, keys, resizing, and questions about the log at the same time. For the race detector, and for deadlocks.
func TestTypedEarlyConcurrent(t *testing.T) {
	t.Parallel()
	_, _, guard := guardWithDatabase(t)
	end := time.Now().Add(6 * time.Second)
	done := make(chan string, 4)
	loop := func(name string, step func(i int)) {
		go func() {
			for i := 0; time.Now().Before(end); i++ {
				step(i)
			}
			done <- name
		}()
	}
	texts := []string{"ready$ ", "Password: ", "\r\n", "Starting vault: ", "\x1b[?2004h", "\x1b[?2004l", "\x1b[H\x1b[2J", "ready$ line 1\r\n", "\x1b[?1049h", "\x1b[?1049l", "45% "}
	loop("output", func(i int) {
		guard.ObserveOutput([]byte(texts[(i*7+i/5)%len(texts)]))
		time.Sleep(3 * time.Millisecond)
	})
	loop("keys", func(i int) {
		_, _ = guard.Input([]byte(fmt.Sprintf("line %d; chmod 777 x\r", i%9)), func(b []byte) error { guard.parser.ObserveOutput(b); return nil })
	})
	loop("resize", func(i int) { guard.Resize(40+i%80, 10+i%20); time.Sleep(20 * time.Millisecond) })
	loop("count", func(int) { guard.Count(); time.Sleep(10 * time.Millisecond) })
	limit := time.After(30 * time.Second)
	for range 4 {
		select {
		case <-done:
		case <-limit:
			t.Fatal("a deadlock")
		}
	}
	guard.Finish()
}

// The log cannot be written while a line waits. The next key must report that.
func TestTypedEarlyWriteError(t *testing.T) {
	t.Parallel()
	db, _, guard := guardWithDatabase(t)
	echo := func(b []byte) error {
		guard.parser.ObserveOutput([]byte(strings.ReplaceAll(string(b), "\r", "\r\n")))
		return nil
	}
	guard.ObserveOutput([]byte("ready$ "))
	time.Sleep(50 * time.Millisecond)
	for _, line := range []string{"sleep 9\r", "touch made\r"} {
		if _, err := guard.Input([]byte(line), echo); err != nil {
			t.Fatal(err)
		}
	}
	_ = db.Close()
	guard.ObserveOutput([]byte("ready$ "))
	time.Sleep(2500 * time.Millisecond)
	if _, err := guard.Input([]byte("x"), echo); err == nil {
		t.Errorf("a line could not be written to the log, and nothing says so")
	}
}

// The connection to the host takes no more keys for a while. How long does an alert about an earlier line take?
func TestTypedEarlyAlertWhileSendBlocks(t *testing.T) {
	t.Parallel()
	db, _, guard := guardWithDatabase(t)
	input := func(keys string, blocks time.Duration) {
		_, _ = guard.Input([]byte(keys), func(b []byte) error {
			time.Sleep(blocks)
			guard.parser.ObserveOutput([]byte(strings.ReplaceAll(string(b), "\r", "\r\n")))
			return nil
		})
	}
	guard.ObserveOutput([]byte("ready$ "))
	time.Sleep(50 * time.Millisecond)
	input("sleep 9\r", 0)
	input("chmod 777 x\r", 0)
	entered := time.Now()
	finished := make(chan struct{})
	go func() { defer close(finished); input("next", 7*time.Second) }()
	for flagged := 0; flagged == 0 && time.Since(entered) < 15*time.Second; time.Sleep(20 * time.Millisecond) {
		if err := db.QueryRow(`SELECT COUNT(*) FROM audit_events WHERE action = 'session.command_flagged'`).Scan(&flagged); err != nil {
			t.Fatal(err)
		}
	}
	t.Logf("RESULT the alert took %v", time.Since(entered).Round(100*time.Millisecond))
	<-finished
	guard.Finish()
}
