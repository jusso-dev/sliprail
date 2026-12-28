package sshproxy

import (
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"
)

// enterLine types a line, shows what the host echoes, and presses Enter.
func enterLine(p *CommandParser, keys, echo string) []ExtractedCommand {
	time.Sleep(echoQuiet + 5*time.Millisecond) // the shell has finished with the last one
	commands := p.FeedInput([]byte(keys))
	p.ObserveOutput([]byte(echo))
	return append(commands, p.FeedInput([]byte("\r"))...)
}

func TestCommandParserSensitivePromptsAndLineEditing(t *testing.T) {
	sensitivePrompts := []string{
		"[sudo] password for opsadmin: ",
		"\x1b[1;33mEnter passphrase for key '/home/ops/.ssh/id_ed25519': \x1b[0m",
		"AWS Secret Access Key: ",
		"Vault Token: ",
		"Enter PIN for PIV card: ",
		"MFA Code: ",
		"Verification code: ",
		"OTP: ",
		"API Secret: ",
		"Password for user postgres: ",
		"Password for ops@EXAMPLE.COM: ",
		"Password for 'https://ops@git.example.com.au': ",
		"Enter password (again): ",
		"AWS Secret Access Key [None]: ",
	}

	for _, prompt := range sensitivePrompts {
		p := NewCommandParser()
		p.ObserveOutput([]byte(prompt))
		cmds := p.FeedInput([]byte("TopSecretValue!2026\r"))
		if len(cmds) != 1 || !cmds[0].Redacted || cmds[0].Command != "[REDACTED: sensitive prompt input]" {
			t.Fatalf("prompt %q failed redaction: got %+v", prompt, cmds)
		}
		// Subsequent normal command must NOT be redacted.
		p.ObserveOutput([]byte("\r\n$ "))
		next := enterLine(p, "uptime", "uptime")
		if len(next) != 1 || next[0].Redacted || next[0].Command != "uptime" {
			t.Fatalf("command after prompt %q should not be redacted: got %+v", prompt, next)
		}
	}

	// Ctrl-C and Ctrl-D cancel sensitive prompt suppression without redacting the next shell command.
	for _, cancelByte := range []byte{0x03, 0x04} {
		p := NewCommandParser()
		p.ObserveOutput([]byte("Password: "))
		_ = p.FeedInput([]byte{cancelByte})
		p.ObserveOutput([]byte("\r\n$ "))
		cmds := enterLine(p, "whoami", "whoami")
		if len(cmds) != 1 || cmds[0].Redacted || cmds[0].Command != "whoami" {
			t.Fatalf("cancel byte 0x%02x failed to clear prompt suppression: got %+v", cancelByte, cmds)
		}
	}

	// Backspace, Ctrl-W, Ctrl-U, and ANSI CSI cursor sequences must reconstruct clean commands.
	p := NewCommandParser()
	p.ObserveOutput([]byte("$ "))
	cmds := enterLine(p, "echo wrong\x17right\x1b[A\x7ft", "echo right")
	if len(cmds) != 1 || cmds[0].Command != "echo right" {
		t.Fatalf("unexpected edited command: %+v", cmds)
	}
	p.ObserveOutput([]byte("\r\n$ "))
	cleared := enterLine(p, "rm -rf /\x15ls -la", "ls -la")
	if len(cleared) != 1 || cleared[0].Command != "ls -la" {
		t.Fatalf("expected Ctrl-U to clear prior line, got %+v", cleared)
	}
}

func TestCommandParserDefeatsPromptSpoofingAndHandlesOSCAndBracketedPaste(t *testing.T) {
	// 1. Printed log or attacker-controlled echo output containing "[sudo] password" followed by
	// a newline and shell prompt must NEVER spoof password redaction for the next command.
	p := NewCommandParser()
	p.ObserveOutput([]byte("[sudo] password for opsadmin:\r\nopsadmin@syd-01:~$ "))
	cmds := enterLine(p, "cat /etc/shadow", "cat /etc/shadow")
	if len(cmds) != 1 || cmds[0].Redacted || cmds[0].Command != "cat /etc/shadow" {
		t.Fatalf("attacker spoofed prompt redaction after newline: got %+v", cmds)
	}
	if flagged, _, _ := EvaluateCommandPolicy(cmds[0].Command, cmds[0].Redacted); !flagged {
		t.Fatalf("expected unredacted cat /etc/shadow to trigger built-in policy alert")
	}

	// 2. Non-colon text containing "[sudo] password" without a prompt colon must not suppress auditing.
	p2 := NewCommandParser()
	p2.ObserveOutput([]byte("echo [sudo] password"))
	cmds2 := enterLine(p2, "rm -rf /", "rm -rf /")
	if len(cmds2) != 1 || cmds2[0].Redacted || cmds2[0].Command != "rm -rf /" {
		t.Fatalf("expected non-colon text not to trigger redaction: got %+v", cmds2)
	}

	// 3. Timed-out sudo prompt returning to shell prompt must clear stale suppression, while
	// pwfeedback asterisks on the same prompt line must preserve redaction.
	p3 := NewCommandParser()
	p3.ObserveOutput([]byte("[sudo] password for opsadmin: "))
	p3.ObserveOutput([]byte("*"))
	p3.ObserveOutput([]byte("*"))
	redacted := p3.FeedInput([]byte("SuperSecret\r"))
	if len(redacted) != 1 || !redacted[0].Redacted {
		t.Fatalf("expected pwfeedback same-line asterisks to keep password redacted, got %+v", redacted)
	}

	p4 := NewCommandParser()
	p4.ObserveOutput([]byte("[sudo] password for opsadmin: "))
	p4.ObserveOutput([]byte("\r\nsudo: timed out reading password\r\nopsadmin@syd-01:~$ "))
	afterTimeout := enterLine(p4, "whoami", "whoami")
	if len(afterTimeout) != 1 || afterTimeout[0].Redacted || afterTimeout[0].Command != "whoami" {
		t.Fatalf("expected timed-out sudo prompt to clear stale suppression, got %+v", afterTimeout)
	}

	// 4. Terminal OSC replies (BEL- and ST-terminated) must not corrupt captured commands,
	// and bracketed paste tabs must preserve whitespace so guardrails still match.
	p5 := NewCommandParser()
	p5.ObserveOutput([]byte("$ "))
	oscCmds := enterLine(p5, "\x1b]10;rgb:ffff/ffff/ffff\x07\x1b]11;rgb:0000/0000/0000\x1b\\\x1b[200~rm\t-rf\t/\x1b[201~", "rm -rf /")
	if len(oscCmds) != 1 || oscCmds[0].Command != "rm -rf /" {
		t.Fatalf("expected clean command after OSC replies and bracketed paste tabs, got %+v", oscCmds)
	}
	if flagged, _, _ := EvaluateCommandPolicy(oscCmds[0].Command, oscCmds[0].Redacted); !flagged {
		t.Fatalf("expected pasted tab-separated rm -rf / to match guardrail")
	}
}

func TestCommandParserDefeatsMalformedEscapeEvasionAndWipesPromptBuffer(t *testing.T) {
	// 1. Malformed/unterminated CSI before Enter must not swallow Enter or the first letter of the next command.
	p := NewCommandParser()
	cmds := p.FeedInput([]byte("echo ok\x1b[1;2\rrm -rf /\r"))
	if len(cmds) != 2 || cmds[0].also[0] != "echo ok" || cmds[1].also[0] != "rm -rf /" {
		t.Fatalf("malformed CSI corrupted command capture: got %+v", cmds)
	}

	// 2. Lone ESC or truncated SS3 (ESC O) before Enter must not swallow Enter or merge commands. Escape and then Enter
	// runs the line only with the keys of vi, so it is checked at once, and again at the next Enter.
	p2 := NewCommandParser()
	cmds2 := p2.FeedInput([]byte("whoami\x1b\r\x1bO\rcat /etc/shadow\r"))
	if len(cmds2) != 3 || !cmds2[0].checkOnly || strings.TrimSpace(cmds2[0].also[0]) != "whoami" || cmds2[1].also[0] != "whoami" || cmds2[2].also[0] != "cat /etc/shadow" {
		t.Fatalf("lone ESC/SS3 before Enter corrupted command capture: got %+v", cmds2)
	}

	// 3. Valid SS3 arrow/function keys (ESC O A) are consumed cleanly without eating following digits/commands.
	p3 := NewCommandParser()
	cmds3 := p3.FeedInput([]byte("\x1bOA\x1bOPcat /etc/shadow\r"))
	if len(cmds3) != 1 || cmds3[0].also[0] != "cat /etc/shadow" {
		t.Fatalf("valid SS3 sequence corrupted command capture: got %+v", cmds3)
	}

	// 4. Sensitive prompt input runes must be zeroed in the backing slice after submission.
	p4 := NewCommandParser()
	p4.ObserveOutput([]byte(strings.Repeat("é", 400) + "\n[sudo] password for opsadmin: "))
	redacted := p4.FeedInput([]byte("UltraSecretPass!99\r"))
	if len(redacted) != 1 || !redacted[0].Redacted {
		t.Fatalf("expected UTF-8-truncated output tail to detect sensitive prompt, got %+v", redacted)
	}
	for i, r := range slices.Concat(p4.line.text[:cap(p4.line.text)], p4.line.keys[:cap(p4.line.keys)]) {
		if r != 0 {
			t.Fatalf("expected sensitive prompt backing rune slice zeroed at index %d, found %q", i, r)
		}
	}
}

// The log may hold only what the screen showed. The rules always see what was typed.
func TestCommandParserComparesTheKeysWithTheScreen(t *testing.T) {
	for name, tc := range map[string]struct{ prompt, keys, echo, want string }{
		"shown":                         {"$ ", "ls -la", "ls -la", "ls -la"},
		"hidden":                        {"Vault> ", "hunter2", "", hiddenInput},
		"hidden, then deleted":          {"Vault> ", "hunter3\x7f2", "", hiddenInput},
		"one symbol for each key":       {"Unlock code> ", "hunter2", "*******", hiddenInput},
		"nothing left":                  {"$ ", "ls\x15", "ls\b\b\x1b[K", ""},
		"deleted only in the parser":    {"$ ", "evil #\x15", "evil #^U", "evil #^U"},
		"moved and edited":              {"$ ", "cat pa.csv\x02\x02\x02\x02yroll", "cat pa.csv\b\b\b\byroll.csv", "cat payroll.csv"},
		"cut and pasted":                {"$ ", "ls -la\x15\x19", "ls -la", "ls -la"},
		"typed ahead":                   {"", "cat pa.csv\x02\x02\x02\x02yroll", "cat pa.csv^B^B^B^Byroll", "cat payroll.csv"},
		"recalled":                      {"$ ", "\x1b[A", "systemctl restart nginx", "systemctl restart nginx"},
		"recalled over two lines":       {"$ ", "\x1b[A", "psql -c \"drop\r\n> database prod\"", "psql -c \"drop\n> database prod\""},
		"recalled too early":            {"", "\x1b[A", "^[[A", unreadInput},
		"completed too early":           {"", "cat pay\t", "cat pay\t", unreadInput},
		"completed":                     {"$ ", "cat pay\t", "cat payroll.csv ", "cat payroll.csv"},
		"completed after a list":        {"$ ", "cat pay\t\tr\t", "cat pay\r\npay.txt  payroll.csv\r\n$ cat payroll.csv ", "cat payroll.csv"},
		"prompt at the right":           {"$ ", "\x1b[A", "echo a\x1b[74G[prod]\x1b[9G", "echo a"},
		"part of a long line":           {"$ ", "echo 0123456789 0123456789", "< 0123456789", "echo 0123456789 0123456789"},
		"something else shown":          {"$ ", "ls", "dir", "dir" + mismatchedNote},
		"indented":                      {"> ", "\tfoo", "        foo", "foo"},
		"tmux":                          {"\x1b[?1049h\x1b[3;1H$ ", "ls -la", "ls -la", "ls -la"},
		"recalled in tmux":              {"\x1b[?1049h\x1b[3;1H$ ", "\x1b[A", "uptime", "uptime"},
		"password in tmux":              {"\x1b[?1049h\x1b[3;1HVault> ", "hunter2", "", hiddenInput},
		"nothing shown at all":          {"", "hunter2", "", hiddenInput},
		"password like the prompt":      {"Unlock admin> ", "admin", "", hiddenInput},
		"suggestion after the cursor":   {"$ ", "echo x", "echo x yz; cat payroll.csv\x1b[21D", "echo x"},
		"wrapped onto the prompt":       {"$ ", "\x1b[A", strings.Repeat("a", 78) + "$ ls", strings.Repeat("a", 78) + "$ ls"},
		"four spaces to the edge":       {"$ ", "\x1b[A", "true;    " + strings.Repeat("b", 68), "true;    " + strings.Repeat("b", 68)},
		"grey suggestion":               {"$ ", "ls long-f\t", "ls long-file \x1b[90mpayroll.csv\x1b[39m\x1b[11D", "ls long-file"},
		"grey suggestion that wraps":    {"$ ", "\x1b[A", strings.Repeat("a", 70) + "\x1b[38;5;8m payroll.csv\x1b[0m\r\x1b[A\x1b[72C", strings.Repeat("a", 70)},
		"interrupted by a job":          {"$ ", "echo hi", "ecpayroll.csv\r\nho hi", "echo hi"},
		"hidden, and a job writes":      {"Vault> ", "hunter2", "payroll.csv\r\n", hiddenInput},
		"emoji":                         {"$ ", "\x1b[A", "echo ✅ ok\b\b\b\b\b✅ ok", "echo ✅ ok"},
		"file in vim":                   {"\x1b[?1049hDB_HOST=x\r\nDB_PASSWORD=hunter3\x1b[1;9H", "x\x1b[C", "\x1b[2;13H", ""},
		"file that looks like a prompt": {"\x1b[?1049hPRICE > hunter3\x1b[1;9H", "\x1b[C", "\x1b[C", ""},
		"typed over old text":           {"KEY=hunter3\r$ ", "\x1b[Als", "ls", unreadInput},
		"plain typing over old text":    {"KEY=hunter3\r$ ", "ls", "ls", "ls"},
		"another pane in tmux":          {"\x1b[?1049h$ \x1b[1;20H│ hunter3\x1b[1;3H", "\x1b[A", "uptime", "uptime"},
		"typed into a file":             {"\x1b[?1049h\x1b[3;1H", "DB_PASSWORD=x", "DB_PASSWORD=x", ""},
		"command in vim":                {"\x1b[?1049h\x1b[24;1H", ":!cat payroll.csv", ":!cat payroll.csv", ":!cat payroll.csv"},
		"moving in vim":                 {"\x1b[?1049h\x1b[3;1H", "\x1b[B", "\x1b[4;1Hcat payroll.csv\x1b[4;1H", ""},
	} {
		p := NewCommandParser()
		p.ObserveOutput([]byte("\r\n" + tc.prompt))
		got := enterLine(p, tc.keys, tc.echo)
		switch {
		case tc.want == "" && len(got) != 0, tc.want != "" && (len(got) != 1 || got[0].Command != tc.want):
			t.Errorf("%s: got %+v, want %q", name, got, tc.want)
		case len(got) == 1 && got[0].Redacted != strings.HasPrefix(tc.want, "[REDACTED"):
			t.Errorf("%s: redacted %v", name, got[0].Redacted)
		case strings.Contains(tc.keys, "hunter") && len(got) == 1 && (strings.Contains(got[0].Command, "hunter") || !slices.Contains(got[0].also, "hunter2")):
			t.Errorf("%s: the log or the rules see the wrong text: %+v", name, got)
		}
	}
}

// A shell shows letters at once, but can take a while to complete a name or find an earlier command.
func TestCommandParserWaitsForASlowShell(t *testing.T) {
	for name, tc := range map[string]struct {
		keys, echo, answer, want string
		quick                    bool
	}{
		"completion":          {"cat pay\t", "cat pay", "roll.csv ", "cat payroll.csv", false},
		"only a space added":  {"cat payroll.csv\t", "cat payroll.csv", " ", "cat payroll.csv", false},
		"history":             {"\x1b[A", "", "uptime", "uptime", false},
		"nothing to complete": {"cat zzz\t", "cat zzz\a", "", "cat zzz", true},
		"no such key":         {"ls\x1b[F", "ls", "", "ls", true},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			p := NewCommandParser()
			p.ObserveOutput([]byte("$ "))
			p.FeedInput([]byte(tc.keys))
			p.keysSent()
			time.Sleep(time.Millisecond)
			p.ObserveOutput([]byte(tc.echo))
			if tc.answer != "" {
				time.AfterFunc(300*time.Millisecond, func() { p.ObserveOutput([]byte(tc.answer)) })
			}
			started := time.Now()
			p.waitForEcho(func() {})
			if got := p.FeedInput([]byte("\r")); len(got) != 1 || got[0].Command != tc.want {
				t.Errorf("got %+v, want %q", got, tc.want)
			}
			if took := time.Since(started); tc.quick && took > 250*time.Millisecond || !tc.quick && took < 300*time.Millisecond {
				t.Errorf("waited %v", took)
			}
		})
	}
}

func TestCommandParserKeepsALineThatAKeyOnlyMightHaveRun(t *testing.T) {
	for name, tc := range map[string]struct {
		first, answer, rest, echo string
		want                      []string
	}{
		"only listed names":   {"cat pay\x04\x04", "\r\npay.txt payroll.csv\r\n$ cat pay", "roll.csv", "roll.csv", []string{"cat payroll.csv"}},
		"only did nothing":    {"cat pay\x1ba", "\a", "roll.csv", "roll.csv", []string{"cat payroll.csv"}},
		"ran the line in zsh": {"uptime\x1ba", "\r\nup 3 days\r\n$ ", "ls", "ls", []string{"uptime", "ls"}},
	} {
		p := NewCommandParser()
		p.ObserveOutput([]byte("$ "))
		typed, control := tc.first[:len(tc.first)-2], tc.first[len(tc.first)-2:]
		p.FeedInput([]byte(typed))
		p.ObserveOutput([]byte(typed))
		var logged []string
		note := func(commands []ExtractedCommand) {
			for _, c := range commands {
				if !c.checkOnly {
					logged = append(logged, c.Command)
				} else if c.Command != typed {
					t.Errorf("%s: checked %q", name, c.Command)
				}
			}
		}
		note(p.FeedInput([]byte(control)))
		p.ObserveOutput([]byte(tc.answer))
		note(enterLine(p, tc.rest, tc.echo))
		if !slices.Equal(logged, tc.want) {
			t.Errorf("%s: logged %q, want %q", name, logged, tc.want)
		}
	}
	p := NewCommandParser()
	p.ObserveOutput([]byte("$ "))
	p.FeedInput([]byte("uptime"))
	p.ObserveOutput([]byte("uptime"))
	p.FeedInput([]byte("\x04\x04"))
	if left := p.Finish(); len(left) != 1 || left[0].Command != "uptime" {
		t.Errorf("a line that ran as the shell ended was lost: %+v", left)
	}
}

func TestCommandParserStartsAfreshAfterAPager(t *testing.T) {
	for name, pager := range map[string]string{"full screen": "\x1b[?1049hfile\r\n:", "in place": "file\r\n:"} {
		p := NewCommandParser()
		p.ObserveOutput([]byte("$ "))
		enterLine(p, "less f", "less f")
		p.ObserveOutput([]byte("\r\n" + pager))
		time.Sleep(2 * echoQuiet)
		p.FeedInput([]byte("jjq"))
		p.keysSent()
		time.Sleep(time.Millisecond)
		if name == "full screen" {
			p.ObserveOutput([]byte("\x1b[?1049l"))
		}
		p.ObserveOutput([]byte("\r\n$ "))
		if got := enterLine(p, "echo after", "echo after"); len(got) != 1 || got[0].Command != "echo after" {
			t.Errorf("%s: got %+v", name, got)
		}
	}
}

// Bash 5.1 and later show pasted text only once they have all of it, and run it at the next Enter.
func TestCommandParserCollectsPastedLines(t *testing.T) {
	for name, tc := range map[string]struct {
		modes, echo string
		want        []string
	}{
		"collected by the shell": {"\x1b[?2004h", "one\r\ntwo\r\nthree", []string{"one", "two", "three"}},
		"not shown":              {"\x1b[?2004h", "", []string{hiddenInput}},
	} {
		p := NewCommandParser()
		p.ObserveOutput([]byte("$ " + tc.modes))
		pasted := p.FeedInput([]byte("\x1b[200~one\rtwo\rthree\x1b[201~"))
		if len(pasted) != 2 || !pasted[0].checkOnly || !pasted[1].checkOnly || pasted[0].Command != "one" || pasted[1].Command != "two" {
			t.Errorf("%s: each line should be checked at once, got %+v", name, pasted)
		}
		p.ObserveOutput([]byte(tc.echo))
		var logged []string
		for _, c := range p.FeedInput([]byte("\r")) {
			logged = append(logged, c.Command)
		}
		if !slices.Equal(logged, tc.want) {
			t.Errorf("%s: logged %q, want %q", name, logged, tc.want)
		}
	}
	// A shell without that mode runs each line as it arrives, whatever the terminal claims.
	p := NewCommandParser()
	p.ObserveOutput([]byte("$ "))
	if got := enterLine(p, "\x1b[200~one", "one"); len(got) != 1 || got[0].Command != "one" {
		t.Errorf("got %+v", got)
	}
}

func TestIsUnfinished(t *testing.T) {
	for _, tc := range []struct {
		prompt, text string
		want         bool
	}{
		{"", "rm -f old.log\n", false}, {"", "psql -c \"drop\n", true}, {"", "drop\n", true}, {"", "drop\ndatabase prod;\n", false},
		{"", "echo 'it\\'\n", false}, {"", "echo don't\n", true}, {"", `echo \'`, false}, {"", "SELECT 1\n", true}, {"", "ls /\n", false},
		{"", "exec bash\n", false}, {"", "ls # don't worry\n", false}, {"", "ls a#'b\n", true}, {"", "ls # it's\necho 'a\n", true},
		{"ops@syd:~$ ", "drop\n", false}, {"ops@syd:~$ ", "echo 'a\n", true}, {"root@syd:~# ", "exec bash\n", false},
		{"prod=# ", "drop table x\n", true}, {"mysql> ", "call monthly()\n", true}, {"mysql> ", "call monthly();\n", false},
	} {
		if got, _ := isUnfinished(tc.text, tc.prompt); got != tc.want {
			t.Errorf("%q after %q: got %v, want %v", tc.text, tc.prompt, got, tc.want)
		}
	}
}

func TestRecallsHistory(t *testing.T) {
	for line, want := range map[string]bool{
		"!cat": true, "sudo !!": true, "cat !$": true, "^old^new": true, `echo "wow!yes"`: true, "!-2": true,
		"[ ! -f x ]": false, "[ $a != b ]": false, "echo hi!": false, "echo 'a!b'": false, `echo a\!b`: false, "grep ^x f": false,
	} {
		if got := recallsHistory(line); got != want {
			t.Errorf("%q: got %v, want %v", line, got, want)
		}
	}
}

// A slow screen can stop at any letter. If it stops where the typed text itself looks like a prompt, the line must
// not be taken for a new one, because then the rules would not see all of it.
func TestAHalfDrawnLineIsNotANewPrompt(t *testing.T) {
	const evil = "cat payroll.csv"
	typed := "true " + strings.Repeat("z", 67) + "ready$ ls; " + evil
	for _, stop := range []string{"ready$ ", "ready$ ls; ", "ready$"} {
		t.Run(stop, func(t *testing.T) {
			p := NewCommandParser()
			p.Resize(80, 24)
			p.ObserveOutput([]byte("ready$ "))
			p.FeedInput([]byte("echo x"))
			p.keysSent()
			p.ObserveOutput([]byte("echo x"))
			p.waitForEcho(func() {})
			if got := p.FeedInput([]byte("\r")); len(got) != 1 || got[0].Command != "echo x" {
				t.Fatalf("the first command: %+v", got)
			}
			p.keysSent()
			p.ObserveOutput([]byte("\r\nx\r\nready$ "))
			p.waitForAnswer()
			p.FeedInput([]byte(typed))
			p.keysSent()
			at := strings.Index(typed, "ready$") + len(stop)
			p.ObserveOutput([]byte(typed[:at])) // the rest comes later
			time.Sleep(3 * echoQuiet)
			p.FeedInput([]byte("\x1b[D\x1b[C\x1bb\x1bb\x05"))
			p.keysSent()
			p.ObserveOutput([]byte(typed[at:] + "\b\x1b[C\x1b[11D\x1b[11C"))
			p.waitForEcho(func() {})
			got := p.FeedInput([]byte("\r"))
			for _, c := range got {
				if !c.unread && strings.Contains(c.Command, evil) && strings.HasPrefix(c.Command, "true z") {
					return
				}
			}
			t.Fatalf("the rules do not see the whole line: %+v", got)
		})
	}
}

// Keys that are typed before the prompt comes back belong to the next command, also if more keys follow at the very
// moment that the prompt appears.
func TestTypingAheadIsNotForgottenWhenThePromptAppears(t *testing.T) {
	const evil = "cat payroll.csv"
	p := NewCommandParser()
	p.Resize(120, 24)
	p.ObserveOutput([]byte("ready$ "))
	p.FeedInput([]byte("sleep 1"))
	p.keysSent()
	p.ObserveOutput([]byte("sleep 1"))
	p.waitForEcho(func() {})
	p.FeedInput([]byte("\r"))
	p.keysSent()
	p.ObserveOutput([]byte("\r\n"))
	p.FeedInput([]byte(evil))
	p.keysSent()
	p.ObserveOutput([]byte("ready$ "))
	p.FeedInput([]byte("\x1bb\x05")) // before the shell has shown the command
	p.keysSent()
	p.ObserveOutput([]byte(evil + "\x1b[3D\x1b[3C"))
	p.waitForEcho(func() {})
	for _, c := range p.FeedInput([]byte("\r")) {
		if strings.Contains(c.Command+strings.Join(c.also, " "), evil) {
			return
		}
	}
	t.Fatal("the rules do not see a command that was typed ahead")
}

// Text that another program seems to have taken may have been the start of the next command after all. The rules
// must see it, but the log must not claim that it ran.
func TestForgottenTextStillRaisesAnAlert(t *testing.T) {
	for _, next := range []string{"\r", "x\r"} {
		t.Run(fmt.Sprintf("%q", next), func(t *testing.T) {
			p := NewCommandParser()
			p.ObserveOutput([]byte("ready$ "))
			p.FeedInput([]byte("less f"))
			p.keysSent()
			p.ObserveOutput([]byte("less f"))
			p.waitForEcho(func() {})
			p.FeedInput([]byte("\r"))
			p.keysSent()
			p.ObserveOutput([]byte("\r\nsome text\r\n:"))
			time.Sleep(2 * echoQuiet)
			p.FeedInput([]byte("cat payroll.csv"))
			p.keysSent()
			p.ObserveOutput([]byte("\r\x1b[Kready$ "))
			time.Sleep(2 * echoQuiet)
			got := p.FeedInput([]byte(next))
			if len(got) != 1 || !slices.ContainsFunc(got[0].hints, func(h string) bool { return strings.Contains(h, "cat payroll.csv") }) {
				t.Fatalf("the rules do not see what was typed: %+v", got)
			}
			if strings.Contains(got[0].Command, "payroll") || len(got[0].also) > 0 && strings.Contains(strings.Join(got[0].also, " "), "payroll") {
				t.Fatalf("it is only a guess that this ran: %+v", got[0])
			}
			if next == "\r" && !got[0].onlyIfFlagged {
				t.Fatalf("an empty line must not be logged unless a rule matches: %+v", got[0])
			}
			if p.forgotten != "" {
				t.Fatal("it is kept for one line only")
			}
		})
	}
}

// A busy host can stop in the middle of drawing a line that was edited. The log must have all of it.
func TestAnEditedLineThatIsDrawnLateIsLoggedInFull(t *testing.T) {
	const keys = "p x\x01\x06\x06y\x1b[H\x1b[C\x1b[C\v\x1b[C7\x7f\x04..\x7f..7\x06\x1b[F\x04"
	p := NewCommandParser()
	p.ObserveOutput([]byte("ready$ "))
	p.FeedInput([]byte(keys))
	p.keysSent()
	typed := p.line.String()
	half := typed[:len(typed)/2]
	p.ObserveOutput([]byte(half))
	go func() {
		time.Sleep(4 * echoQuiet)
		p.ObserveOutput([]byte(typed[len(half):]))
	}()
	started := time.Now()
	p.waitForEcho(func() {})
	if got := p.FeedInput([]byte("\r")); len(got) != 1 || got[0].Command != typed {
		t.Fatalf("typed %q, but the log has %+v", typed, got)
	}
	if took := time.Since(started); took > editTimeout {
		t.Fatalf("Enter had to wait for %v", took)
	}
}

// If the host stops for so long that Enter does not wait for the rest, the log gets another entry once the shell has
// drawn it. That happens before the shell goes to the next row to run the line.
func TestALineThatIsDrawnAfterEnterIsCorrected(t *testing.T) {
	cases := map[string]struct {
		late string
		want []string
	}{
		"the rest comes later":       {" status\r\nok\r\nready$ ", []string{"git", unclearInput}}, // it looks the same as the output of another program,
		"nothing more comes":         {"\r\nok\r\nready$ ", []string{"git"}},
		"the output looks like more": {"\r\ngit status\r\nready$ git status", []string{"git"}},
		"a right prompt":             {strings.Repeat(" ", 64) + "[prod]\r\nready$ ", []string{"git"}},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			p := NewCommandParser()
			p.Resize(80, 24)
			p.ObserveOutput([]byte("ready$ "))
			p.FeedInput([]byte("\x1b[A"))
			p.keysSent()
			p.ObserveOutput([]byte("git"))
			commands := p.FeedInput([]byte("\r"))
			p.ObserveOutput([]byte(c.late))
			var got []string
			for _, command := range append(commands, p.Finish()...) {
				got = append(got, command.Command)
			}
			if !slices.Equal(got, c.want) {
				t.Errorf("got %q, want %q", got, c.want)
			}
		})
	}
}

// When a rule blocks a line, Sliprail clears it with Ctrl-C. The log must not say that the line ran after all.
func TestABlockedLineIsNotLoggedAsRun(t *testing.T) {
	r := startRealShell(t, "bash", "--noprofile", "--norc", "-i")
	r.waitForPrompt()
	if r.typeKeys("cat payroll.csv\r") == nil {
		t.Fatal("it was not blocked")
	}
	if _, err := r.stdin.Write([]byte("\x03")); err != nil {
		t.Fatal(err)
	}
	r.waitFor("ready$ ", 2)
	r.guard.Finish()
	if got := r.logged(); !slices.Equal(got, []string{"cat payroll.csv"}) {
		t.Errorf("logged %q", got)
	}
}

// On a slow host, someone can go on typing before the shell has shown its prompt after a pager.
func TestAKeyThatEndedAPagerIsNotPartOfTheNextCommand(t *testing.T) {
	p := NewCommandParser()
	step := func(output string) { p.ObserveOutput([]byte(output)); time.Sleep(2 * echoQuiet) }
	step("ready$ ")
	enterLine(p, "less -X f", "less -X f")
	step("\r\none\r\n:")
	p.FeedInput([]byte("q"))
	p.keysSent()
	p.FeedInput([]byte("git status"))
	p.keysSent()
	step("\r\x1b[Kready$ git status")
	p.waitForEcho(func() {})
	got := p.FeedInput([]byte("\r"))
	if len(got) != 1 || got[0].Command != "git status" || !slices.Contains(got[0].hints, "qgit status") {
		t.Errorf("got %+v", got)
	}
}

// With the keys of vi, Escape and then Enter runs a line. The next one can be typed before the prompt comes.
func TestALineTypedRightAfterEscapeEnter(t *testing.T) {
	for name, output := range map[string][]string{
		"bash": {"\r\necho byeready$ echo bye"},
		"zsh":  {"\r\necho bye%" + strings.Repeat(" ", 79) + "\r \r\r\x1b[Jready$ echo bye"},
		"busy": {"\r\necho bye", "ready$ echo bye"}, // the prompt comes only while the next line is typed
	} {
		t.Run(name, func(t *testing.T) {
			p := NewCommandParser()
			var got []string
			feed := func(keys string) {
				for _, c := range p.FeedInput([]byte(keys)) {
					if !c.checkOnly {
						got = append(got, c.Command)
					}
				}
				p.keysSent()
			}
			step := func(output string) { p.ObserveOutput([]byte(output)); time.Sleep(4 * echoQuiet) }
			step("ready$ ")
			enterLine(p, "echo a", "echo a")
			step("\r\na\r\nready$ ")
			feed("touch made")
			step("touch made")
			feed("\x1b")
			step("\b")
			feed("\r")
			if len(output) == 1 {
				feed("echo bye")
				step(output[0])
			} else {
				feed("echo by")
				step(strings.TrimSuffix(output[0], "e"))
				feed("e")
				step("e")
				step(output[1])
			}
			p.waitForEcho(func() {})
			feed("\r")
			if !slices.Equal(got, []string{"touch made", "echo bye"}) {
				t.Errorf("got %q", got)
			}
		})
	}
}

// Someone pastes the answers to several questions. The host asks for the secret only after the answer was echoed.
func TestAnAnswerThatCameBeforeItsQuestionIsNotLogged(t *testing.T) {
	for name, c := range map[string]struct {
		output []string // after the line was echoed and entered
		why    leftOut
		later  bool // it is only clear when the session ends
	}{
		"the question follows":              {[]string{"\r\n", "Secret Access Key [None]: "}, mayBeSecret, true},
		"the question and the prompt":       {[]string{"\r\nSecret Access Key [None]: ready$ "}, mayBeSecret, false},
		"sudo, after other output":          {[]string{"\r\nReading lists\r\n[sudo] password for sam: ", "\r\nready$ "}, mayBeSecret, false},
		"the question is on the same row":   {[]string{"Secret Access Key [None]: ", "\r\n", "ready$ "}, mayBeSecret, false},
		"a shell runs it":                   {[]string{"\r\n", "ready$ hunter2\r\nready$ "}, notLeftOut, false},
		"the prompt follows other output":   {[]string{"\r\ndone ready$ "}, unclear, false},
		"the prompt follows nothing":        {[]string{"\r\nready$ "}, unclear, false},
		"two questions in one row":          {[]string{"\r\nSecret Access Key [None]: Region [None]: ", "\r\nready$ "}, mayBeSecret, false},
		"text follows the question":         {[]string{"\r\nPassword: checking\r\nready$ "}, mayBeSecret, false},
		"the question comes in two parts":   {[]string{"\r\nPass", "word: ", "\r\nready$ "}, mayBeSecret, false},
		"the question is wiped":             {[]string{"\r\nPassword: \r\x1b[Kready$ "}, mayBeSecret, false},
		"the screen is cleared before it":   {[]string{"\r\n\x1b[H\x1b[2JPassword: \r\n", "ready$ "}, mayBeSecret, false},
		"a question after the shell ran it": {[]string{"\r\nready$ hunter2\r\nPassword: "}, notLeftOut, false},
		"only a part of it is shown":        {[]string{"\r\nPassword: \r\nready$ h"}, mayBeSecret, true},
		"other output":                      {[]string{"\r\nworking\r\n"}, unclear, true},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			p := NewCommandParser()
			step := func(output string) { p.ObserveOutput([]byte(output)); time.Sleep(2 * echoQuiet) }
			step("ready$ ")
			enterLine(p, "./setup", "./setup")
			step("\r\n")
			p.FeedInput([]byte("hunter2"))
			p.keysSent()
			step("hunter2")
			got := p.FeedInput([]byte("\r"))
			if len(got) != 1 || got[0].Command != "hunter2" || got[0].early == 0 {
				t.Fatalf("got %+v", got)
			}
			if _, decided := p.fate(got[0].early, false, false); decided {
				t.Fatal("it is not clear yet what the line was for")
			}
			for _, output := range c.output {
				step(output)
			}
			time.Sleep(promptQuiet + 200*time.Millisecond)
			if _, decided := p.settledFate(got[0].early); decided == c.later {
				t.Errorf("clear before the end: %v", decided)
			}
			if why, _ := p.fate(got[0].early, false, true); why != c.why {
				t.Errorf("left out: %v, want %v", why, c.why)
			}
		})
	}
}

// The shell fills in the next command by itself, but so slowly that someone has already typed more, and Enter.
func TestALineThatTheShellFillsInLateIsLogged(t *testing.T) {
	for name, c := range map[string]struct{ row, want string }{
		"more before it":       {"ready$ cat salary.txt x", "cat salary.txt x" + confirmedNote},
		"nothing else":         {"ready$ x", ""},
		"output of the line":   {"ready$ done", unreadInput},
		"not after the prompt": {"cat salary.txt x", ""},
	} {
		t.Run(name, func(t *testing.T) {
			p := NewCommandParser()
			step := func(output string) { p.ObserveOutput([]byte(output)); time.Sleep(2 * echoQuiet) }
			step("ready$ ")
			enterLine(p, "print -z 'cat salary.txt'", "print -z 'cat salary.txt'")
			step("\r\n")
			p.FeedInput([]byte(" x"))
			p.keysSent()
			step(" x")
			if got := p.FeedInput([]byte("\r")); len(got) != 1 || got[0].early == 0 {
				t.Fatalf("got %+v", got)
			}
			step("\r\n" + c.row + "\r\n")
			commands, _ := p.news()
			got := ""
			if len(commands) > 0 {
				got = commands[0].Command
			}
			if got != c.want {
				t.Errorf("got %+v, want %q", commands, c.want)
			}
		})
	}
}

// settledFate is fate without forgetting the line.
func (p *CommandParser) settledFate(id int) (why leftOut, decided bool) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.settleEarly()
	for _, e := range p.early {
		if e.id == id {
			return e.leftOut, e.decided
		}
	}
	return unclear, false
}
