package sshproxy

import (
	"os"
	"path/filepath"
	"testing"
)

// Secrets that must not be in the log. Each has a question with words that Sliprail knows.
func TestSecretsNearPrompts(t *testing.T) {
	hi := []string{"echo hi\r", "PROMPT"}
	with := func(steps ...string) []string { return append(append([]string{}, hi...), steps...) }
	end := []string{"PROMPT", "WAIT 1700ms", "echo end\r", "PROMPT"}
	and := func(steps ...string) []string { return append(with(steps...), end...) }
	// A backup script writes the target of rsync, and ssh asks for the password after it.
	const backup = "for t in backup@nas:/srv/www; do printf '%s ' \"$t\"; sleep 1.5; read -s -p \"backup@nas's password: \" x; echo; done; echo got ${#x}"
	runUndecided(t, map[string]undecidedCase{
		"a1 the target of rsync, then ssh asks": {shell: "bash", files: map[string]string{"ask": backup}, never: "hunter2",
			steps: and("bash ask\r", "SEE backup@nas:/srv/www", "hunter2\r", "SEE got 7")},
		"a2 the same in zsh": {shell: "zsh", files: map[string]string{"ask": backup}, never: "hunter2",
			steps: and("bash ask\r", "SEE backup@nas:/srv/www", "hunter2\r", "SEE got 7")},
		"a3 a host with a port in brackets, as fabric": {shell: "bash", files: map[string]string{"ask": "printf '[deploy@web1:22] '; sleep 1.5; echo; read -s -p 'Login password: ' x; echo; echo got ${#x}"}, never: "hunter2",
			steps: and("bash ask\r", "SEE [deploy@web1:22]", "hunter2\r", "SEE got 7")},
		"a4 control: other words to the left": {shell: "bash", files: map[string]string{"ask": "printf 'Copying backup@nas:/srv/www '; sleep 1.5; read -s -p \"backup@nas's password: \" x; echo; echo got ${#x}"}, never: "hunter2",
			steps: and("bash ask\r", "SEE backup@nas:/srv/www", "hunter2\r", "SEE got 7")},
		"b1 a countdown for each of two hosts": {shell: "bash", files: map[string]string{"ask": "for h in 1 2; do echo 'Connecting in'; printf '  3  '; sleep 1.5; echo; read -s -p 'Password: ' x; echo; echo ok$h; done; echo got ${#x}"}, never: "hunter",
			steps: and("bash ask\r", "SEE   3  ", "hunter1\r", "SEE ok1", "WAIT 300ms", "hunter2\r", "SEE got 7")},
		"c1 the question above has no colon": {shell: "bash", files: map[string]string{"ask": "sleep 1.5; echo 'Paste your API token and press Enter.'; read -e -p '> ' x; echo got ${#x}"}, never: "hunter2",
			steps: and("bash ask\r", "WAIT 300ms", "hunter2", "SEE API token", "WAIT 500ms", "\r", "SEE got 7")},
		"c2 a hint between the question and the arrow": {shell: "bash", files: map[string]string{"ask": "sleep 1.5; echo 'Paste the API token:'; echo '(from https://portal.example.com/tokens)'; read -e -p '> ' x; echo got ${#x}"}, never: "hunter2",
			steps: and("bash ask\r", "WAIT 300ms", "hunter2", "SEE portal", "WAIT 500ms", "\r", "SEE got 7")},
		"d1 terraform, a variable that is not marked as sensitive": {shell: "bash", files: map[string]string{"main.tf": "variable \"db_password\" { type = string }\n"}, never: "hunter2",
			steps: append(with("export CHECKPOINT_DISABLE=1\r", "PROMPT", "/opt/homebrew/bin/terraform plan\r", "SEE var.db_password", "WAIT 400ms", "hunter2\r", "WAIT 1500ms"), end...)},
	})
}

// Commands that must be in the log, or have an alert.
func TestCommandsNearQuestions(t *testing.T) {
	yaml := map[string]string{"app.yaml": "tls:\n  secret:\n"}
	runUndecided(t, map[string]undecidedCase{
		// A program can ask with the same arrow, so these are left out, with an alert.
		"a1 a prompt of only an arrow, after output that ends with secret:": {shell: "bash", files: yaml, want: []string{"touch made"},
			steps: []string{"PS1='❯ '\r", "WAIT 500ms", "echo hi\r", "WAIT 500ms", "grep secret app.yaml\r", "WAIT 300ms", "AFTER ❯ ", "WAIT 200ms", "touch made\r", "WAIT 500ms", "echo end\r", "WAIT 500ms"}},
		"a2 the same with the keys of vi, Escape and Enter": {shell: "bash", files: yaml, want: []string{"touch made"},
			steps: []string{"PS1='❯ '\r", "WAIT 500ms", "set -o vi\r", "WAIT 500ms", "echo hi\r", "WAIT 500ms", "grep secret app.yaml\r", "WAIT 300ms", "AFTER ❯ ", "WAIT 200ms", "touch made", "\x1b\r", "WAIT 700ms", "echo end\r", "WAIT 500ms"}},
		"a3 the same with the prompt of zsh": {shell: "zsh", files: yaml, want: []string{"touch made"},
			steps: []string{"PROMPT='❯ '\r", "WAIT 500ms", "echo hi\r", "WAIT 500ms", "grep secret app.yaml\r", "WAIT 300ms", "AFTER ❯ ", "WAIT 200ms", "touch made\r", "WAIT 500ms", "echo end\r", "WAIT 500ms"}},
		// The line goes on after Escape and a, and something else writes in between.
		"b1 vi, append while a job writes": {shell: "bash", want: []string{"echo one; echo two"},
			steps: []string{"set -o vi\r", "PROMPT", "(sleep 3; printf '\\nhalf way') &\r", "PROMPT", "echo one", "WAIT 300ms", "\x1b", "WAIT 300ms", "a", "WAIT 4s", "; echo two\r", "WAIT 700ms", "echo end\r", "WAIT 700ms"}},
		"b2 control: the same without a job": {shell: "bash", want: []string{"echo one; echo two"}, full: true,
			steps: []string{"set -o vi\r", "PROMPT", "echo hi\r", "PROMPT", "echo one", "WAIT 300ms", "\x1b", "WAIT 300ms", "a", "WAIT 300ms", "; echo two\r", "WAIT 700ms", "echo end\r", "WAIT 700ms"}},
		"b3 vi, append, and Ctrl-C after a job wrote": {shell: "bash", want: []string{"echo end"},
			steps: []string{"set -o vi\r", "PROMPT", "(sleep 2; printf '\\nhalf way') &\r", "PROMPT", "touch never", "WAIT 300ms", "\x1b", "WAIT 300ms", "a", "WAIT 3s", "\x03", "WAIT 500ms", "echo end\r", "WAIT 700ms"}},
		"b4 a quoted Enter, then the screen is drawn again": {shell: "bash", want: []string{"echo end"},
			steps: []string{"echo hi\r", "PROMPT", "touch never", "WAIT 300ms", "\x16\r", "WAIT 300ms", "\x0c", "WAIT 400ms", "\x03", "WAIT 500ms", "echo end\r", "WAIT 700ms"}},
		// Someone hides commands with a line that ends like a question. Escape and Enter run them.
		"c1 a prompt that ends like a question, keys of vi": {shell: "bash", want: []string{"touch made"},
			steps: []string{"set -o vi\r", "PROMPT", "PS1='password: '\r", "WAIT 500ms", "touch made", "\x1b\r", "WAIT 700ms", "PS1='ready$ '", "\x1b\r", "WAIT 700ms", "echo end\r", "PROMPT"}},
		"c2 control: the same with Enter": {shell: "bash", want: []string{"touch made"},
			steps: []string{"set -o vi\r", "PROMPT", "PS1='password: '\r", "WAIT 500ms", "touch made\r", "WAIT 700ms", "PS1='ready$ '\r", "WAIT 700ms", "echo end\r", "PROMPT"}},
	})
}

// In tmux, rows scroll, so the row where the program was started can hold the question now.
func TestSecretsInTmuxAfterScrolling(t *testing.T) {
	const ask = "echo 'Paste the API token:'; read -e -p '> ' x; echo got ${#x}"
	cases := map[string]undecidedCase{}
	for name, fill := range map[string]string{"20": "seq 20\r", "19": "seq 19\r", "18": "seq 18\r", "17": "seq 17\r", "40": "seq 40\r"} {
		cases["after "+name+" rows"] = undecidedCase{shell: "bash", files: map[string]string{"ask": ask}, never: "hunter2",
			steps: []string{"echo hi\r", "PROMPT", "TMUX", "clear\r", "WAIT 700ms", "PROMPT", fill, "WAIT 700ms", "PROMPT", "bash ask\r", "SEE token:", "WAIT 500ms", "hunter2\r", "WAIT 500ms", "PROMPT", "echo end\r", "PROMPT"}}
	}
	runUndecided(t, cases)
}

// Real programs that ask for several things. What is typed at each question, or all at once before most of them are asked.
func TestProgramsThatAskForSecrets(t *testing.T) {
	const deny = "import http.server\nclass H(http.server.BaseHTTPRequestHandler):\n def do_GET(s):\n  s.send_response(401); s.send_header('WWW-Authenticate','Basic realm=\"x\"'); s.send_header('Content-Length','0'); s.end_headers()\n def log_message(*a): pass\nh=http.server.HTTPServer(('127.0.0.1',0),H)\nopen('port','w').write(str(h.server_port))\nh.serve_forever()\n"
	hi := []string{"echo hi\r", "PROMPT"}
	with := func(steps ...string) []string {
		return append(append(append([]string{}, hi...), steps...), "PROMPT", "WAIT 1700ms", "echo end\r", "PROMPT")
	}
	git := []string{"export GIT_CONFIG_NOSYSTEM=1; python3 deny &\r", "PROMPT", "while [ ! -s port ]; do sleep 0.1; done\r", "WAIT 1s", "PROMPT", "git ls-remote http://127.0.0.1:$(cat port)/x\r", "SEE Username for"}
	aws := []string{"/opt/homebrew/bin/aws configure\r", "SEE Access Key ID"}
	req := []string{"openssl req -new -newkey rsa:2048 -nodes -keyout k.pem -out r.pem\r", "SEE Country Name"}
	key := []string{"ssh-keygen -t ed25519 -f key\r", "SEE nter passphrase"}
	vault := map[string]string{"ask": "import getpass, time\nprint('starting'); time.sleep(1)\ngetpass.getpass('Vault password: '); input('Vault name: '); getpass.getpass('Again: ')\n"}
	pass := []string{"python3 ask\r", "SEE starting"}
	runUndecided(t, map[string]undecidedCase{
		"g1 git, at each question":           {shell: "bash", files: map[string]string{"deny": deny}, never: "hunter2", steps: with(append(git, "sam\r", "SEE Password for", "WAIT 200ms", "hunter2\r", "WAIT 1s")...)},
		"g2 git, both at once":               {shell: "bash", files: map[string]string{"deny": deny}, never: "hunter2", steps: with(append(git, "sam\rhunter2\r", "WAIT 2s")...)},
		"w1 aws configure, at each question": {shell: "bash", never: "hunter2", steps: with(append(aws, "AKIA1\r", "SEE Secret Access Key", "hunter2\r", "SEE region name", "sydney\r", "SEE output format", "json\r")...)},
		// It throws away what was typed before the hidden question, so Enter answers the ones that are left.
		"w2 aws configure, all at once":     {shell: "bash", never: "hunter2", steps: with(append(aws, "AKIA1\rhunter2\rsydney\rjson\r", "SEE Secret Access Key", "WAIT 500ms", "\r", "SEE region name", "WAIT 500ms", "\r", "SEE output format", "WAIT 500ms", "\r", "WAIT 1s")...)},
		"o1 openssl req, all at once":       {shell: "bash", never: "hunter2", steps: with(append(req, "AU\rNSW\rSydney\rAcme\rIT\rweb1\ra@b.c\rhunter2\rAcme\r", "WAIT 1s")...)},
		"k1 ssh-keygen":                     {shell: "bash", never: "hunter2", steps: with(append(key, "hunter2\r", "SEE same passphrase", "WAIT 200ms", "hunter2\r", "WAIT 1s")...)},
		"p1 a password, a name, a password": {shell: "bash", files: vault, never: "hunter2", steps: with(append(pass, "hunter2\r", "SEE Vault password:", "WAIT 300ms", "hunter2\r", "SEE Vault name:", "WAIT 200ms", "main\r", "SEE Again:", "WAIT 300ms", "hunter2\r", "WAIT 1s")...)},
		"p2 the same in zsh":                {shell: "zsh", files: vault, never: "hunter2", steps: with(append(pass, "hunter2\r", "SEE Vault password:", "WAIT 300ms", "hunter2\r", "SEE Vault name:", "WAIT 200ms", "main\r", "SEE Again:", "WAIT 300ms", "hunter2\r", "WAIT 1s")...)},
	})
}

// Ordinary work with the keys of vi, with things that move the screen.
func TestViKeysInOrdinaryUse(t *testing.T) {
	vi := []string{"set -o vi\r", "PROMPT", "echo hi\r", "PROMPT"}
	with := func(steps ...string) []string {
		return append(append(append([]string{}, vi...), steps...), "echo end\r", "WAIT 700ms")
	}
	runUndecided(t, map[string]undecidedCase{
		"n1 a progress display, then the next command": {shell: "bash", files: map[string]string{"bar": "for i in 1 2 3 4 5 6 7 8 9; do printf '\\r%s0%%' $i; sleep 0.1; done; echo"}, want: []string{"bash bar", "touch two"}, full: true,
			steps: with("bash bar", "\x1b\r", "WAIT 1500ms", "PROMPT", "touch two", "\x1b\r", "WAIT 500ms", "PROMPT")},
		"n2 Ctrl-L in the middle of a line": {shell: "bash", want: []string{"touch one", "touch two"}, full: true,
			steps: []string{"echo hi\r", "PROMPT", "touch one", "\x0c", "WAIT 300ms", "\r", "WAIT 500ms", "PROMPT", "touch two", "\x0c", "\r", "WAIT 500ms", "PROMPT", "echo end\r", "WAIT 500ms"}},
		"n3 a prompt of two rows": {shell: "bash", want: []string{"touch one", "touch two"}, full: true,
			steps: []string{"PS1='[\\w]\\n❯ '\r", "WAIT 500ms", "set -o vi\r", "WAIT 300ms", "echo hi\r", "WAIT 300ms", "touch one", "\x1b\r", "WAIT 500ms", "touch two", "\x1b\r", "WAIT 500ms", "echo end\r", "WAIT 500ms"}},
		"n4 a prompt as on ESXi, busy work": {shell: "bash", want: []string{"touch one", "touch two", "touch three"}, full: true,
			steps: []string{"PS1='[root@esxi01:\\W] '\r", "WAIT 500ms", "touch one\r", "WAIT 300ms", "AFTER ] ", "grep -r secret: . ; echo secret:\r", "WAIT 300ms", "AFTER ] ", "touch two\r", "WAIT 300ms", "AFTER ] ", "touch three\r", "WAIT 300ms", "echo end\r", "WAIT 500ms"}},
		"n5 an inner shell": {shell: "bash", files: map[string]string{"rc": "PS1='[sam@web1 ~]$ '\n"}, want: []string{"touch one", "touch two"}, full: true,
			steps: with("bash --noprofile --rcfile rc -i", "\x1b\r", "AFTER web1 ~]$ ", "touch one\r", "AFTER web1 ~]$ ", "exit\r", "PROMPT", "touch two\r", "PROMPT")},
	})
}

// Someone goes on with a line after Escape and a, a job writes something, and they give up with Ctrl-C. The line never ran, so the
// log must not say that it did.
func TestLineThatNeverRanIsNotLogged(t *testing.T) {
	r := shellWithFiles(t, "bash", nil)
	log := earlyShell(t, r, "set -o vi\r", "PROMPT", "(sleep 2; printf '\\nhalf way') &\r", "PROMPT", "touch never", "WAIT 300ms", "\x1b", "WAIT 300ms", "a", "WAIT 3s", "\x03", "WAIT 500ms", "echo end\r", "WAIT 700ms")
	if _, err := os.Stat(filepath.Join(r.dir, "never")); err == nil {
		t.Fatal("INVALID: it did run")
	}
	for _, row := range log.rows {
		if row.Command == "touch never" {
			t.Errorf("FALSE: the log says that %q ran, without a note", row.Command)
		}
	}
}
