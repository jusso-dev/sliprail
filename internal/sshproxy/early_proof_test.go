package sshproxy

import (
	"fmt"
	"math/rand/v2"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"
)

// inContainer starts a shell in a throwaway container without a network, for programs that a Mac does not have. The setup runs
// first, and is not a part of the session. It uses Docker, so it only runs with SLIPRAIL_TEST_CONTAINERS=1. Linux has bash 5 itself.
func inContainer(t *testing.T, image, setup, shell string) *realShell {
	t.Helper()
	if image == linuxBash && runtime.GOOS == "linux" {
		return startRealShell(t, "sh", "-c", setup+"\nexec "+shell)
	}
	socket := colimaSocket()
	if _, err := os.Stat(socket); err != nil || os.Getenv("SLIPRAIL_TEST_CONTAINERS") == "" {
		t.Skip("needs colima, and SLIPRAIL_TEST_CONTAINERS=1")
	}
	docker, err := exec.LookPath("docker")
	if err != nil {
		t.Skip("needs docker")
	}
	host := "unix://" + socket
	if exec.Command(docker, "-H", host, "image", "inspect", image).Run() != nil {
		t.Skip("the image is not on this computer")
	}
	name := fmt.Sprintf("slp-early-%d", rand.Int())
	t.Cleanup(func() { _ = exec.Command(docker, "-H", host, "rm", "-f", name).Run() })
	return startRealShell(t, docker, "-H", host, "run", "--rm", "-it", "--pull", "never", "--network", "none", "--memory", "512m", "--name", name,
		"-e", "PS1=ready$ ", "-e", "LC_ALL=C.UTF-8", "-e", "SETUP="+setup, image, "sh", "-c", `cd /root; eval "$SETUP"; unset SETUP; exec env "PS1=ready$ " `+shell)
}

func colimaSocket() string {
	home, _ := os.UserHomeDir()
	return filepath.Join(home, ".colima/default/docker.sock")
}

const (
	linuxBash = "python:3.12-slim" // bash 5.2
	newBash   = "bash --noprofile --norc -i"
)

// asFiles writes files with a shell, for a container.
func asFiles(files map[string]string) string {
	var b strings.Builder
	for name, text := range files {
		fmt.Fprintf(&b, "cat > %s <<'END_OF_FILE'\n%s\nEND_OF_FILE\n", name, text)
	}
	return b.String()
}

type proofCase struct {
	shell  string // bash, zsh, and so on, or "linux" for bash 5.2, or "ash" for busybox
	files  map[string]string
	steps  []string
	never  string   // a secret that must not be in the log
	want   []string // what the log must have
	alerts int      // how many alerts are fine
}

func runProof(t *testing.T, cases map[string]proofCase) {
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			for _, step := range c.steps {
				if program, _, _ := strings.Cut(strings.TrimSpace(step), " "); strings.HasPrefix(program, "/") || program == "ssh-keygen" || program == "openssl" {
					needs(t, program)
				} else if strings.Contains(step, "| git ") {
					needs(t, "git")
				} else if program == "DOCKER" && os.Getenv("SLIPRAIL_TEST_CONTAINERS") == "" {
					t.Skip("needs SLIPRAIL_TEST_CONTAINERS=1")
				}
			}
			steps := slices.Clone(c.steps)
			for i := range steps {
				steps[i] = strings.Replace(steps[i], "DOCKER", "$BIN/docker -H unix://"+colimaSocket(), 1)
			}
			steps = findPrograms(t, steps)
			t.Parallel()
			files := map[string]string{}
			for file, text := range c.files {
				files[file] = strings.ReplaceAll(text, "PYTHON", "python3")
			}
			var r *realShell
			switch c.shell {
			case "linux":
				r = inContainer(t, linuxBash, asFiles(files), newBash)
			case "ash":
				r = inContainer(t, "alpine:3", asFiles(files), "sh -i")
			case "postgres":
				r = inContainer(t, "postgres:16-bookworm", `mkdir -p /tmp/db; chown postgres /tmp/db
su postgres -c "PATH=$PATH:/usr/lib/postgresql/16/bin; initdb -D /tmp/db -A trust; pg_ctl -w -D /tmp/db -o '-k /tmp -c listen_addresses=' -l /tmp/db.log start" > /dev/null 2>&1`, newBash)
			case "bash", "zsh":
				r = shellWithFiles(t, c.shell, files)
			case "tcsh":
				needs(t, "tcsh")
				r = startRealShell(t, "dash", "-c", `echo 'set prompt = "ready$ "' > .tcshrc; exec tcsh -i`)
			default:
				r = startRealShell(t, c.shell, "-i")
				for file, text := range files {
					if err := os.WriteFile(filepath.Join(r.dir, file), []byte(text), 0o600); err != nil {
						t.Fatal(err)
					}
				}
			}
			log := earlyShell(t, r, steps...)
			if c.never != "" && log.holds(c.never) {
				t.Errorf("LEAK: %q is in the log: %v, and in the events for the SIEM: %v", c.never, log.has(c.never), strings.Contains(log.siem, c.never))
			}
			missing := []string{}
			for _, want := range c.want {
				if !log.has(want) {
					missing = append(missing, want)
				}
			}
			if len(missing) > 0 && log.alerts() == 0 {
				t.Errorf("SILENT: not in the log, and no alert: %q", missing)
			} else if len(missing) > 0 {
				t.Errorf("LOST: not in the log, with %d alerts: %q", log.alerts(), missing)
			}
			if log.alerts() > c.alerts {
				t.Errorf("LOST: %d alerts, want at most %d", log.alerts(), c.alerts)
			}
			t.Logf("RESULT %s: %d alerts, missing %q", name, log.alerts(), missing)
		})
	}
}

const (
	proofIdle  = "WAIT 1700ms"
	proofNext  = "NEXT"       // until there is another prompt
	proofPause = "WAIT 500ms" // where nothing can be seen
)

// None of these passwords may get into the log.
func TestEarlyProofSecrets(t *testing.T) {
	const ask = "read -s -p 'Password: ' x; echo; "
	runProof(t, map[string]proofCase{
		// A script tries again. The first password has a typing mistake, so the second one is another line.
		"a1 mistyped, then right, new row after the question": {shell: "bash", never: "hunt", alerts: 9,
			files: map[string]string{"ask": "for i in 1 2; do printf 'Connecting... '; sleep 1.5; echo; " + ask + "echo denied $i; done; echo got ${#x}"},
			steps: []string{"echo hi\r", "PROMPT", "bash ask\r", "SEE Connecting", "hunter3\r", "SEE denied 1", "WAIT 200ms", "hunter2\r", "SEE got 7", "PROMPT", proofIdle}},
		"a2 mistyped, then right, answer on the same row": {shell: "bash", never: "hunt", alerts: 9,
			files: map[string]string{"ask": "for i in 1 2; do printf 'Connecting... '; sleep 1.5; echo; read -s -p 'Password: ' x; echo denied $i; done; echo got ${#x}"},
			steps: []string{"echo hi\r", "PROMPT", "bash ask\r", "SEE Connecting", "hunter3\r", "SEE denied 1", "WAIT 200ms", "hunter2\r", "SEE got 7", "PROMPT", proofIdle}},
		"a3 two steps, two passwords, answer on the same row": {shell: "bash", never: "hunt", alerts: 9,
			files: map[string]string{"ask": "for i in 1 2; do printf \"[$i/2] Unlocking \"; sleep 1.5; echo; read -s -p 'Passphrase: ' x; echo ok; done; echo got ${#x}"},
			steps: []string{"echo hi\r", "PROMPT", "bash ask\r", "SEE Unlocking", "hunter2\r", "SEE ok", "WAIT 200ms", "hunter9\r", "SEE got 7", "PROMPT", proofIdle}},
		// The host hangs after a label, so someone gives up in another way than with Ctrl-C.
		"a4 the window is closed after a label": {shell: "bash", never: "hunt", alerts: 9,
			files: map[string]string{"ask": "printf 'Connecting to vault: '; sleep 9; echo; " + ask},
			steps: []string{"echo hi\r", "PROMPT", "bash ask\r", "SEE Connecting", "hunter2\r", "WAIT 800ms"}},
		"a5 Ctrl-Z after a label": {shell: "bash", never: "hunt", alerts: 9,
			files: map[string]string{"ask": "printf 'Connecting to vault: '; sleep 9; echo; " + ask},
			steps: []string{"echo hi\r", "PROMPT", "bash ask\r", "SEE Connecting", "hunter2\r", "WAIT 300ms", "\x1a", "PROMPT", proofIdle, "echo end\r", "PROMPT"}},
		"a6 Ctrl-backslash after a label": {shell: "bash", never: "hunt", alerts: 9,
			files: map[string]string{"ask": "trap 'exit 3' QUIT; printf 'Connecting to vault: '; sleep 9; echo; " + ask}, // bash 5 goes on without the trap
			steps: []string{"echo hi\r", "PROMPT", "bash ask\r", "SEE Connecting", "hunter2\r", "WAIT 300ms", "\x1c", "PROMPT", proofIdle, "echo end\r", "PROMPT"}},
		"a7 control: Ctrl-C after a label": {shell: "bash", never: "hunt", alerts: 9,
			files: map[string]string{"ask": "printf 'Connecting to vault: '; sleep 9; echo; " + ask},
			steps: []string{"echo hi\r", "PROMPT", "bash ask\r", "SEE Connecting", "hunter2\r", "WAIT 300ms", "\x03", "PROMPT", proofIdle, "echo end\r", "PROMPT"}},
		// bash 5.2: the question is on the row above, and readline marks that it reads a line.
		"a8 bash 5.2, question above, typed early": {shell: "linux", never: "hunt", alerts: 9,
			files: map[string]string{"ask": "sleep 1.5; echo 'Enter the API token:'; read -e x; echo got ${#x}"},
			steps: []string{"echo hi\r", "PROMPT", "bash ask\r", "hunter2\r", "SEE got 7", "PROMPT", proofIdle}},
		"a9 bash 5.2, question above, typed at it": {shell: "linux", never: "hunt", alerts: 9,
			files: map[string]string{"ask": "echo 'Enter the API token:'; read -e x; echo got ${#x}"},
			steps: []string{"echo hi\r", "PROMPT", "bash ask\r", "SEE token:", "hunter2\r", "SEE got 7", "PROMPT", proofIdle}},
		"a10 python input, question above, typed at it": {shell: "linux", never: "hunt", alerts: 9,
			files: map[string]string{"ask": "import readline\nprint('Paste your API token below:')\nprint('got', len(input()))"},
			steps: []string{"echo hi\r", "PROMPT", "python3 ask\r", "SEE below:", proofPause, "hunter2\r", "SEE got 7", "PROMPT", proofIdle}},
		"a11 python input, question above, typed early": {shell: "linux", never: "hunt", alerts: 9,
			files: map[string]string{"ask": "import readline, time\ntime.sleep(1.5)\nprint('Paste your API token below:')\nprint('got', len(input()))"},
			steps: []string{"echo hi\r", "PROMPT", "python3 ask\r", "hunter2\r", "SEE got 7", "PROMPT", proofIdle}},
		"a12 bash 5.2, the usual question": {shell: "linux", never: "hunt", alerts: 9,
			files: map[string]string{"ask": "sleep 1.5; " + ask + "echo got ${#x}"},
			steps: []string{"echo hi\r", "PROMPT", "bash ask\r", "hunter2\r", "SEE got 7", "PROMPT", proofIdle}},
		"a13 python getpass in busybox": {shell: "ash", never: "hunt", alerts: 9,
			files: map[string]string{"ask": "sleep 1.5; read -s -p 'Password: ' x; echo; echo got ${#x}"},
			steps: []string{"echo hi\r", "PROMPT", "sh ask\r", "hunter2\r", "SEE got 7", "PROMPT", proofIdle}},
		// Someone has typed a command over two lines before, so "> " is a prompt that the session knows.
		"a14 a question at an arrow, typed early": {shell: "bash", never: "hunt", alerts: 9,
			files: map[string]string{"ask": "sleep 1.5; echo 'Paste the API token:'; read -e -p '> ' x; echo got ${#x}"},
			steps: []string{"echo hi\r", "PROMPT", "echo one \\\r", "WAIT 300ms", "two\r", "PROMPT", "bash ask\r", "hunter2\r", "SEE got 7", "PROMPT", proofIdle}},
	})
}

// Commands at unusual prompts, after output that looks like a question, and over several lines.
func TestEarlyProofCommands(t *testing.T) {
	// VMware ESXi has a prompt like this one, and so do many servers with bash 4.
	const brackets = "PS1='[root@esxi01:\\W] '\r"
	four := []string{"uptime\r", proofNext, "touch two\r", proofNext, "touch three\r", proofNext, "touch four\r", proofNext, "touch five\r", proofNext}
	want := []string{"uptime", "touch two", "touch three", "touch four", "touch five"}
	yaml := map[string]string{"app.yaml": "volumes:\n- name: tls\n  secret:\n    secretName: web\n"}
	steps := func(first []string, rest ...string) []string {
		return append(append([]string{brackets, proofNext}, first...), rest...)
	}
	sqlplus := `import sys
n = 1
while True:
    sys.stdout.write("SQL> " if n == 1 else "%3d  " % n); sys.stdout.flush()
    line = sys.stdin.readline()
    if not line or line.strip() == "exit": break
    if line.rstrip().endswith(";"):
        n = 1; print("\n3 rows deleted.\n")
    else: n += 1
`
	runProof(t, map[string]proofCase{
		"b1 control: a prompt in brackets":             {shell: "bash", steps: steps([]string{"ls /\r", proofNext}, append(four, proofIdle)...), want: append([]string{"ls /"}, want...), alerts: 1},
		"b2 the first command shows a line secret:":    {shell: "bash", files: yaml, steps: steps([]string{"cat app.yaml\r", proofNext}, append(four, proofIdle)...), want: append([]string{"cat app.yaml"}, want...), alerts: 1},
		"b3 Ctrl-C at the password of the first":       {shell: "bash", files: map[string]string{"ask": "read -s -p 'Password: ' x"}, steps: steps([]string{"bash ask\r", "SEE Password", "\x03", proofNext}, append(four, proofIdle)...), want: want, alerts: 1},
		"b4 the same as b2 in busybox":                 {shell: "ash", files: yaml, steps: steps([]string{"cat app.yaml\r", proofNext}, append(four, proofIdle)...), want: append([]string{"cat app.yaml"}, want...), alerts: 1},
		"b5 control: bash 5.2 marks that it reads":     {shell: "linux", files: yaml, steps: steps([]string{"cat app.yaml\r", proofNext}, append(four, proofIdle)...), want: append([]string{"cat app.yaml"}, want...), alerts: 0},
		"b6 a statement over three lines, as sqlplus":  {shell: "bash", files: map[string]string{"sqlplus": sqlplus}, steps: []string{"echo hi\r", "PROMPT", "python3 sqlplus\r", "SEE SQL>", "select 1 from dual;\r", proofNext, "delete from payroll\r", proofNext, "where id > 10\r", proofNext, "and region = 'NSW';\r", proofNext, "exit\r", "PROMPT", proofIdle}, want: []string{"delete from payroll", "where id > 10", "and region = 'NSW';"}, alerts: 0},
		"b8 busybox, typed ahead":                      {shell: "ash", steps: []string{"echo hi\r", "PROMPT", "sleep 2\r", "touch a1\r", "touch a2\r", "touch a3\r", "WAIT 2500ms", "PROMPT", proofIdle}, want: []string{"sleep 2", "touch a1", "touch a2", "touch a3"}, alerts: 0},
		"b9 bash 5.2, typed ahead":                     {shell: "linux", steps: []string{"echo hi\r", "PROMPT", "sleep 2\r", "touch a1\r", "touch a2\r", "touch a3\r", "WAIT 2500ms", "PROMPT", proofIdle}, want: []string{"sleep 2", "touch a1", "touch a2", "touch a3"}, alerts: 0},
		"b10 bash 5.2, empty prompt, typed ahead":      {shell: "linux", steps: []string{"PS1=\r", proofPause, "sleep 2\r", "touch a1\r", "touch a2\r", "touch a3\r", "WAIT 2500ms", proofIdle}, want: []string{"sleep 2", "touch a1", "touch a2", "touch a3"}, alerts: 0},
		"b11 tcsh, typed ahead":                        {shell: "tcsh", steps: []string{"echo hi\r", proofNext, "sleep 2\r", "touch a1\r", "touch a2\r", "WAIT 2500ms", proofNext, proofIdle}, want: []string{"sleep 2", "touch a1", "touch a2"}, alerts: 2},
		"b12 zsh, a prompt that gets short after use":  {shell: "zsh", files: map[string]string{"rc": "zle-line-finish() { local was=$PROMPT; PROMPT='❯ '; zle reset-prompt; PROMPT=$was }; zle -N zle-line-finish; PROMPT='sam@web ~/src ❯ '"}, steps: []string{"source rc\r", proofNext, "echo hi\r", proofNext, "sleep 2\r", "touch a1\r", "touch a2\r", "touch a3\r", "WAIT 2500ms", proofNext, proofIdle}, want: []string{"sleep 2", "touch a1", "touch a2", "touch a3"}, alerts: 0},
		"b13 zsh, the usual theme, into a repository":  {shell: "zsh", files: map[string]string{"rc": "setopt promptsubst; g() { [[ $PWD = */repo ]] && print -n 'git:(main) ✗ ' }; PROMPT='➜  %1~ $(g)'; mkdir -p repo"}, steps: []string{"source rc\r", proofNext, "echo hi\r", proofNext, "sleep 2\r", "cd repo\r", "touch a1\r", "touch a2\r", "WAIT 2500ms", proofNext, proofIdle, "touch a3\r", proofNext}, want: []string{"sleep 2", "cd repo", "touch a1", "touch a2", "touch a3"}, alerts: 0},
		"b14 output without a line break, typed ahead": {shell: "bash", steps: []string{"echo hi\r", "PROMPT", "sleep 1; printf done\r", "touch a1\r", "touch a2\r", "WAIT 1500ms", "PROMPT", proofIdle}, want: []string{"touch a1", "touch a2"}, alerts: 0},
	})
}

// Common programs that ask for something harmless first and for a secret afterwards.
func TestEarlyProofOrdinaryQuestions(t *testing.T) {
	runProof(t, map[string]proofCase{
		"c1 ssh-keygen with a name for the file": {shell: "bash", steps: []string{"echo hi\r", "PROMPT", "ssh-keygen -t ed25519\r", "SEE save the key", "./deploy_key\r", "SEE Enter passphrase", "\r", "SEE same passphrase", "\r", "PROMPT", proofIdle, "echo end\r", "PROMPT"}, want: []string{"./deploy_key", "echo end"}, alerts: 0},
		"c2 openssl req": {shell: "bash", steps: []string{"echo hi\r", "PROMPT", "openssl req -new -newkey rsa:2048 -nodes -keyout k.pem -out r.csr 2>&1\r", "SEE Country Name", "AU\r", "SEE State or", "NSW\r", "SEE Locality", "Sydney\r", "SEE Organization Name", "Acme\r",
			"SEE Organizational", "IT\r", "SEE Common Name", "web.example\r", "SEE Email", "it@web.example\r", "SEE challenge", "\r", proofPause, "\r", "PROMPT", proofIdle, "echo end\r", "PROMPT"}, want: []string{"NSW", "Sydney", "Acme", "web.example", "echo end"}, alerts: 0},
		"c3 the name for git over https": {shell: "bash", files: map[string]string{"git-push": "read -p \"Username for 'https://git.example.com': \" u; read -s -p \"Password for 'https://$u@git.example.com': \" x; echo; echo pushed"},
			steps: []string{"echo hi\r", "PROMPT", "bash git-push\r", "SEE Username", "sam\r", "SEE Password", "hunter2\r", "SEE pushed", "PROMPT", proofIdle, "echo end\r", "PROMPT"}, never: "hunt", want: []string{"echo end"}, alerts: 0},
		"c4 git credential, the real one": {shell: "bash", steps: []string{"echo hi\r", "PROMPT", "printf 'protocol=https\\nhost=git.example.com\\n\\n' | git -c credential.helper= credential fill > /dev/null; echo filled\r", "SEE Username", "sam\r", "SEE Password", "hunter2\r", "PROMPT", proofIdle, "echo end\r", "PROMPT"},
			never: "hunt", want: []string{"echo end"}, alerts: 0},
	})
}

// fakeRouter works like the terminal of a router: it shows keys only when it reads them, and its prompt has no space.
const fakeRouter = `import os, sys, termios, time, tty
old = termios.tcgetattr(0); tty.setraw(0)
mode = "#"
def out(text): os.write(1, text.encode())
while True:
    out("web-rt" + mode)
    line = ""
    while True:
        c = os.read(0, 1).decode()
        if c in "\r\n": break
        out(c); line += c
    out("\r\n")
    if line == "exit": break
    if line.startswith("ping"):
        for i in range(5): time.sleep(0.6); out("!")
        out("\r\nSuccess rate is 100 percent (5/5)\r\n")
    elif line.startswith("delete"): time.sleep(4)
    elif line == "conf t": mode = "(config)#"
    elif line.startswith("interface"): mode = "(config-if)#"
    elif line == "end": mode = "#"
termios.tcsetattr(0, termios.TCSANOW, old)
`

// Several lines pasted at once, into programs that do not mark pasted text, such as bash before 5.1.
func TestEarlyProofPastes(t *testing.T) {
	hi := []string{"echo hi\r", "PROMPT"}
	runProof(t, map[string]proofCase{
		"p1 a command over four lines": {shell: "bash", steps: append(slices.Clone(hi), "touch a1 \\\r  a2 \\\r  a3 \\\r  a4\r", proofNext, "PROMPT", proofIdle, "echo end\r", "PROMPT"), want: []string{"touch a1", "a2", "a3", "a4", "echo end"}},
		"p2 a heredoc":                 {shell: "bash", steps: append(slices.Clone(hi), "cat > f.yaml <<EOF\rkind: Pod\rname: web\rEOF\r", proofNext, "PROMPT", proofIdle, "echo end\r", "PROMPT"), want: []string{"cat > f.yaml", "kind: Pod", "name: web", "echo end"}},
		"p3 a loop":                    {shell: "bash", steps: append(slices.Clone(hi), "for i in 1 2; do\rtouch f$i\rdone\r", proofNext, "PROMPT", proofIdle, "echo end\r", "PROMPT"), want: []string{"for i in 1 2; do", "touch f$i", "done", "echo end"}},
		"p4 a prompt that changes, no space after it": {shell: "bash", steps: append(slices.Clone(hi), "PS1='web(config)#'\rtouch a1\rPS1='web(config-if)#'\rtouch a2\rtouch a3\r", proofNext, proofIdle, "touch a4\r", proofNext), want: []string{"touch a1", "touch a2", "touch a3", "touch a4"}},
		"p5 the configuration of a router (stand-in)": {shell: "bash", files: map[string]string{"router": fakeRouter}, steps: append(slices.Clone(hi), "python3 router\r", "SEE web-rt#", "show version\r", proofNext,
			"conf t\rinterface g0/1\rip address 10.0.0.1 255.255.255.0\rno shutdown\rend\r", proofNext, proofIdle, "show clock\r", proofNext, "exit\r", "PROMPT"), want: []string{"conf t", "interface g0/1", "ip address 10.0.0.1", "no shutdown", "show clock"}},
		"p6 sqlite3, a statement over three lines": {shell: "bash", steps: append(slices.Clone(hi), "/usr/bin/sqlite3 x.db\r", "SEE usage hints", proofNext, "create table payroll(\rid int,\rname text);\r", proofNext, proofIdle, ".quit\r", "PROMPT"), want: []string{"create table payroll(", "id int,", "name text);"}},
		"p7 busybox, a command over three lines":   {shell: "ash", steps: append(slices.Clone(hi), "touch a1 \\\r  a2 \\\r  a3\r", proofNext, "PROMPT", proofIdle, "echo end\r", "PROMPT"), want: []string{"touch a1", "a2", "a3", "echo end"}},
		"p8 control: four commands":                {shell: "bash", steps: append(slices.Clone(hi), "touch a1\rtouch a2\rtouch a3\rtouch a4\r", proofNext, "PROMPT", proofIdle), want: []string{"touch a1", "touch a2", "touch a3", "touch a4"}},
		"p9 bash 5.2, a command over three lines":  {shell: "linux", steps: append(slices.Clone(hi), "\x1b[200~touch a1 \\\r  a2 \\\r  a3\x1b[201~", "\r", proofNext, "PROMPT", proofIdle), want: []string{"touch a1", "a2", "a3"}},
	})
}

// Type-ahead that the program does not show until it reads it.
func TestEarlyProofNotShownYet(t *testing.T) {
	hi := []string{"echo hi\r", "PROMPT"}
	const busy = "Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, 5000)\r"
	runProof(t, map[string]proofCase{
		"n1 node, typed ahead": {shell: "bash", steps: append(slices.Clone(hi), "$BIN/node -i\r", "SEE more information", proofNext, "1+1\r", proofNext, busy, "require('fs').writeFileSync('made', '')\r", "WAIT 4s", proofNext, proofIdle, "2+2\r", proofNext, ".exit\r", "PROMPT"),
			want: []string{"writeFileSync"}},
		"n2 a router (stand-in), typed ahead": {shell: "bash", files: map[string]string{"router": fakeRouter}, steps: append(slices.Clone(hi), "python3 router\r", "SEE web-rt#", "show version\r", proofNext, "ping 10.0.0.9\r", "reload in 5\r", "WAIT 3s", proofNext, proofIdle, "show clock\r", proofNext, "exit\r", "PROMPT"),
			alerts: 1}, // the command writes to the same row, so this is left out with an alert
		"n8 a router (stand-in), typed ahead of a silent command": {shell: "bash", files: map[string]string{"router": fakeRouter}, steps: append(slices.Clone(hi), "python3 router\r", "SEE web-rt#", "show version\r", proofNext, "delete /recursive flash:old\r", proofPause, "reload in 5\r", "WAIT 3s", proofNext, proofIdle, "show clock\r", proofNext, "exit\r", "PROMPT"),
			want: []string{"reload in 5"}},
		"n9 bash, a script that turns off the echo": {shell: "bash", files: map[string]string{"quiet": "stty -echo; sleep 4; stty echo"}, steps: append(slices.Clone(hi), "bash quiet\r", "WAIT 800ms", "touch made\r", "WAIT 3s", proofIdle, "echo end\r", "PROMPT"), want: []string{"touch made"}},
		"n10 bash, Ctrl-Z and then bg":              {shell: "bash", steps: append(slices.Clone(hi), "sleep 3\r", proofPause, "\x1a", "PROMPT", proofNext, "bg\r", "PROMPT", proofIdle, "echo end\r", "PROMPT"), want: []string{"echo end"}},
		"n3 psql, typed ahead": {shell: "postgres", steps: append(slices.Clone(hi), "psql -U postgres -h /tmp\r", "WAIT 1s", "select 1;\r", proofNext, "select pg_sleep(2);\r", "create table made(a int);\r", "drop table made;\r", "WAIT 2s", proofIdle, "\\q\r", "PROMPT"),
			want: []string{"select pg_sleep(2);", "create table made(a int);", "drop table made;"}},
		"n4 a container that starts, typed ahead": {shell: "bash", steps: append(slices.Clone(hi), "DOCKER run --rm -it --pull never --network none alpine:3 sh\r", "touch a1\r", "touch a2\r", "SEE a2", "WAIT 3s", "ls /\r", proofNext, "exit\r", "PROMPT"), want: []string{"touch a1", "touch a2", "ls /"}},
		"n5 node, a function over four lines":     {shell: "bash", steps: append(slices.Clone(hi), "$BIN/node -i\r", "SEE more information", proofNext, "1+1\r", proofNext, "function f() {\r", proofNext, "return 41\r", proofNext, "}\r", proofNext, ".exit\r", "PROMPT"), want: []string{"function f() {", "return 41"}},
		"n6 tclsh, a procedure over three lines":  {shell: "bash", steps: append(slices.Clone(hi), "/usr/bin/tclsh\r", proofNext, "puts 1\r", proofNext, "proc f {} {\r", proofPause, "puts 41\r", proofPause, "}\r", proofNext, "exit\r", "PROMPT"), want: []string{"proc f {} {"}, alerts: 1},
		"n7 php, a function over three lines":     {shell: "bash", steps: append(slices.Clone(hi), "$BIN/php -a\r", "SEE php >", "echo 1;\r", proofNext, "function f() {\r", proofNext, "return 41;\r", proofNext, "}\r", proofNext, "exit\r", "PROMPT"), want: []string{"function f() {", "return 41;"}},
	})
}

// A rule matches a line that was typed early for another host. That raises an alert, and once the host has run it, the log
// must say what it was.
func TestEarlyProofLaterEntry(t *testing.T) {
	rc := map[string]string{"rc": "while [ ! -e go ]; do sleep 0.1; done; PS1='[root@web-02 ~]# '\n"}
	begin := []string{"echo hi\r", "PROMPT", "bash --noprofile --rcfile rc -i\r", "chmod 777 x; echo lo''aded\r", "WAIT 2800ms", "GO", "SEE loaded"}
	runProof(t, map[string]proofCase{
		"l1 control: another command follows": {shell: "bash", files: rc, steps: append(slices.Clone(begin), proofIdle, "echo end\r", proofNext), want: []string{"chmod 777 x"}, alerts: 1},
		"l2 the session ends after a while":   {shell: "bash", files: rc, steps: append(slices.Clone(begin), proofIdle, proofIdle), want: []string{"chmod 777 x"}, alerts: 1},
		// The first two lines prove what the prompt is, but the log has them by the time that the last one is shown.
		"l4 three commands and exit, typed ahead": {shell: "bash", files: rc, steps: []string{"echo hi\r", "PROMPT", "bash --noprofile --rcfile rc -i\r", "touch a1\r", "sleep 1\r", "exit\r", "GO", "WAIT 2500ms", "PROMPT", proofIdle}, want: []string{"touch a1", "sleep 1", "exit"}},
		"l5 one command and exit, typed ahead":    {shell: "bash", files: rc, steps: []string{"echo hi\r", "PROMPT", "bash --noprofile --rcfile rc -i\r", "touch a1\r", "exit\r", "GO", "WAIT 1500ms", "PROMPT", proofIdle}, want: []string{"touch a1", "exit"}},
		"l3 the session ends at once":             {shell: "bash", files: rc, steps: append(slices.Clone(begin), "WAIT 200ms"), want: []string{"chmod 777 x"}, alerts: 1},
	})
}

// Random sessions: ordinary commands, commands and passwords that are typed early, and answers. Each line that was typed must
// have an entry, no password may be in the log, and the first of each group of lines that are left out needs an alert.
func TestEarlyProofRandom(t *testing.T) {
	seeds, _ := strconv.Atoi(os.Getenv("SLIPRAIL_TEST_SEEDS"))
	for seed := range uint64(max(seeds, 2)) {
		shell := []string{"bash", "zsh", "linux", "ash"}[seed%4]
		t.Run(fmt.Sprintf("%s %d", shell, seed), func(t *testing.T) {
			t.Parallel()
			random := rand.New(rand.NewPCG(seed, 13))
			files := map[string]string{
				"ask":    "sleep 1; read -s -p 'Password: ' x; echo; echo ok",
				"label":  "printf 'Connecting to db... '; sleep 1; echo; read -s -p 'Password: ' x; echo; echo ok",
				"config": "user: sam\npassword: changeme\nvolumes:\n  secret:\n",
			}
			var r *realShell
			switch shell {
			case "linux":
				r = inContainer(t, linuxBash, asFiles(files), newBash)
			case "ash":
				r = inContainer(t, "alpine:3", asFiles(files), "sh -i")
			default:
				r = shellWithFiles(t, shell, files)
			}
			asker := map[bool]string{true: "sh", false: "bash"}[shell == "ash"]
			n, secrets := 0, 0
			line := func(text string) { r.typeKeys(text + "\r") }
			command := func() string { n++; return fmt.Sprintf("echo c%03d", n) }
			pause := func(ms int) { time.Sleep(time.Duration(ms/2+random.IntN(ms)) * time.Millisecond) }
			line(command())
			r.waitForPrompt()
			for range 9 {
				switch random.IntN(5) {
				case 0: // ordinary commands
					line(command())
				case 1: // typed ahead of a slow one
					line("sleep 1; " + command())
					for range 1 + random.IntN(4) {
						pause(120)
						line(command())
					}
				case 2: // a password typed early, and then a command
					line([]string{asker + " ask", asker + " label"}[random.IntN(2)])
					pause(300)
					secrets++
					line(fmt.Sprintf("hunter%d", secrets))
					if random.IntN(2) == 0 {
						pause(100)
						line(command())
					}
				case 3: // the output has something like a question
					line("sleep 1; cat config")
					pause(200)
					line(command())
				case 4: // a paste
					line(command() + "\r" + command() + "\r" + command())
				}
				pause(300)
				if random.IntN(3) > 0 {
					r.settle(1200 * time.Millisecond)
					r.waitForPrompt()
				}
			}
			r.settle(2500 * time.Millisecond)
			r.waitForPrompt()
			log := earlyShell(t, r)
			if log.holds("hunter") {
				t.Errorf("LEAK: a password is in the log")
			}
			r.mu.Lock()
			out := StripANSI(r.output.String())
			r.mu.Unlock()
			hidden := 0
			for i := 1; i <= n; i++ {
				name := fmt.Sprintf("c%03d", i)
				if ran := strings.Contains(out, "\n"+name+"\r") || strings.Contains(out, "\r"+name+"\r"); ran && !log.has("echo "+name) {
					hidden++
				}
			}
			before := false
			for _, row := range log.rows {
				// The answer to a question that was already there needs no alert.
				if left := row.Command == unclearInput; left && !before && !row.Flagged {
					t.Errorf("SILENT: line %d is left out without an alert", row.Seq)
				} else {
					before = left
				}
			}
			if hidden > 0 && log.alerts() == 0 {
				t.Errorf("SILENT: %d commands ran that are not in the log, without an alert", hidden)
			} else if hidden > 0 {
				t.Errorf("LOST: %d of %d commands are not in the log, with %d alerts", hidden, n, log.alerts())
			}
			t.Logf("RESULT %s %d: %d of %d commands hidden, %d passwords, %d alerts", shell, seed, hidden, n, secrets, log.alerts())
		})
	}
}
