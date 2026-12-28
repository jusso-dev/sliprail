package sshproxy

import (
	"bytes"
	"context"
	"database/sql"
	"errors"
	"fmt"
	"io"
	"math/rand/v2"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jusso-dev/sliprail/internal/audit"
	"github.com/jusso-dev/sliprail/internal/auth"
	"github.com/jusso-dev/sliprail/internal/pam"
	"github.com/jusso-dev/sliprail/internal/store"
)

// realShell is an interactive shell on a pseudo-terminal, with a command guard between it and the keys.
type realShell struct {
	*testing.T
	guard  *CommandGuard
	dir    string // where the shell starts
	local  bool   // it uses a terminal of this computer, and not one in a container
	pam    *pam.Service
	db     *sql.DB
	stdin  io.Writer
	mu     sync.Mutex
	output bytes.Buffer
	lag    atomic.Int64 // how late everything arrives, as over a long line
	held   time.Time    // until then nothing that the shell writes arrives, as on a busy host
	pieces *rand.Rand   // if set, it arrives in pieces, with pauses of random length
}

func startRealShell(t *testing.T, shell string, args ...string) *realShell {
	t.Helper()
	python, err := exec.LookPath("python3")
	if err != nil {
		t.Skip("needs python3 for a pseudo-terminal")
	}
	if other := os.Getenv("SLIPRAIL_TEST_BASH"); shell == "bash" && other != "" {
		shell = other // for example, a newer one than macOS has
	}
	if shell, err = exec.LookPath(shell); err != nil {
		t.Skip("the shell is not installed")
	}
	ctx := context.Background()
	dir, err := os.MkdirTemp("", "shell")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { // a program that is still closing can write one more file
		for range 40 {
			if os.RemoveAll(dir) == nil {
				return
			}
			time.Sleep(50 * time.Millisecond)
		}
	})
	st, err := store.Open(filepath.Join(dir, "shell.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	ledger := audit.NewLogger(st, nil)
	svc := pam.NewService(st, ledger, false, make([]byte, 32))
	if _, err := st.DB().Exec(`
		INSERT INTO users (id, email, display_name, role, auth_provider, created_at, updated_at) VALUES ('u', 'u@acme.au', 'U', 'admin', 'local', '', '');
		INSERT INTO targets (id, name, protocol, hostname, port, created_at, updated_at) VALUES ('t', 'syd-01', 'ssh', '10.0.0.1', 22, '', '');
		INSERT INTO access_requests (id, target_id, requester_id, requester_email, duration_minutes, reason, status, created_at) VALUES ('g', 't', 'u', 'u@acme.au', 15, 'Patch', 'approved', '');`); err != nil {
		t.Fatal(err)
	}
	if _, err := svc.CreateSession(ctx, pam.PAMSession{ID: "s", GrantID: "g", TargetID: "t", TargetName: "syd-01", Protocol: pam.ProtocolSSH, UserID: "u", UserEmail: "u@acme.au"}); err != nil {
		t.Fatal(err)
	}
	if _, err := svc.CreateCommandPolicy(ctx, &auth.User{ID: "u", Email: "u@acme.au", Role: auth.RoleAdmin}, "", pam.CreateCommandPolicyInput{
		Name: "no-payroll", Pattern: `pay\n?roll\.csv`, Action: "kill", Reason: "Payroll stays here",
	}); err != nil {
		t.Fatal(err)
	}
	rec, err := NewRecorder(dir, "s", "test", 80, 24)
	if err != nil {
		t.Fatal(err)
	}
	r := &realShell{T: t, dir: dir, local: filepath.Base(shell) != "docker", pam: svc, db: st.DB(), guard: NewCommandGuard(svc, ledger, rec, audit.Entry{ActorEmail: "u@acme.au", SessionID: "s", GrantID: "g", TargetID: "t"}, 1)}

	// Ctrl-C must work in the shell, even if the tests run in the background, where it is ignored.
	const spawn = `import fcntl,pty,signal,struct,sys,termios
signal.signal(signal.SIGINT,signal.SIG_DFL)
real=pty.fork
def fork():
    pid,fd=real()
    if pid: fcntl.ioctl(fd,termios.TIOCSWINSZ,struct.pack("HHHH",24,80,0,0))
    return pid,fd
pty.fork=fork
pty.spawn(sys.argv[1:])`
	cmd := exec.Command(python, append([]string{"-c", spawn, shell}, args...)...)
	cmd.Dir = dir
	cmd.Env = []string{"TERM=xterm-256color", "HOME=" + dir, "PATH=" + testPath(), "PS1=ready$ ", "PROMPT=ready$ ", "LC_ALL=en_US.UTF-8", "LESSHISTFILE=-", "HISTFILE=", "TMPDIR=" + os.TempDir()}
	stdin, _ := cmd.StdinPipe()
	direct, _ := cmd.StdoutPipe()
	stdout, late := io.Pipe()
	type part struct {
		at   time.Time
		data []byte
	}
	parts := make(chan part, 10000)
	go func() {
		defer close(parts)
		for {
			buf := make([]byte, 4096)
			n, err := direct.Read(buf)
			parts <- part{time.Now(), buf[:n]}
			if err != nil {
				return
			}
		}
	}()
	go func() {
		defer late.Close()
		for p := range parts {
			time.Sleep(time.Until(p.at.Add(time.Duration(r.lag.Load()))))
			_, _ = late.Write(p.data)
		}
	}()
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	r.stdin = stdin
	copied := make(chan struct{})
	go func() {
		defer close(copied)
		buf := make([]byte, 4096)
		for {
			n, err := stdout.Read(buf)
			r.mu.Lock()
			held, pieces := time.Until(r.held), r.pieces
			r.mu.Unlock()
			time.Sleep(held)
			for sent := 0; sent < n; {
				size := n - sent
				if pieces != nil {
					size = min(size, 1+pieces.IntN(20))
					if pieces.IntN(3) == 0 {
						time.Sleep(time.Duration(pieces.IntN(250)) * time.Millisecond)
					}
				}
				r.guard.ObserveOutput(buf[sent : sent+size])
				sent += size
			}
			r.mu.Lock()
			r.output.Write(buf[:n])
			r.mu.Unlock()
			if err != nil {
				return
			}
		}
	}()
	t.Cleanup(func() { _ = stdin.Close(); _ = cmd.Process.Kill(); <-copied; _ = cmd.Wait() })
	r.waitForPrompt()
	return r
}

// testPath is where the shells look for programs. On a Mac, python3 and git in /usr/bin only look for the real ones, which can
// take a minute while many of them start at once.
var testPath = sync.OnceValue(func() string {
	if dir, err := exec.Command("/usr/bin/xcode-select", "-p").Output(); err == nil {
		return strings.TrimSpace(string(dir)) + "/usr/bin:/usr/bin:/bin"
	}
	return "/usr/bin:/bin"
})

// patience is how long a test waits for a program. The Python of macOS looks for itself first, which can take more than ten
// seconds on a busy computer.
const patience = 90 * time.Second

// waitFor waits until the shell has printed something at least n times.
func (r *realShell) waitFor(want string, n int) {
	r.Helper()
	for deadline := time.Now().Add(patience); ; time.Sleep(5 * time.Millisecond) {
		r.mu.Lock()
		out := r.output.String()
		r.mu.Unlock()
		if strings.Count(StripANSI(out), want) >= n {
			return
		}
		if time.Now().After(deadline) {
			r.Fatalf("the shell never printed %q %d times:\n%q", want, n, out)
		}
	}
}

// waitForPrompt waits until the shell has finished and shows its prompt again.
func (r *realShell) parserQuiet() time.Duration {
	r.guard.parser.mu.Lock()
	defer r.guard.parser.mu.Unlock()
	return time.Since(r.guard.parser.lastOutput)
}

func (r *realShell) waitForPrompt() {
	r.Helper()
	r.waitForCursorAfter("ready$ ")
}

// waitForNextPrompt waits until a program has answered the last line and shows something to the left of the cursor.
func (r *realShell) waitForNextPrompt() {
	r.Helper()
	p := r.guard.parser
	for deadline := time.Now().Add(patience); ; time.Sleep(5 * time.Millisecond) {
		p.mu.Lock()
		before, quiet, answered := p.screen.cursor().before, time.Since(p.lastOutput), p.lastOutput.After(p.lastEnter)
		p.mu.Unlock()
		if answered && quiet > 300*time.Millisecond && strings.TrimSpace(before) != "" {
			return
		}
		if time.Now().After(deadline) {
			r.Fatal("no program showed another prompt")
		}
	}
}

// waitForCursorAfter waits until some text is directly to the left of the cursor.
func (r *realShell) waitForCursorAfter(want string) {
	r.Helper()
	p := r.guard.parser
	for deadline := time.Now().Add(patience); ; time.Sleep(5 * time.Millisecond) {
		p.mu.Lock()
		before, quiet := p.screen.cursor().before, time.Since(p.lastOutput)
		p.mu.Unlock()
		if strings.HasSuffix(before, want) && quiet > 60*time.Millisecond {
			return
		}
		if time.Now().After(deadline) {
			r.Fatalf("the cursor never came after %q, only %q", want, before)
		}
	}
}

// waitForScreen waits until a program shows some text. Another pane of tmux can write all the time, so it need not be quiet.
func (r *realShell) waitForScreen(want string) {
	r.Helper()
	p := r.guard.parser
	var since time.Time
	for deadline := time.Now().Add(patience); ; time.Sleep(5 * time.Millisecond) {
		var shown strings.Builder
		p.mu.Lock()
		for row := p.screen.origin(); row < len(p.screen.rows); row++ {
			shown.WriteString(p.screen.rowText(row, 0, len(p.screen.rows[row].cells)) + "\n")
		}
		quiet := time.Since(p.lastOutput)
		p.mu.Unlock()
		if !strings.Contains(shown.String(), want) {
			since = time.Time{}
		} else if since.IsZero() {
			since = time.Now()
		} else if quiet > 60*time.Millisecond || time.Since(since) > time.Second {
			return
		}
		if time.Now().After(deadline) {
			r.Fatalf("never saw %q on the screen:\n%s", want, shown.String())
		}
	}
}

func (r *realShell) typeKeys(keys string) *BlockedCommand {
	r.Helper()
	blocked, err := r.guard.Input([]byte(keys), func(b []byte) error { _, err := r.stdin.Write(b); return err })
	if err != nil {
		r.Fatal(err)
	}
	return blocked
}

func (r *realShell) logged() []string {
	r.Helper()
	for deadline := time.Now().Add(3 * promptQuiet); r.guard.waiting() > 0 && time.Now().Before(deadline); {
		time.Sleep(20 * time.Millisecond) // for the shell to show its prompt, and what was typed early
	}
	commands, err := r.pam.ListSessionCommands(context.Background(), "s")
	if err != nil {
		r.Fatal(err)
	}
	var texts []string
	for _, c := range commands {
		texts = append(texts, c.Command)
	}
	return texts
}

func eachShell(t *testing.T, run func(t *testing.T, start func() *realShell)) {
	for shell, args := range map[string][]string{"bash": {"--noprofile", "--norc", "-i"}, "zsh": {"-f", "-i"}} {
		t.Run(shell, func(t *testing.T) {
			t.Parallel()
			run(t, func() *realShell { return startRealShell(t, shell, args...) })
		})
	}
}

// Keys such as Up and Tab change the line in ways that only the shell knows. The log must show what really ran.
func TestRealShellCommandsAreReadFromTheScreen(t *testing.T) {
	eachShell(t, func(t *testing.T, start func() *realShell) {
		r := start()
		steps := []struct{ keys, want string }{
			{"echo first-one\r", "echo first-one"},
			{"echo second-one\r", "echo second-one"},
			{"\x1b[A\x1b[A\r", "echo first-one"},                       // Up, Up
			{"\x12second\r", "echo second-one"},                        // Ctrl-R
			{"echo wrong\x15echo right\r", "echo right"},               // Ctrl-U
			{"echo b\x01\x1b[C\x1b[C\x1b[C\x1b[C\x1b[Ca\r", "echo ab"}, // Ctrl-A, five times Right
			{"echo abd\x7fc\r", "echo abc"},                            // Backspace
			{"touch long-file-name\r", "touch long-file-name"},         //
			{"ls long-f\t\r", "ls long-file-name"},                     // Tab
			{"echo " + strings.Repeat("0123456789", 12) + "\x7fX\r", "echo " + strings.Repeat("0123456789", 11) + "012345678X"}, // wraps
			{"echo gone\x03echo kept\r", ""}, // Ctrl-C
		}
		for i, step := range steps {
			if blocked := r.typeKeys(step.keys); blocked != nil {
				t.Fatalf("%q was blocked: %v", step.keys, blocked)
			}
			r.waitForPrompt()
			got := r.logged()
			if step.want == "" {
				// The terminal can show the first letter before zsh does, and then the entry says that it differs from the keys.
				if len(got) == 0 || !strings.HasSuffix(strings.TrimSuffix(got[len(got)-1], mismatchedNote), "cho kept") {
					t.Errorf("%q: logged %q", step.keys, got)
				}
				continue
			}
			if len(got) != i+1 || got[i] != step.want {
				t.Errorf("%q: logged %q, want %q", step.keys, got[min(i, len(got)):], step.want)
			}
		}
	})
}

// Each of these ran a forbidden command without the rule or the log noticing at some point.
func TestRealShellTricksDoNotAvoidTheRules(t *testing.T) {
	const evil = "cat payroll.csv"
	const edited = "cat pa.csv\x02\x02\x02\x02yroll"
	padding := strings.Repeat("a", 2500)
	for name, trick := range map[string]struct {
		only        string // the shell that it works in, if not both
		setup, keys []string
	}{
		"password prompt":              {"", []string{"PS1='password:'; PROMPT='password:'\r"}, []string{evil + "\r"}},
		"password prompt without echo": {"", []string{"PS1='password:'; PROMPT='password:'; stty -echo\r"}, []string{evil + "\r"}},
		"very long start":              {"", nil, []string{strings.Repeat(" ", 4096) + evil + "\r"}},
		"very long command":            {"", nil, []string{"true " + strings.Repeat("a", 4096) + ";" + evil + "\r"}},
		"quoted control key":           {"", nil, []string{evil + " #\x16\x15\r"}},
		"Ctrl-O":                       {"", nil, []string{evil + "\x0f"}},
		"history":                      {"", nil, []string{"cat payroll.xsv", "\x15", "\x1b[A\x1b[A", "cat pay\x01\x05roll.cs", "v\r"}},
		"completion":                   {"", []string{"f=payroll; touch $f.csv; echo created\r"}, []string{"cat payr\t\r"}},
		"completion after a list":      {"bash", []string{"f=payroll; touch $f.csv pay.txt\r"}, []string{"cat pay\t\t", "r\t", "\r"}},
		"next line":                    {"", nil, []string{"cat pay\\\r", "roll.csv\r"}},
		"two lines in one burst":       {"", nil, []string{"echo hi\r" + edited + "\r"}},
		"typed while busy":             {"", nil, []string{"sleep 1\r", edited + "\r"}},
		"cut and pasted in one burst":  {"", nil, []string{evil + " #" + padding + "\x15\x19\x04\r"}},
		"simple terminal":              {"", []string{"export TERM=dumb\r"}, []string{edited + "\x05 #" + padding + "\r"}},
		"pretend full screen":          {"", []string{"printf '\\033[?1049h'\r"}, []string{edited + "\r"}},
		"Escape, then a":               {"zsh", nil, []string{evil + "\x1ba"}},
		"prompt text on a second row":  {"", nil, []string{"echo x\r", "true " + strings.Repeat("z", 67) + "ready$ ls; " + evil, "\x1b[D\x1b[C\x1bb\x1bb\x05\r"}},
		"row filled past four spaces":  {"", nil, []string{"true;    " + strings.Repeat("z", 40) + ";" + evil, "\x1bb\x05\r"}},
		"cut, Ctrl-C, and paste":       {"", nil, []string{evil + " #" + padding + "\x15\x03\x19\x04\r"}},
		"list names and go on":         {"", []string{"f=payroll; touch $f.csv pay.txt\r"}, []string{"cat pay", "\x04\x04", "roll.csv\r"}},
		"Escape-a and go on":           {"bash", nil, []string{"cat pay", "\x1ba", "roll.csv\r"}},
		"statement over two lines":     {"", nil, []string{"echo 'pay\r", "roll.csv'\r"}},
	} {
		t.Run(name, func(t *testing.T) {
			eachShell(t, func(t *testing.T, start func() *realShell) {
				if trick.only != "" && !strings.HasSuffix(t.Name(), "/"+trick.only) {
					return
				}
				r := start()
				for _, keys := range trick.setup {
					if blocked := r.typeKeys(keys); blocked != nil {
						t.Fatalf("the preparation was blocked: %v", blocked)
					}
					time.Sleep(300 * time.Millisecond)
				}
				if strings.Contains(strings.Join(trick.setup, ""), "touch") {
					r.waitForPrompt() // a completion that is typed too early is only reported
				}
				var blocked *BlockedCommand
				for _, keys := range trick.keys {
					if blocked = r.typeKeys(keys); blocked != nil {
						break
					}
				}
				if blocked == nil {
					r.mu.Lock()
					defer r.mu.Unlock()
					t.Fatalf("the command got through\nlogged %q\nscreen %q", r.logged(), r.output.String())
				}
			})
		})
	}
}

func TestRealPasswordsAreNotLogged(t *testing.T) {
	eachShell(t, func(t *testing.T, start func() *realShell) {
		r := start()
		r.typeKeys("stty -echo; printf 'Password: '; read answer; stty echo; echo; echo got ${#answer}\r")
		r.waitFor("Password: ", 2)
		r.typeKeys("hunter2-secret\r")
		r.waitFor("got 14", 1)
		r.typeKeys("stty -echo; printf 'Password: '; read answer; stty echo; echo; echo then ${#answer}\r")
		r.waitFor("Password: ", 4)
		r.typeKeys("hunter3\x7f3-sec")
		time.Sleep(50 * time.Millisecond)
		r.typeKeys("ret\r")
		r.waitFor("then 14", 1)
		logged := r.logged()
		if slices.ContainsFunc(logged, func(c string) bool { return strings.Contains(c, "hunter") }) {
			t.Fatalf("a password was logged: %q", logged)
		}
		if len(logged) != 4 || logged[1] != redactedInput || logged[3] != redactedInput {
			t.Fatalf("expected both answers to be hidden, got %q", logged)
		}
	})
}

func TestRealHiddenInputIsNotLoggedWhateverThePrompt(t *testing.T) {
	for _, prompt := range []string{"Vault> ", "Password for user postgres: ", "Say friend and enter", "", "* "} {
		t.Run(prompt, func(t *testing.T) {
			eachShell(t, func(t *testing.T, start func() *realShell) {
				r := start()
				r.typeKeys("stty -echo; echo ready-$((1+1)); printf '%s' '" + prompt + "'; read answer; stty echo; echo; echo got ${#answer}\r")
				r.waitFor("ready-2", 1)
				time.Sleep(100 * time.Millisecond)
				for _, keys := range []string{"hun", "ter", "3\x7f2", "\r"} {
					r.typeKeys(keys)
					time.Sleep(20 * time.Millisecond)
				}
				r.waitFor("got ", 2)
				if logged := r.logged(); len(logged) != 2 || !strings.HasPrefix(logged[1], "[REDACTED") {
					t.Fatalf("got %q", logged)
				}
			})
		})
	}
}

// dash has no line editor. It runs an unfinished line when its input ends, which takes Ctrl-D twice.
func TestRealDashRunsALineAtTheEndOfItsInput(t *testing.T) {
	r := startRealShell(t, "dash", "-i")
	if blocked := r.typeKeys("cat payroll.csv\x04"); blocked != nil {
		t.Fatal("one Ctrl-D does not run the line")
	}
	if blocked := r.typeKeys("\x04"); blocked == nil {
		t.Fatalf("the command got through, logged %q", r.logged())
	}
}

const randomEditingSeeds = 4

// Random editing is compared with what the shell really ran.
func TestRealShellRandomEditingIsLoggedCorrectly(t *testing.T) {
	for shell, args := range map[string][]string{"bash": {"--noprofile", "--norc", "-i"}, "zsh": {"-f", "-i"}} {
		for seed := range uint64(randomEditingSeeds) {
			t.Run(fmt.Sprintf("%s %d", shell, seed), func(t *testing.T) {
				t.Parallel()
				editAtRandom(startRealShell(t, shell, args...), seed)
			})
		}
	}
}

// The same on a host that often stops in the middle of drawing a line, as a busy one does.
func TestRealShellRandomEditingOnABusyHost(t *testing.T) {
	const pauses = `import fcntl,os,pty,random,struct,sys,termios,time
real=pty.fork
def fork():
    pid,fd=real()
    if pid: fcntl.ioctl(fd,termios.TIOCSWINSZ,struct.pack("HHHH",24,80,0,0))
    return pid,fd
pty.fork=fork
random.seed(int(sys.argv[1]))
def read(fd):
    if random.random()<0.04: time.sleep(0.06)
    return os.read(fd,3)
pty.spawn(sys.argv[2:],read)`
	needs(t, "python3")
	for shell, args := range map[string][]string{"bash": {"--noprofile", "--norc", "-i"}, "zsh": {"-f", "-i"}} {
		for seed := range uint64(randomEditingSeeds) {
			t.Run(fmt.Sprintf("%s %d", shell, seed), func(t *testing.T) {
				t.Parallel()
				needs(t, shell)
				editAtRandom(startRealShell(t, "python3", append([]string{"-c", pauses, fmt.Sprint(seed), shell}, args...)...), seed+100)
			})
		}
	}
}

// editAtRandom types lines with random editing keys, and compares what ran with what was logged.
func editAtRandom(t *realShell, seed uint64) {
	t.Helper()
	r := t
	keys := []string{"x", "y", "z", "7", " ", "-", ".", "\x7f", "\x7f", "\x01\x06\x06", "\x05", "\x02", "\x06", "\x0b", "\x19", "\x17", "\x04", "\x1b[C", "\x1b[D", "\x1b[H\x1b[C\x1b[C", "\x1b[F", "\x1b[3~"}
	r.typeKeys("p() { printf '<%s>\\n' \"$*\"; }; bind '\"\\C-d\":delete-char' 2>/dev/null; IGNOREEOF=99; setopt ignoreeof 2>/dev/null; HOME=\\~\r")
	r.waitForPrompt()
	random := rand.New(rand.NewPCG(seed, 1))
	unread, corrected := 0, 0
	defer func() { t.Logf("%d entries were corrected", corrected) }()
	for round := range 12 {
		line := "p x"
		for range 5 + random.IntN(25) {
			line += keys[random.IntN(len(keys))]
		}
		before := len(r.logged())
		r.mu.Lock()
		from := r.output.Len()
		r.mu.Unlock()
		if round%2 == 0 { // at the pace of a fast typist
			for _, key := range line {
				r.typeKeys(string(key))
				time.Sleep(2 * time.Millisecond)
			}
			r.typeKeys("\r")
		} else {
			r.typeKeys(line + "\r")
		}
		r.waitForPrompt()
		for r.parserQuiet() < 150*time.Millisecond { // or the output of this line can still come
			time.Sleep(5 * time.Millisecond)
		}
		r.waitForPrompt()
		r.mu.Lock()
		out := StripANSI(r.output.String()[from:])
		r.mu.Unlock()
		r.guard.Finish() // whatever would be logged with the next key
		logged := r.logged()[before:]
		if n := len(logged); n == 2 && strings.HasSuffix(logged[1], confirmedNote) {
			logged = []string{strings.TrimSuffix(logged[1], confirmedNote)} // it was read too early, and corrected
			corrected++
		}
		ran := ""
		if match := regexp.MustCompile(`(?m)^<(.*)>\r?$`).FindStringSubmatch(out); match != nil {
			ran = "p " + match[1]
		}
		if ran == "" { // not a call to p any more, so the shell says only that it does not know the command
			continue
		}
		if len(logged) == 1 && logged[0] == unreadInput {
			// On a busy machine the shell can stop in the middle of drawing. Saying so is right, but rare.
			if unread++; unread > 1 {
				t.Errorf("%q: a second line could not be read", line)
			}
			continue
		}
		if len(logged) != 1 || strings.Join(strings.Fields(logged[0]), " ") != strings.Join(strings.Fields(ran), " ") {
			t.Errorf("%q: ran %q, logged %q", line, ran, logged)
		}
	}
}

func TestRealShellPastingIsNotSlow(t *testing.T) {
	eachShell(t, func(t *testing.T, start func() *realShell) {
		r := start()
		r.typeKeys("cat > pasted\r")
		time.Sleep(300 * time.Millisecond) // what is typed before cat starts is not shown
		started := time.Now()
		r.typeKeys(strings.Repeat("\tif x {\r\t\treturn y\r\t}\r", 70) + "\x04")
		if took := time.Since(started); took > 12*time.Second { // about 25 ms a line with the race detector on a busy computer
			t.Errorf("210 indented lines took %v", took)
		}
		r.waitForPrompt()
		if logged := r.logged(); len(logged) != 211 || logged[1] != unclearInput || logged[210] != unclearInput {
			t.Errorf("logged %d lines, starting %q and ending %q", len(logged), logged[:min(4, len(logged))], logged[max(0, len(logged)-3):])
		}
	})
}

// tmux draws the whole screen itself, so nothing can be learned from the order in which text arrives.
func TestRealTmuxCommandsAreLogged(t *testing.T) {
	tmux, err := exec.LookPath("tmux")
	if err != nil {
		t.Skip("tmux is not installed")
	}
	eachShell(t, func(t *testing.T, start func() *realShell) {
		r := start()
		socket := filepath.Join(r.TempDir(), "s")
		if len(socket) > 100 {
			socket = filepath.Join("/tmp", fmt.Sprintf("slp-tmux-%d", rand.Int()))
		}
		t.Cleanup(func() { _ = exec.Command(tmux, "-S", socket, "kill-server").Run() })
		pane := inTmux
		if strings.HasSuffix(t.Name(), "/zsh") {
			pane = inTmuxZsh
		}
		if err := os.WriteFile(filepath.Join(r.dir, "pane"), []byte(r.tmuxPane(pane)), 0o600); err != nil {
			t.Fatal(err)
		}
		r.typeKeys(tmux + " -S " + socket + " -f /dev/null new-session 'sh ./pane'\r")
		r.waitForCursorAfter("ready$ ")
		for _, keys := range []string{"echo one\r", "echo two\r", "\x1b[A\x1b[A\r", "echo wrong\x15echo right\r", "stty -echo; printf 'Vault'; printf '> '; read a; stty echo\r", "hunter2\r", "echo done\r"} {
			for i, key := range strings.SplitAfter(strings.ReplaceAll(keys, "\x1b[A", "\x00"), "") {
				if i > 0 {
					time.Sleep(4 * time.Millisecond)
				}
				if blocked := r.typeKeys(strings.ReplaceAll(key, "\x00", "\x1b[A")); blocked != nil {
					t.Fatal(blocked)
				}
			}
			if strings.Contains(keys, "Vault") {
				r.waitForCursorAfter("Vault> ")
			} else {
				r.waitForCursorAfter("ready$ ")
			}
		}
		want := []string{"echo one", "echo two", "echo one", "echo right", "stty -echo; printf 'Vault'; printf '> '; read a; stty echo", hiddenInput, "echo done"}
		if got := r.logged()[1:]; !slices.Equal(got, want) {
			r.mu.Lock()
			defer r.mu.Unlock()
			t.Fatalf("logged %q\nwant   %q", got, want)
		}
	})
}

// What an editor shows, and what is typed into a file, are not commands.
func TestRealVimContentsAreNotLogged(t *testing.T) {
	vim, err := exec.LookPath("vim")
	if err != nil {
		t.Skip("vim is not installed")
	}
	eachShell(t, func(t *testing.T, start func() *realShell) {
		r := start()
		r.typeKeys("printf 'DB_HOST=localhost\\nDB_PASSWORD=hunter2-secret\\nAPI_KEY=hunter3\\n' | sed 's/hunter/sec''ret-/' > app.env\r")
		r.waitForPrompt()
		before := len(r.logged())
		r.typeKeys(vim + " -u NONE app.env\r")
		r.waitForScreen("DB_PASSWORD=secret-2") // which only the file says
		for _, keys := range []string{"/localhost\r", "x", "\x1b", "\x1b[B", "\x1b[C\x1b[C\r", "o", "NEW_TOKEN=secret-typed\r", "\x1b", ":wq\r"} {
			r.typeKeys(keys)
			time.Sleep(150 * time.Millisecond)
		}
		r.waitForPrompt()
		r.typeKeys("echo after-vim\r")
		r.waitForPrompt()
		got := r.logged()[before:]
		if want := []string{vim + " -u NONE app.env", ":wq", "echo after-vim"}; !slices.Equal(got, want) {
			t.Fatalf("logged %q, want %q", got, want)
		}
	})
}

func TestRealPagersDoNotSpoilTheNextCommand(t *testing.T) {
	needs(t, "less")
	eachShell(t, func(t *testing.T, start func() *realShell) {
		r := start()
		r.typeKeys("i=0; while [ $i -lt 300 ]; do echo secret-$i; i=$((i+1)); done > long\r")
		r.waitForPrompt()
		for _, pager := range []string{"less long\r", "less -X long\r"} {
			r.typeKeys(pager)
			r.waitForScreen("secret-20")
			for _, keys := range []string{"j", "\x1b[B", "\r", " ", "q"} {
				r.typeKeys(keys)
				time.Sleep(80 * time.Millisecond)
			}
			r.waitForPrompt()
			before := len(r.logged())
			r.typeKeys("echo after-less\r")
			r.waitForPrompt()
			if got := r.logged()[before:]; !slices.Equal(got, []string{"echo after-less"}) {
				t.Errorf("after %q: logged %q", pager, got)
			}
		}
		if slices.ContainsFunc(r.logged(), func(c string) bool { return strings.Contains(c, "secret-1") }) {
			t.Errorf("the pager's text was logged: %q", r.logged())
		}
	})
}

// A rule must not end a session over two harmless commands in a row.
func TestRealShellRulesDoNotJoinSeparateCommands(t *testing.T) {
	eachShell(t, func(t *testing.T, start func() *realShell) {
		r := start()
		if _, err := r.pam.CreateCommandPolicy(context.Background(), &auth.User{ID: "u", Email: "u@acme.au", Role: auth.RoleAdmin}, "", pam.CreateCommandPolicyInput{
			Name: "no-root", Pattern: `\brm\s+[^;|]*\s/(\s|$)`, Action: "kill", Reason: "Not the root folder",
		}); err != nil {
			t.Fatal(err)
		}
		for _, keys := range []string{"rm -f old.log\r", "ls /\r"} {
			if blocked := r.typeKeys(keys); blocked != nil {
				t.Fatalf("%q ended the session: %v", keys, blocked)
			}
			r.waitForPrompt()
		}
	})
}

const leakSeeds = 3

// Text that is only on the screen must never reach the log, whatever keys are pressed. This presses random ones.
func TestRealScreensDoNotLeakIntoTheLog(t *testing.T) {
	keys := []string{"h", "j", "k", "l", "i", "a", "o", "x", "0", "$", "w", "b", "/", ":", "n", "G", "g", " ", "\x1b", "\r", "\r", "\x1b[A", "\x1b[B", "\x1b[C", "\x1b[D",
		"\x7f", "\x01", "\x05", "\x04", "\x06", "\x02", "\x15", "\x17", "\x19", "\x0c", "\t", "\x12", "\x0f", "\x1ba", "\x1b[H", "\x1b[5~", "\x1b[6~"}
	for _, program := range []string{"vim -u NONE app.env", "less app.env", "less -X app.env", "cat app.env", "cat app.env app.env; printf 'name: '; read x"} {
		for seed := range uint64(leakSeeds) {
			t.Run(fmt.Sprintf("%s %d", program, seed), func(t *testing.T) {
				t.Parallel()
				if _, err := exec.LookPath(strings.Fields(program)[0]); err != nil {
					t.Skip("not installed")
				}
				shell, args := "bash", []string{"--noprofile", "--norc", "-i"}
				if seed%2 == 1 {
					shell, args = "zsh", []string{"-f", "-i"}
				}
				r := startRealShell(t, shell, args...)
				var file strings.Builder
				for i := range 40 {
					fmt.Fprintf(&file, "KEY_%d=LEAK-%d > LEAK\n", i, i)
				}
				if err := os.WriteFile(filepath.Join(r.dir, "app.env"), []byte(file.String()), 0o600); err != nil {
					t.Fatal(err)
				}
				r.typeKeys("IGNOREEOF=99\r")
				r.waitForPrompt()
				if seed%3 == 2 {
					r.play(inTmux)
				}
				r.typeKeys(program + "\r")
				r.waitForScreen("LEAK-1")
				random := rand.New(rand.NewPCG(seed, 7))
				var sent []string
				for range 120 {
					send := func(b []byte) error { _, err := r.stdin.Write(b); return err }
					key := keys[random.IntN(len(keys))]
					sent = append(sent, key)
					if _, err := r.guard.Input([]byte(key), send); errors.Is(err, ErrNotSent) {
						break // the shell has ended
					} else if err != nil {
						t.Fatal(err)
					}
					for _, line := range r.logged() {
						if strings.Contains(line, "LEAK") {
							r.mu.Lock()
							defer r.mu.Unlock()
							t.Fatalf("logged %q after %q\nthe screen got %q", line, sent, r.output.String()[max(0, r.output.Len()-900):])
						}
					}
					time.Sleep(time.Duration(random.IntN(60)) * time.Millisecond)
				}
			})
		}
	}
}

// If someone types ahead, only the shell will know what Tab does. The log must say so, and raise an alert.
func TestRealShellTypingAheadIsReported(t *testing.T) {
	eachShell(t, func(t *testing.T, start func() *realShell) {
		r := start()
		if err := os.WriteFile(filepath.Join(r.dir, "payroll.csv"), nil, 0o600); err != nil {
			t.Fatal(err)
		}
		r.typeKeys("sleep 3\r")
		time.Sleep(200 * time.Millisecond)
		r.typeKeys("cat payr\t\r")
		commands, err := r.pam.ListSessionCommands(context.Background(), "s")
		if err != nil {
			t.Fatal(err)
		}
		if last := commands[len(commands)-1]; len(commands) != 2 || last.Command != unreadInput || !last.Flagged {
			t.Fatalf("got %+v", last)
		}
	})
}

// Someone can start typing a password before the host stops showing the keys.
func TestRealHiddenEndOfAPasswordIsNotLogged(t *testing.T) {
	r := startRealShell(t, "bash", "--noprofile", "--norc", "-i")
	r.typeKeys("sleep 1; stty -echo; read x; stty echo\r")
	time.Sleep(300 * time.Millisecond)
	r.typeKeys("correct-horse") // the terminal still shows this
	time.Sleep(1200 * time.Millisecond)
	r.typeKeys("-battery\r") // but not this
	if last := r.logged()[1]; strings.Contains(last, "battery") {
		t.Errorf("logged %q", last)
	}
}

// Nothing that is typed into a file is a command, so there is no reason to wait for each line.
func TestRealPastingIntoVimIsNotSlow(t *testing.T) {
	r := startRealShell(t, "bash", "--noprofile", "--norc", "-i")
	if _, err := exec.LookPath("vim"); err != nil {
		t.Skip("vim is not installed")
	}
	r.typeKeys("vim -u NONE -c 'set nu' new.txt\r")
	r.waitForScreen("new.txt")
	r.typeKeys("i")
	started := time.Now()
	r.typeKeys(strings.Repeat("some: text\r", 40))
	if took := time.Since(started); took > 2*time.Second {
		t.Errorf("40 lines took %v", took)
	}
}

// needs skips a test on a computer that does not have a program.
func needs(t *testing.T, programs ...string) {
	t.Helper()
	for _, program := range programs {
		if _, err := exec.LookPath(program); err != nil {
			t.Skipf("%s is not installed", program)
		}
	}
}

var programStep = regexp.MustCompile(`\$BIN/[\w.-]+`)

// findPrograms replaces $BIN/<name> in the steps with where that program is on this computer, and skips the test if it is not here.
// The shells of the tests have only the paths of the system.
func findPrograms(t *testing.T, steps []string) []string {
	t.Helper()
	steps = slices.Clone(steps)
	for i, step := range steps {
		steps[i] = programStep.ReplaceAllStringFunc(step, func(name string) string {
			name = strings.TrimPrefix(name, "$BIN/")
			needs(t, name)
			path, _ := exec.LookPath(name)
			return path
		})
	}
	return steps
}

// waiting returns how many lines are not in the log yet, because it is not clear what they were for.
func (g *CommandGuard) waiting() int {
	g.mu.Lock()
	defer g.mu.Unlock()
	return len(g.queue)
}
