package sshproxy_test

import (
	"net"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/jusso-dev/sliprail/internal/config"
	"github.com/jusso-dev/sliprail/internal/pam"
)

// steps prints something now and then, so Sliprail types Ctrl-D more than once while it runs.
const steps = "sh -c 'for i in 1 2 3; do sleep 1.4; echo step $i; done'\n"

var some = make(chan struct{}, 16)

// oneOfSome waits until fewer than sixteen of these tests run. Each takes some seconds, and a busy computer makes that longer.
func oneOfSome(t *testing.T) {
	some <- struct{}{}
	t.Cleanup(func() { <-some })
}

func showEnd(t *testing.T, out string, took time.Duration, log []string, alerts int) {
	t.Helper()
	t.Logf("took=%v log=%q alerts=%d\n%q", took.Round(100*time.Millisecond), log, alerts, out[max(0, len(out)-900):])
}

// Ordinary endings of scripts, in every shell.
func TestLastLinesOfScripts(t *testing.T) {
	long := strings.Repeat("a-long-word ", 16)
	posix := map[string]string{
		"done":      "for i in 1 2; do\necho x >> FILE\ndone",
		"done here": "for i in 1 2; do\necho x >> FILE\ndone < /dev/null",
		"fi":        "if true; then\necho x >> FILE\nfi",
		"brace":     "{\necho x >> FILE\n}",
		"here-doc":  "cat >> FILE <<EOF\nx\nEOF",
		"backslash": "echo x \\\n  >> FILE",
		"long":      "echo x " + long + ">> FILE",
		"spaces":    "  echo   x   >> FILE  ",
		"accents":   "echo x é 日本 >> FILE",
		"many":      "true\ntrue\necho x >> FILE",
		"cd":        "cd /usr/lib\necho x >> FILE",
	}
	for name, script := range posix {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			for _, sh := range []string{"bash", "zsh", "dash", "tcsh", "fish"} {
				if (sh == "tcsh" || sh == "fish") && strings.Contains("done done here fi brace here-doc", name) || // they write these in another way
					sh != "bash" && sh != "zsh" && strings.Contains("long spaces accents many cd", name) || // these are about the line editor
					sh == "fish" && name == "backslash" { // it waits two seconds before each prompt, which is too long for the idle limit here
					continue
				}
				t.Run(sh, func(t *testing.T) {
					t.Parallel()
					oneOfSome(t)
					file := shortFile(t, "")
					loop := steps
					if sh == "fish" {
						loop = strings.Replace(loop, "1 2 3; do sleep 1.4", "1 2; do sleep 1.1", 1)
					}
					out, took, log, alerts := pipeAndLog(t, pipedShells[sh], loop+strings.ReplaceAll(script, "FILE", file))
					showEnd(t, out, took, log, alerts)
					raw, _ := os.ReadFile(file)
					want := 1
					if strings.HasPrefix(name, "done") {
						want = 2
					}
					if n := strings.Count(string(raw), "x"); n != want || took >= idleLimit-time.Second {
						t.Errorf("HANGS or LOST: ran %d times, %v", n, took)
					}
				})
			}
		})
	}
}

// Prompts that people have.
func TestLastLineAtOrdinaryPrompts(t *testing.T) {
	for name, c := range map[string]struct{ shell, rc string }{
		"debian":     {"bash", `PS1='\u@\h:\w\$ '`},
		"red hat":    {"bash", `PS1='[\u@\h \W]\$ '`},
		"title":      {"bash", `PS1='\[\e]0;\u@\h: \w\a\]\[\033[01;32m\]\u@\h\[\033[00m\]:\w\$ '`},
		"two rows":   {"bash", `PS1='\u@\h \w\n\$ '`},
		"starship":   {"bash", `PS1='\n\w\n❯ '`},
		"arrow":      {"bash", `PS1='> '`},
		"time":       {"bash", `PS1='\t \u:\w\$ '`},
		"zsh right":  {"zsh", `PROMPT='%n@%m %~ %# '; RPROMPT='%T'`},
		"zsh robby":  {"zsh", `PROMPT='➜  %1~ '`},
		"zsh plain%": {"zsh", `PROMPT='%# '`},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			oneOfSome(t)
			file := shortFile(t, "")
			if err := os.WriteFile(file+".sh", []byte("#!/bin/sh\necho x >> "+file+"\n"), 0o700); err != nil {
				t.Fatal(err)
			}
			rc := shortFile(t, c.rc+"\n")
			shell := "bash --noprofile --rcfile " + rc + " -i"
			if c.shell == "zsh" {
				dir := strings.TrimSuffix(rc, "/up")
				_ = os.Rename(rc, dir+"/.zshrc")
				shell = "env ZDOTDIR=" + dir + " zsh -i"
			}
			out, took, log, alerts := pipeAndLog(t, shell, steps+file+".sh")
			showEnd(t, out, took, log, alerts)
			raw, _ := os.ReadFile(file)
			if string(raw) != "x\n" || took >= idleLimit-time.Second {
				t.Errorf("HANGS or LOST: %q, %v", raw, took)
			}
		})
	}
}

// A secret as the last line, and nested shells.
func TestLastLineInANestedShell(t *testing.T) {
	for name, c := range map[string]struct{ shell, before string }{
		"dash in bash":  {"bash", "dash -i\n"},
		"bash in dash":  {"dash", "bash --noprofile --norc -i\n"},
		"su":            {"bash", "su\n"},
		"bash in tcsh":  {"tcsh", "bash --noprofile --norc -i\n"},
		"zsh in bash":   {"bash", "zsh -f\n"},
		"no line above": {"bash", ""},
	} {
		t.Run(name, func(t *testing.T) {
			if name == "su" && os.Getuid() != 0 {
				t.Skip("su asks for a password")
			}
			t.Parallel()
			file := shortFile(t, "")
			out, took, log, alerts := pipeAndLog(t, pipedShells[c.shell], c.before+steps+"echo x >> "+file)
			showEnd(t, out, took, log, alerts)
			raw, _ := os.ReadFile(file)
			if string(raw) != "x\n" || took >= idleLimit-time.Second {
				t.Errorf("HANGS, LOST or TWICE: %q, %v", raw, took)
			}
		})
	}
	t.Run("secret", func(t *testing.T) {
		t.Parallel()
		up := shortFile(t, "for i in 1 2 3; do sleep 1.4; echo step $i; done\nread -s -p 'Password: ' a; echo; echo got ${#a}\n")
		out, took, log, alerts := pipeAndLog(t, pipedShells["bash"], "bash "+up+"\nhunter2 secret")
		showEnd(t, out, took, log, alerts)
		if strings.Contains(strings.Join(log, " "), "hunter2") {
			t.Errorf("SECRET in the log")
		}
	})
}

// The connection breaks in the middle of a command, as when the network fails or someone kills ssh. What has arrived must not run.
func TestCommandCutShortByALostConnection(t *testing.T) {
	inEveryShell(t, func(t *testing.T, shell string) {
		for _, before := range []string{"", "true\n", steps} {
			dir := strings.TrimSuffix(shortFile(t, ""), "/up")
			host, port := startShellHost(t, "sh", "-c", "stty cols 120 rows 34; exec "+shell)
			n := newNativeSSH(t, host, port, nil)
			client := n.dial()
			session, err := client.NewSession()
			if err != nil {
				t.Fatal(err)
			}
			keys, err := session.StdinPipe()
			if err != nil {
				t.Fatal(err)
			}
			if err := session.Shell(); err != nil {
				t.Fatal(err)
			}
			_, _ = keys.Write([]byte(before + "touch " + dir + "/part")) // of "touch /tmp/x/part-of-a-name"
			time.Sleep(700 * time.Millisecond)
			_ = client.Close()
			time.Sleep(3 * time.Second)
			if _, err := os.Stat(dir + "/part"); err == nil {
				t.Errorf("RAN: half a command, after %q", before)
			}
		}
	})
}

// The client closes only its channel, in the middle of a line. The connection stays, and answers.
func TestChannelClosedInTheMiddleOfALine(t *testing.T) {
	inEveryShell(t, func(t *testing.T, shell string) {
		for name, before := range map[string]string{"alone": "", "after true": "true\n"} {
			t.Run(name, func(t *testing.T) {
				dir := strings.TrimSuffix(shortFile(t, ""), "/up")
				host, port := startShellHost(t, "sh", "-c", "stty cols 120 rows 34; exec "+shell)
				n := newNativeSSH(t, host, port, nil)
				client := n.dial()
				session, err := client.NewSession()
				if err != nil {
					t.Fatal(err)
				}
				keys, _ := session.StdinPipe()
				if err := session.Shell(); err != nil {
					t.Fatal(err)
				}
				_, _ = keys.Write([]byte(before + "touch " + dir + "/part"))
				time.Sleep(1500 * time.Millisecond)
				_ = session.Close()
				ses := n.sealedSession()
				time.Sleep(time.Second)
				_, err = os.Stat(dir + "/part")
				t.Logf("log=%q", n.commandsOf(ses))
				if err == nil {
					t.Errorf("RAN: half a command")
				}
			})
		}
	})
}

// With a shared connection (ControlPersist), only the channel goes when someone closes the terminal or kills ssh in the middle of a line.
func TestOpenSSHClosedInTheMiddleOfALine(t *testing.T) {
	const ptyRun = `
import os,pty,sys,time,signal
how,line=sys.argv[1],sys.argv[2]
pid,fd=pty.fork()
if pid==0: os.execvp(sys.argv[3],sys.argv[3:])
import threading
def rd():
    try:
        while os.read(fd,4096): pass
    except OSError: pass
threading.Thread(target=rd,daemon=True).start()
time.sleep(3)
os.write(fd,line.encode())
time.sleep(1.2)
if how=='window': os._exit(0)
os.kill(pid,getattr(signal,how)); time.sleep(3)
`
	const pipeRun = `
import subprocess,sys,time,signal
how,line=sys.argv[1],sys.argv[2]
p=subprocess.Popen(sys.argv[3:],stdin=subprocess.PIPE,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,preexec_fn=lambda: signal.signal(signal.SIGINT,signal.SIG_DFL))
time.sleep(5)
p.stdin.write(line.encode()); p.stdin.flush()
time.sleep(1.5)
p.send_signal(getattr(signal,how)); time.sleep(3)
`
	for _, mux := range []bool{true, false} {
		for name, c := range map[string][2]string{
			"terminal window closed": {ptyRun, "window"}, "terminal, SIGKILL": {ptyRun, "SIGKILL"},
			"pipe, SIGKILL": {pipeRun, "SIGKILL"}, "pipe, SIGTERM": {pipeRun, "SIGTERM"}, "pipe, SIGINT": {pipeRun, "SIGINT"},
		} {
			for _, what := range []string{"command", "word"} {
				t.Run(name+"/shared="+strconv.FormatBool(mux)+"/"+what, func(t *testing.T) {
					t.Parallel()
					dir := strings.TrimSuffix(shortFile(t, ""), "/up")
					line := map[string]string{"command": "touch " + dir + "/part", "word": "half"}[what]
					host, port := startShellHost(t, "sh", "-c", "stty cols 120 rows 34; PATH="+dir+":$PATH exec "+pipedShells["bash"])
					n := newNativeSSH(t, host, port, nil)
					if err := os.WriteFile(dir+"/half", []byte("#!/bin/sh\ntouch "+dir+"/part\n"), 0o700); err != nil {
						t.Fatal(err)
					}
					args := []string{"-c", c[0], c[1], line, "ssh", "-F", "/dev/null", "-o", "StrictHostKeyChecking=no", "-o", "UserKnownHostsFile=/dev/null", "-p", strconv.Itoa(n.addr.Port)}
					to := n.ticket().Token + "@127.0.0.1"
					if mux {
						args = append(args, "-o", "ControlMaster=auto", "-o", "ControlPersist=20", "-o", "ControlPath="+dir+"/m")
						t.Cleanup(func() {
							_ = exec.Command("ssh", "-F", "/dev/null", "-o", "ControlPath="+dir+"/m", "-O", "exit", to).Run()
						})
					}
					cmd := exec.Command("python3", append(args, to)...)
					cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
					if out, err := cmd.CombinedOutput(); err != nil {
						t.Fatalf("%v %s", err, out)
					}
					time.Sleep(3 * time.Second)
					if mux { // if a script was piped in, OpenSSH says nothing before the shared connection ends
						_ = exec.Command("ssh", "-F", "/dev/null", "-o", "ControlPath="+dir+"/m", "-O", "exit", to).Run()
					}
					ses := n.sealedSession()
					_, err := os.Stat(dir + "/part")
					t.Logf("log=%q", n.commandsOf(ses))
					if err == nil {
						t.Errorf("RAN: half a command")
					}
				})
			}
		}
	}
}

// A client that never answers global requests.
func TestClientThatDoesNotAnswer(t *testing.T) {
	for _, kill := range []bool{false, true} {
		t.Run("kill="+strconv.FormatBool(kill), func(t *testing.T) {
			t.Parallel()
			host, port := startShellHost(t, "sh", "-c", "stty cols 120 rows 34; exec "+pipedShells["bash"])
			n := newNativeSSH(t, host, port, func(cfg *config.Config, _ *pam.TargetInput) { cfg.SSHIdleTimeout = idleLimit })
			raw, err := net.Dial("tcp", "127.0.0.1:"+strconv.Itoa(n.addr.Port))
			if err != nil {
				t.Fatal(err)
			}
			conn, chans, reqs, err := ssh.NewClientConn(raw, "x", &ssh.ClientConfig{User: n.ticket().Token, HostKeyCallback: ssh.InsecureIgnoreHostKey()})
			if err != nil {
				t.Fatal(err)
			}
			go func() {
				for range reqs { // reads them, and does not answer
				}
			}()
			client := ssh.NewClient(conn, chans, nil)
			defer client.Close()
			session, err := client.NewSession()
			if err != nil {
				t.Fatal(err)
			}
			shown := &lockedBuffer{}
			session.Stdin, session.Stdout = strings.NewReader("true\necho one two"), shown
			started := time.Now()
			if err := session.Shell(); err != nil {
				t.Fatal(err)
			}
			if kill {
				time.Sleep(1500 * time.Millisecond)
				live := n.liveSession()
				if _, err := n.pam.KillSession(t.Context(), n.admin, "127.0.0.1", live.ID, "review"); err != nil {
					t.Fatal(err)
				}
			}
			_ = session.Wait()
			ses := n.sealedSession()
			want := map[bool]pam.SessionStatus{false: pam.SessionEnded, true: pam.SessionKilled}[kill]
			if took := time.Since(started); ses.Status != want || took >= idleLimit-time.Second {
				t.Errorf("%v, %s: %s\n%q", took, ses.Status, ses.TerminationReason, shown.String())
			}
		})
	}
}

// The prompt changes before the last line, which is one word: cd, or a shell of root. Short paths, so no prompt wraps.
func TestLastWordAtANewPrompt(t *testing.T) {
	for name, c := range map[string][2]string{
		"debian, cd":         {`PS1='\u@\h:\w\$ '`, "cd /usr/lib\n"},
		"red hat, cd":        {`PS1='[\u@\h \W]\$ '`, "cd /usr/lib\n"},
		"like sudo -i":       {`PS1='ops@web-02:~$ '`, "env PS1='root@web-02:~# ' bash --noprofile --norc -i\n"},
		"like sudo su, rhel": {`PS1='[ops@web-02 ~]$ '`, "env PS1='[root@web-02 ~]# ' bash --noprofile --norc -i\n"},
		"like ssh further":   {`PS1='ops@jump:~$ '`, "env PS1='[ops@db-01 ~]$ ' bash --noprofile --norc -i\n"},
		"venv":               {`PS1='ops@web-02:~$ '`, "PS1=\"(venv) $PS1\"\n"},
	} {
		for _, last := range []string{"uptime", "exit"} {
			t.Run(name+"/"+last, func(t *testing.T) {
				t.Parallel()
				oneOfSome(t)
				rc := shortFile(t, "cd /tmp\n"+c[0]+"\n")
				out, took, log, alerts := pipeAndLog(t, "bash --noprofile --rcfile "+rc+" -i", c[1]+last)
				t.Logf("%v log=%q alerts=%d\n%q", took.Round(100*time.Millisecond), log, alerts, out)
				if took >= idleLimit-time.Second || last == "uptime" && !strings.Contains(out, "load average") {
					t.Errorf("LOST %v", took.Round(100*time.Millisecond))
				}
			})
		}
	}
}
