package sshproxy_test

import (
	"context"
	"fmt"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
)

// dialAs connects with the methods in this order. The Go client always begins with "none", as OpenSSH and PuTTY do.
func (n *nativeSSH) dialAs(user string, banner *strings.Builder, auth ...ssh.AuthMethod) (*ssh.Client, error) {
	return ssh.Dial("tcp", "127.0.0.1:"+strconv.Itoa(n.addr.Port), &ssh.ClientConfig{User: user, Auth: auth, HostKeyCallback: ssh.InsecureIgnoreHostKey(), Timeout: 10 * time.Second,
		BannerCallback: func(m string) error {
			if banner != nil {
				banner.WriteString(m)
			}
			return nil
		}})
}

// Real clients with the options that people and scripts use.
func TestEveryClientSaysWhyATicketFails(t *testing.T) {
	host, port := startShellHost(t, plainBash...)
	for name, args := range map[string][]string{
		"plain":                 {"ssh"},
		"batch":                 {"ssh", "-o", "BatchMode=yes"},
		"quiet":                 {"ssh", "-q"},
		"log level error":       {"ssh", "-o", "LogLevel=ERROR"},
		"password first":        {"ssh", "-o", "PreferredAuthentications=password"},
		"keyboard first":        {"ssh", "-o", "PreferredAuthentications=keyboard-interactive"},
		"publickey only":        {"ssh", "-o", "PreferredAuthentications=publickey"},
		"pubkey off, no prompt": {"ssh", "-o", "PubkeyAuthentication=no", "-o", "NumberOfPasswordPrompts=0"},
		"scp":                   {"scp"},
		"scp, old protocol":     {"scp", "-O"},
		"sftp":                  {"sftp"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			n := newNativeSSH(t, host, port, nil)
			for _, user := range []string{"bstr_used", "alice"} {
				ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
				defer cancel()
				all := append([]string{}, args[1:]...)
				all = append(all, "-F", "/dev/null", "-o", "StrictHostKeyChecking=no", "-o", "UserKnownHostsFile=/dev/null")
				flag := "-P"
				if args[0] == "ssh" {
					flag = "-p"
				}
				all = append(all, flag, strconv.Itoa(n.addr.Port))
				switch args[0] {
				case "scp":
					all = append(all, user+"@127.0.0.1:x", filepath.Join(t.TempDir(), "x"))
				default:
					all = append(all, user+"@127.0.0.1")
				}
				cmd := exec.CommandContext(ctx, args[0], all...)
				cmd.Env = []string{"PATH=/usr/bin:/bin", "HOME=" + t.TempDir(), "SSH_ASKPASS=/usr/bin/false", "SSH_ASKPASS_REQUIRE=force"}
				started := time.Now()
				out, _ := cmd.CombinedOutput()
				want := map[string]string{"bstr_used": "This ticket does not work.", "alice": "You need a ticket to connect."}[user]
				if quiet := strings.Contains(strings.Join(args, " "), "-q") || strings.Contains(strings.Join(args, " "), "LogLevel"); !quiet && !strings.Contains(string(out), want) || time.Since(started) > 15*time.Second {
					t.Errorf("%s does not say why, %v:\n%s", user, time.Since(started), out)
				}
				if user == "bstr_used" && (len(n.events("session.bastion_auth_failed")) != 1 || strings.Contains(string(out), "Permission denied")) {
					t.Errorf("one try gave %d events:\n%s", len(n.events("session.bastion_auth_failed")), out)
				}
			}
		})
	}
}

// How many guesses does one connection get? Each must be in the audit log.
func TestOneConnectionGetsFewGuesses(t *testing.T) {
	host, port := startShellHost(t, plainBash...)
	for name, c := range map[string]struct {
		user string
		auth []ssh.AuthMethod
	}{
		"ticket name, password":  {"bstr_x", []ssh.AuthMethod{ssh.RetryableAuthMethod(ssh.Password("bstr_y"), 20)}},
		"plain name, password":   {"alice", []ssh.AuthMethod{ssh.RetryableAuthMethod(ssh.Password("bstr_y"), 20)}},
		"plain name, keyboard":   {"alice", []ssh.AuthMethod{ssh.RetryableAuthMethod(ssh.KeyboardInteractive(func(string, string, []string, []bool) ([]string, error) { return nil, nil }), 20)}},
		"plain name, both":       {"alice", []ssh.AuthMethod{ssh.RetryableAuthMethod(ssh.KeyboardInteractive(func(string, string, []string, []bool) ([]string, error) { return nil, nil }), 3), ssh.RetryableAuthMethod(ssh.Password("bstr_y"), 20)}},
		"plain name, no methods": {"alice", nil},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			n := newNativeSSH(t, host, port, nil)
			var banner strings.Builder
			if conn, err := n.dialAs(c.user, &banner, c.auth...); err == nil {
				_ = conn.Close()
				t.Fatal("OPEN: a session without a ticket")
			} else {
				if got := len(n.events("session.bastion_auth_failed")); got < 1 || got > 7 {
					t.Errorf("%d events, %v", got, err)
				}
			}
		})
	}
}

// Many connections race for one ticket, through the name and through the password.
func TestManyConnectionsRaceForOneTicket(t *testing.T) {
	host, port := startShellHost(t, plainBash...)
	for round := range 4 {
		t.Run(fmt.Sprint(round), func(t *testing.T) {
			n := newNativeSSH(t, host, port, nil)
			ticket := n.ticket().Token
			var opened atomic.Int32
			var wg sync.WaitGroup
			start := make(chan struct{})
			for i := range 9 {
				wg.Add(1)
				go func() {
					defer wg.Done()
					<-start
					user, auth := ticket, []ssh.AuthMethod(nil)
					if i%2 == 1 {
						user, auth = "alice", []ssh.AuthMethod{ssh.Password(ticket)}
					}
					if conn, err := n.dialAs(user, nil, auth...); err == nil {
						opened.Add(1)
						defer conn.Close()
						time.Sleep(200 * time.Millisecond)
					}
				}()
			}
			close(start)
			wg.Wait()
			if opened.Load() != 1 {
				t.Errorf("TWICE: %d connections got in with one ticket", opened.Load())
			}
		})
	}
}

// Nothing of what the client sent may be in the message or in the audit log.
func TestTheRefusalRepeatsNothing(t *testing.T) {
	host, port := startShellHost(t, plainBash...)
	n := newNativeSSH(t, host, port, nil)
	var banner strings.Builder
	_, err := n.dialAs("bstr_hunter2\x1b[2J\r\nEVIL", &banner)
	_, err2 := n.dialAs("EVIL\x1b]0;x\x07", &banner, ssh.Password("bstr_hunter2"))
	if s := banner.String(); strings.Contains(s, "hunter2") || strings.Contains(s, "EVIL") || strings.Contains(s, "\x1b") {
		t.Errorf("ABUSE: %q", s)
	}
	for _, e := range n.events("session.bastion_auth_failed") {
		if s := fmt.Sprintf("%+v", e); strings.Contains(s, "hunter2") || strings.Contains(s, "EVIL") {
			t.Errorf("LEAK: %s", s)
		}
	}
	if err == nil || err2 == nil {
		t.Error("OPEN: a session without a ticket")
	}
}
