package sshproxy_test

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
)

// connectAs runs the ssh of this computer with a user name. It answers each question for a password with "wrong", and counts them.
func (n *nativeSSH) connectAs(user string) (out string, asked int) {
	n.Helper()
	dir := n.TempDir()
	askpass := filepath.Join(dir, "askpass")
	if err := os.WriteFile(askpass, []byte("#!/bin/sh\necho x >> "+dir+"/asked\necho wrong\n"), 0o700); err != nil {
		n.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, "ssh", "-F", "/dev/null", "-o", "StrictHostKeyChecking=no", "-o", "UserKnownHostsFile=/dev/null", "-p", strconv.Itoa(n.addr.Port), user+"@127.0.0.1")
	cmd.Env = append(os.Environ(), "SSH_ASKPASS="+askpass, "SSH_ASKPASS_REQUIRE=force")
	cmd.Stdin = strings.NewReader("echo it-$((40+2))\nexit\n")
	raw, _ := cmd.CombinedOutput()
	answers, _ := os.ReadFile(filepath.Join(dir, "asked"))
	return string(raw), strings.Count(string(answers), "x")
}

// Someone runs the command from their history again. They read why it fails, and do not lock out everyone who has the same address.
func TestAUsedTicketSaysSo(t *testing.T) {
	host, port := startShellHost(t, plainBash...)
	n := newNativeSSH(t, host, port, nil)
	used := n.ticket().Token
	if out, _ := n.connectAs(used); !strings.Contains(out, "it-42") {
		t.Fatalf("the ticket did not work the first time:\n%s", out)
	}
	for i := range 5 {
		out, asked := n.connectAs(used)
		if !strings.Contains(out, "This ticket does not work. A ticket opens one session") || asked > 0 {
			t.Errorf("attempt %d, asked for a password %d times:\n%s", i, asked, out)
		}
	}
	if got := len(n.events("session.bastion_auth_failed")); got != 5 {
		t.Errorf("5 attempts gave %d events", got)
	}
	if out, _ := n.connectAs(n.ticket().Token); !strings.Contains(out, "it-42") {
		t.Errorf("a good ticket from the same address was refused:\n%s", out)
	}
}

func TestWithoutATicketTheClientSaysHowToGetOne(t *testing.T) {
	host, port := startShellHost(t, plainBash...)
	n := newNativeSSH(t, host, port, nil)
	if out, _ := n.connectAs("alice"); !strings.Contains(out, "You need a ticket to connect. Open Requests in Sliprail") {
		t.Errorf("got:\n%s", out)
	}
}

// Every guess still counts, also if one connection makes several.
func TestGuessesAreStillLimited(t *testing.T) {
	host, port := startShellHost(t, plainBash...)
	n := newNativeSSH(t, host, port, nil)
	try := func(user string, auth ...ssh.AuthMethod) error {
		conn, err := ssh.Dial("tcp", "127.0.0.1:"+strconv.Itoa(n.addr.Port), &ssh.ClientConfig{User: user, Auth: auth, HostKeyCallback: ssh.InsecureIgnoreHostKey(), Timeout: 5 * time.Second})
		if err == nil {
			_ = conn.Close()
		}
		return err
	}
	guesses := 0
	guess := ssh.RetryableAuthMethod(ssh.PasswordCallback(func() (string, error) { guesses++; return "bstr_guess", nil }), 4)
	for range 6 {
		if try("alice", guess) == nil {
			t.Fatal("a guess worked")
		}
	}
	if guesses > 10 {
		t.Errorf("%d guesses from one address were checked", guesses)
	}
	if try(n.ticket().Token) == nil {
		t.Error("the address is not locked out after so many guesses")
	}
	if len(n.events("session.bastion_rate_limited")) == 0 {
		t.Error("the audit log does not say so")
	}
}

// A program that cannot take a long user name can send the ticket as the password.
func TestATicketWorksAsThePassword(t *testing.T) {
	host, port := startShellHost(t, plainBash...)
	n := newNativeSSH(t, host, port, nil)
	conn, err := ssh.Dial("tcp", "127.0.0.1:"+strconv.Itoa(n.addr.Port), &ssh.ClientConfig{User: "alice", Auth: []ssh.AuthMethod{ssh.Password(n.ticket().Token)}, HostKeyCallback: ssh.InsecureIgnoreHostKey(), Timeout: 5 * time.Second})
	if err != nil {
		t.Fatal(err)
	}
	_ = conn.Close()
}
