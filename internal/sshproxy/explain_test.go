package sshproxy

import (
	"errors"
	"fmt"
	"net"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/jusso-dev/sliprail/internal/pam"
)

// People see these when a session does not start, so each has to say what is wrong, and not only that something is.
func TestFailuresAreExplained(t *testing.T) {
	target := pam.Target{Name: "syd-app-01", Hostname: "127.0.0.1", Port: 1}
	config := &ssh.ClientConfig{HostKeyCallback: ssh.InsecureIgnoreHostKey(), Timeout: 200 * time.Millisecond} // #nosec G106 -- nothing answers
	_, refused := ssh.Dial("tcp", "127.0.0.1:1", config)
	if refused == nil {
		t.Fatal("something listens on port 1")
	}
	certificates := target
	certificates.UseSSHCA = true
	denied := errors.New("ssh: handshake failed: ssh: unable to authenticate, attempted methods [none password], no supported methods remain")
	for name, c := range map[string]struct {
		err    error
		target pam.Target
		want   string
	}{
		"nothing listens":   {refused, target, "could not reach syd-app-01 at 127.0.0.1:1: nothing listens on that port"},
		"no such name":      {&net.OpError{Op: "dial", Err: &net.DNSError{Err: "no such host", Name: "x"}}, target, "no server has that name"},
		"no answer":         {&net.OpError{Op: "dial", Err: errors.New("i/o timeout")}, target, "it did not answer"},
		"wrong password":    {denied, target, "did not accept the stored credential"},
		"certificate":       {denied, certificates, "trusts Sliprail's certificate authority"},
		"another host key":  {fmt.Errorf("ssh: handshake failed: %w", errors.New("SSH host key mismatch: expected a, got b")), target, "not the one that was saved"},
		"something unknown": {errors.New("ssh: something new"), target, "ssh: something new"},
	} {
		if got := explainSSHError(c.err, c.target); !strings.Contains(got, c.want) {
			t.Errorf("%s: got %q, want %q", name, got, c.want)
		}
	}
}
