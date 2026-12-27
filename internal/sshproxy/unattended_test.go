package sshproxy_test

import (
	"io"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/jusso-dev/sliprail/internal/config"
	"github.com/jusso-dev/sliprail/internal/pam"
)

// A terminal left running "top" or "tail -f" is still unattended. ISM-0428 is about people, not output.
func TestServerOutputDoesNotKeepAnUnattendedTerminalAlive(t *testing.T) {
	host, port := startHost(t, func(ch ssh.Channel, req *ssh.Request) {
		_ = req.Reply(true, nil)
		for {
			if _, err := io.WriteString(ch, "tick\r\n"); err != nil {
				return
			}
			time.Sleep(20 * time.Millisecond)
		}
	})
	n := newNativeSSH(t, host, port, func(cfg *config.Config, _ *pam.TargetInput) { cfg.SSHIdleTimeout = 400 * time.Millisecond })
	shell, err := n.dial().NewSession()
	if err != nil {
		t.Fatalf("open session: %v", err)
	}
	_ = shell.RequestPty("xterm", 24, 80, nil)
	out, _ := shell.StdoutPipe()
	stdin, _ := shell.StdinPipe() // held open, as a real terminal would
	defer stdin.Close()
	if err := shell.Shell(); err != nil {
		t.Fatalf("start shell: %v", err)
	}
	ended := make(chan struct{})
	go func() { _, _ = io.Copy(io.Discard, out); close(ended) }()
	select {
	case <-ended:
	case <-time.After(5 * time.Second):
		t.Fatalf("a terminal nobody was using stayed open because the server kept printing")
	}
	if ses := n.sealedSession(); ses.Status != pam.SessionExpired || ses.TerminatedBy != "system:idle-timeout" {
		t.Fatalf("expected an idle timeout, got %+v", ses)
	}
}
