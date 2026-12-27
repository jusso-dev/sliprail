package sshproxy_test

import (
	"context"
	"io"
	"os"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
	"golang.org/x/sys/unix"

	"github.com/jusso-dev/sliprail/internal/config"
	"github.com/jusso-dev/sliprail/internal/pam"
)

// echoHost is a host with a shell that prints back what it receives and counts it.
func echoHost(t *testing.T) (host string, port int, received *atomic.Int64) {
	t.Helper()
	received = &atomic.Int64{}
	host, port = startHost(t, func(ch ssh.Channel, req *ssh.Request) {
		_ = req.Reply(true, nil)
		buf := make([]byte, 4096)
		for {
			n, err := ch.Read(buf)
			received.Add(int64(n))
			if err != nil {
				_ = ch.Close()
				return
			}
			_, _ = ch.Write(buf[:n])
		}
	})
	return host, port, received
}

// An operator can connect, wait, and ask for the shell only once their access has been taken away.
func TestAParkedConnectionDoesNotOutliveItsGrant(t *testing.T) {
	for name, end := range map[string]func(*nativeSSH) error{
		"revoked": func(n *nativeSSH) error {
			_, _, err := n.pam.RevokeGrant(context.Background(), n.admin, "", n.grant.ID, "Change cancelled")
			return err
		},
		"frozen": func(n *nativeSSH) error {
			_, _, err := n.pam.EnableFreeze(context.Background(), n.admin, "", "Containing an incident", true, true)
			return err
		},
	} {
		t.Run(name, func(t *testing.T) {
			host, port, received := echoHost(t)
			n := newNativeSSH(t, host, port, nil)
			ch, reqs, err := n.dial().OpenChannel("session", nil)
			if err != nil {
				t.Fatal(err)
			}
			go ssh.DiscardRequests(reqs)
			time.Sleep(300 * time.Millisecond) // the grant has been checked by now
			if err := end(n); err != nil {
				t.Fatal(err)
			}
			_, _ = ch.SendRequest("shell", true, nil)
			_, _ = io.WriteString(ch, "id\n")
			if ses := n.sealedSession(); ses.Status != pam.SessionKilled || ses.TerminatedBy != "system:grant" {
				t.Fatalf("expected the session to end at once, got %+v", ses)
			}
			if received.Load() != 0 {
				t.Fatalf("%d bytes reached the host after access ended", received.Load())
			}
		})
	}
}

func TestExtraChannelsDoNotStopASessionFromBeingSealed(t *testing.T) {
	host, port, _ := echoHost(t)
	n := newNativeSSH(t, host, port, nil)
	client := n.dial()
	shell, err := client.NewSession()
	if err != nil {
		t.Fatal(err)
	}
	_, _ = shell.StdoutPipe() // never read
	stdin, _ := shell.StdinPipe()
	if err := shell.Shell(); err != nil {
		t.Fatal(err)
	}
	refused := make(chan error, 60)
	for i := range cap(refused) {
		kind := []string{"session", "direct-tcpip"}[i%2]
		go func() { _, _, err := client.OpenChannel(kind, nil); refused <- err }()
	}
	for range cap(refused) {
		select {
		case err := <-refused:
			if err == nil {
				t.Fatal("a second channel was opened on one ticket")
			}
		case <-time.After(5 * time.Second):
			t.Fatal("a request for another channel was never answered")
		}
	}
	_, _ = io.WriteString(stdin, "whoami\n")
	_ = client.Close()
	n.sealedSession()
	if logged := len(n.events("session.bastion_channel_refused")); logged == 0 || logged > 20 {
		t.Fatalf("expected the refusals to be logged without flooding the log, got %d", logged)
	}
}

// A full disk must not turn a recorded session into an unrecorded one.
func TestSessionEndsWhenTheRecordingCannotBeWritten(t *testing.T) {
	host, port, received := echoHost(t)
	n := newNativeSSH(t, host, port, nil)
	shell, err := n.dial().NewSession()
	if err != nil {
		t.Fatal(err)
	}
	stdin, _ := shell.StdinPipe()
	if err := shell.Shell(); err != nil {
		t.Fatal(err)
	}
	breakFile(t, n.liveSession().RecordingPath)
	_, _ = io.WriteString(stdin, "hello\n")
	if ses := n.sealedSession(); ses.Status != pam.SessionKilled || ses.TerminatedBy != "system:recorder" {
		t.Fatalf("the session went on without a recording (host received %d bytes): %+v", received.Load(), ses)
	}
}

// breakFile makes every further write to an open file fail, as a full disk would.
func breakFile(t *testing.T, path string) {
	t.Helper()
	null, err := os.Open(os.DevNull) // read only
	if err != nil {
		t.Fatal(err)
	}
	defer null.Close()
	for fd := 3; fd < 1024; fd++ {
		var st unix.Stat_t
		if unix.Fstat(fd, &st) == nil && sameInode(&st, path) {
			if err := unix.Dup2(int(null.Fd()), fd); err != nil {
				t.Fatal(err)
			}
			return
		}
	}
	t.Fatal("the recording is not open")
}

func sameInode(st *unix.Stat_t, path string) bool {
	var want unix.Stat_t
	return unix.Stat(path, &want) == nil && want.Ino == st.Ino && want.Dev == st.Dev
}

func TestExtendingAGrantDoesNotWaitForTheClient(t *testing.T) {
	host, port, printed, _ := stuckHost(t, true)
	n := newNativeSSH(t, host, port, func(_ *config.Config, in *pam.TargetInput) { in.MaxDurationMinutes = 60 })
	shell, err := n.dial().NewSession()
	if err != nil {
		t.Fatal(err)
	}
	_, _ = shell.StdoutPipe() // never read
	_, _ = shell.StdinPipe()
	if err := shell.Shell(); err != nil {
		t.Fatal(err)
	}
	waitUntilStill(t, printed)
	done := make(chan error, 1)
	go func() {
		_, _, err := n.pam.ExtendGrant(context.Background(), n.admin, "", n.grant.ID, 10, "Still working")
		done <- err
	}()
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("the approver is still waiting for an operator who is not reading")
	}
	if logged := n.events("access.extended"); len(logged) != 1 || !strings.Contains(logged[0].Reason, "Still working") {
		t.Fatalf("the extension was not logged: %+v", logged)
	}
}
