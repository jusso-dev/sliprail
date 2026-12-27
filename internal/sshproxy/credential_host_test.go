package sshproxy_test

import (
	"bytes"
	"context"
	"net"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/jusso-dev/sliprail/internal/demossh"
	"github.com/jusso-dev/sliprail/internal/pam"
)

// An administrator who points a target at a server of their own must not receive the stored password.
func TestAStoredPasswordIsNotSentToAnotherServer(t *testing.T) {
	passwords := make(chan string, 4)
	signer, _, _, err := demossh.GenerateEd25519KeyPair()
	if err != nil {
		t.Fatal(err)
	}
	cfg := &ssh.ServerConfig{PasswordCallback: func(_ ssh.ConnMetadata, pw []byte) (*ssh.Permissions, error) {
		passwords <- string(pw)
		return nil, nil
	}}
	cfg.AddHostKey(signer)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func() { _, _, _, _ = ssh.NewServerConn(conn, cfg) }()
		}
	}()
	addr := ln.Addr().(*net.TCPAddr)
	n := newNativeSSH(t, "127.0.0.1", addr.Port, nil)
	n.limitCredential("db-01.acme.au")

	shell, err := n.dial().NewSession()
	if err != nil {
		t.Fatal(err)
	}
	var said bytes.Buffer
	shell.Stderr = &said
	_ = shell.Shell()
	_ = shell.Wait()
	if !bytes.Contains(said.Bytes(), []byte("may not be used for this host")) {
		t.Errorf("the operator was not told why: %q", said.String())
	}
	select {
	case pw := <-passwords:
		t.Fatalf("the other server received %q", pw)
	case <-time.After(200 * time.Millisecond):
	}
	if len(n.events("credential.host_refused")) != 1 {
		t.Error("the refusal was not logged")
	}
	if active, _ := n.pam.ListSessions(context.Background(), nil, string(pam.SessionActive)); len(active) != 0 {
		t.Errorf("%d sessions are open", len(active))
	}
}
