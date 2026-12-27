package demossh_test

import (
	"crypto/rand"
	"net"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/jusso-dev/sliprail/internal/demossh"
)

func TestDemoSSHAuthModesAndGracefulCloseWithActiveSession(t *testing.T) {
	userSigner, _, userPub, err := demossh.GenerateEd25519KeyPair()
	if err != nil {
		t.Fatalf("generate user key: %v", err)
	}
	caSigner, _, caPub, err := demossh.GenerateEd25519KeyPair()
	if err != nil {
		t.Fatalf("generate ca key: %v", err)
	}
	ephemSigner, _, ephemPub, err := demossh.GenerateEd25519KeyPair()
	if err != nil {
		t.Fatalf("generate ephemeral key: %v", err)
	}

	srv, err := demossh.Start(demossh.Config{
		ListenAddr:       "127.0.0.1:0",
		Hostname:         "syd-demo-test-01",
		AllowedUser:      "opsadmin",
		AllowedPassword:  "DemoPass!2026",
		AuthorizedPubKey: userPub,
		TrustedUserCA:    caPub,
	})
	if err != nil {
		t.Fatalf("start demossh: %v", err)
	}

	// 1. Public-key auth succeeds and executes an interactive command.
	client1, err := ssh.Dial("tcp", srv.Addr(), &ssh.ClientConfig{
		User:            "opsadmin",
		Auth:            []ssh.AuthMethod{ssh.PublicKeys(userSigner)},
		HostKeyCallback: ssh.InsecureIgnoreHostKey(),
		Timeout:         3 * time.Second,
	})
	if err != nil {
		t.Fatalf("dial with pubkey: %v", err)
	}
	sess1, err := client1.NewSession()
	if err != nil {
		t.Fatalf("new session: %v", err)
	}
	if err := sess1.RequestPty("xterm", 24, 80, ssh.TerminalModes{}); err != nil {
		t.Fatalf("request pty: %v", err)
	}
	stdin, _ := sess1.StdinPipe()
	stdout, _ := sess1.StdoutPipe()
	if err := sess1.Shell(); err != nil {
		t.Fatalf("start shell: %v", err)
	}
	_, _ = stdin.Write([]byte("whoami\r\nexit\r\n"))
	buf := make([]byte, 2048)
	var out strings.Builder
	for {
		n, rErr := stdout.Read(buf)
		if n > 0 {
			out.Write(buf[:n])
		}
		if rErr != nil {
			break
		}
	}
	_ = sess1.Wait()
	_ = client1.Close()
	if !strings.Contains(out.String(), "opsadmin") {
		t.Fatalf("expected interactive shell output to contain opsadmin, got %q", out.String())
	}

	// 2. Ephemeral SSH User CA certificate auth succeeds for opsadmin and fails for wrong user.
	now := uint64(time.Now().UTC().Unix())
	cert := &ssh.Certificate{
		Key:             ephemPub,
		Serial:          42,
		CertType:        ssh.UserCert,
		KeyId:           "sliprail-test-cert",
		ValidPrincipals: []string{"opsadmin"},
		ValidAfter:      now - 30,
		ValidBefore:     now + 300,
	}
	if err := cert.SignCert(rand.Reader, caSigner); err != nil {
		t.Fatalf("sign user cert: %v", err)
	}
	certSigner, err := ssh.NewCertSigner(cert, ephemSigner)
	if err != nil {
		t.Fatalf("new cert signer: %v", err)
	}
	client2, err := ssh.Dial("tcp", srv.Addr(), &ssh.ClientConfig{
		User:            "opsadmin",
		Auth:            []ssh.AuthMethod{ssh.PublicKeys(certSigner)},
		HostKeyCallback: ssh.InsecureIgnoreHostKey(),
		Timeout:         3 * time.Second,
	})
	if err != nil {
		t.Fatalf("dial with SSH CA cert: %v", err)
	}
	_ = client2.Close()

	if badClient, err := ssh.Dial("tcp", srv.Addr(), &ssh.ClientConfig{
		User:            "root",
		Auth:            []ssh.AuthMethod{ssh.PublicKeys(certSigner)},
		HostKeyCallback: ssh.InsecureIgnoreHostKey(),
		Timeout:         3 * time.Second,
	}); err == nil {
		_ = badClient.Close()
		t.Fatalf("expected wrong principal 'root' rejected")
	}

	// 3. Password auth + half-open raw TCP probe must NOT deadlock srv.Close()!
	activeClient, err := ssh.Dial("tcp", srv.Addr(), &ssh.ClientConfig{
		User:            "opsadmin",
		Auth:            []ssh.AuthMethod{ssh.Password("DemoPass!2026")},
		HostKeyCallback: ssh.InsecureIgnoreHostKey(),
		Timeout:         3 * time.Second,
	})
	if err != nil {
		t.Fatalf("dial with password: %v", err)
	}
	defer activeClient.Close()
	rawProbe, err := net.DialTimeout("tcp", srv.Addr(), 2*time.Second)
	if err != nil {
		t.Fatalf("raw tcp probe: %v", err)
	}
	defer rawProbe.Close()

	closedCh := make(chan error, 1)
	go func() {
		closedCh <- srv.Close()
	}()
	select {
	case err := <-closedCh:
		if err != nil {
			t.Fatalf("srv.Close() returned error: %v", err)
		}
	case <-time.After(3 * time.Second):
		t.Fatalf("srv.Close() deadlocked while active SSH client and half-open TCP probe were open")
	}

	// Second Close() call must remain safe and idempotent.
	if err := srv.Close(); err != nil {
		t.Fatalf("second srv.Close() returned error: %v", err)
	}
}

func TestDemoSSHConnectionCapAndPendingShellShutdown(t *testing.T) {
	srv, err := demossh.Start(demossh.Config{
		ListenAddr:      "127.0.0.1:0",
		AllowedUser:     "opsadmin",
		AllowedPassword: "CapPassword!2026",
		MaxConnections:  1,
	})
	if err != nil {
		t.Fatalf("start demossh: %v", err)
	}

	// Occupy the single allowed connection slot with a client that opens a session channel
	// without starting a shell yet.
	c1, err := ssh.Dial("tcp", srv.Addr(), &ssh.ClientConfig{
		User:            "opsadmin",
		Auth:            []ssh.AuthMethod{ssh.Password("CapPassword!2026")},
		HostKeyCallback: ssh.InsecureIgnoreHostKey(),
		Timeout:         3 * time.Second,
	})
	if err != nil {
		t.Fatalf("dial first client: %v", err)
	}
	defer c1.Close()
	sess1, err := c1.NewSession()
	if err != nil {
		t.Fatalf("open session channel without shell: %v", err)
	}
	defer sess1.Close()

	// A second concurrent SSH connection must be rejected immediately once MaxConnections is reached.
	if c2, err := ssh.Dial("tcp", srv.Addr(), &ssh.ClientConfig{
		User:            "opsadmin",
		Auth:            []ssh.AuthMethod{ssh.Password("CapPassword!2026")},
		HostKeyCallback: ssh.InsecureIgnoreHostKey(),
		Timeout:         2 * time.Second,
	}); err == nil {
		_ = c2.Close()
		t.Fatalf("expected second connection to be rejected when MaxConnections=1")
	}

	// Closing the server must exit promptly (<1s) rather than waiting 5s for the idle session channel.
	start := time.Now()
	if err := srv.Close(); err != nil {
		t.Fatalf("close demossh: %v", err)
	}
	if elapsed := time.Since(start); elapsed > 1500*time.Millisecond {
		t.Fatalf("expected immediate shutdown with pending shell channel, took %v", elapsed)
	}
}

func TestDemoSSHPerConnectionChannelCapAndCRLFHandling(t *testing.T) {
	srv, err := demossh.Start(demossh.Config{
		ListenAddr:      "127.0.0.1:0",
		Hostname:        "syd-chan-cap-01",
		AllowedUser:     "opsadmin",
		AllowedPassword: "ChanCapPassword!2026",
	})
	if err != nil {
		t.Fatalf("start demossh: %v", err)
	}
	defer srv.Close()

	client, err := ssh.Dial("tcp", srv.Addr(), &ssh.ClientConfig{
		User:            "opsadmin",
		Auth:            []ssh.AuthMethod{ssh.Password("ChanCapPassword!2026")},
		HostKeyCallback: ssh.InsecureIgnoreHostKey(),
		Timeout:         3 * time.Second,
	})
	if err != nil {
		t.Fatalf("dial client: %v", err)
	}
	defer client.Close()

	// Open 8 simultaneous session channels (the cap).
	sessions := make([]*ssh.Session, 0, 8)
	for i := 0; i < 8; i++ {
		s, err := client.NewSession()
		if err != nil {
			t.Fatalf("expected session channel %d to succeed, got %v", i+1, err)
		}
		sessions = append(sessions, s)
	}
	// 9th concurrent channel on the same connection must be rejected with resource shortage.
	if extra, err := client.NewSession(); err == nil {
		_ = extra.Close()
		t.Fatalf("expected 9th concurrent session channel on single connection to be rejected")
	}

	// Clean up all 8 channels and verify CRLF sends a single prompt after one command.
	for _, s := range sessions {
		_ = s.Close()
	}
	// Give the server goroutines a brief moment to decrement openChannels.
	time.Sleep(50 * time.Millisecond)

	sess, err := client.NewSession()
	if err != nil {
		t.Fatalf("expected fresh session channel after closing prior 8, got %v", err)
	}
	stdin, _ := sess.StdinPipe()
	stdout, _ := sess.StdoutPipe()
	if err := sess.Shell(); err != nil {
		t.Fatalf("start shell: %v", err)
	}
	_, _ = stdin.Write([]byte("hostname\r\nexit\r\n"))
	buf := make([]byte, 2048)
	var out strings.Builder
	for {
		n, rErr := stdout.Read(buf)
		if n > 0 {
			out.Write(buf[:n])
		}
		if rErr != nil {
			break
		}
	}
	_ = sess.Wait()
	promptCount := strings.Count(out.String(), "opsadmin@syd-chan-cap-01:~$ ")
	if promptCount != 2 {
		t.Fatalf("expected exactly 2 prompts (banner + after hostname) for CRLF input, got %d in %q", promptCount, out.String())
	}
}
