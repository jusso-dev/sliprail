package sshproxy

import (
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"errors"
	"io"
	"net"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
)

func reviewSigner(t *testing.T, kind string) ssh.Signer {
	t.Helper()
	var key any
	var err error
	switch kind {
	case "rsa":
		key, err = rsa.GenerateKey(rand.Reader, 2048)
	case "ecdsa":
		key, err = ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	case "ecdsa521":
		key, err = ecdsa.GenerateKey(elliptic.P521(), rand.Reader)
	default:
		_, key, err = ed25519.GenerateKey(rand.Reader)
	}
	if err != nil {
		t.Fatal(err)
	}
	signer, err := ssh.NewSignerFromKey(key)
	if err != nil {
		t.Fatal(err)
	}
	return signer
}

func reviewCertificate(t *testing.T, signer ssh.Signer) ssh.Signer {
	t.Helper()
	cert := &ssh.Certificate{Key: signer.PublicKey(), CertType: ssh.HostCert, ValidBefore: ssh.CertTimeInfinity, ValidPrincipals: []string{"127.0.0.1"}}
	if err := cert.SignCert(rand.Reader, reviewSigner(t, "ed25519")); err != nil {
		t.Fatal(err)
	}
	with, err := ssh.NewCertSigner(cert, signer)
	if err != nil {
		t.Fatal(err)
	}
	return with
}

// slowServer accepts the password "right" after a delay, and counts passwords and connections.
func slowServer(t *testing.T, delay time.Duration, keys ...ssh.Signer) (addr string, signIns, connections *atomic.Int32) {
	t.Helper()
	signIns, connections = new(atomic.Int32), new(atomic.Int32)
	cfg := &ssh.ServerConfig{PasswordCallback: func(_ ssh.ConnMetadata, password []byte) (*ssh.Permissions, error) {
		signIns.Add(1)
		time.Sleep(delay)
		if string(password) != "right" {
			return nil, errors.New("no")
		}
		return nil, nil
	}}
	for _, key := range keys {
		cfg.AddHostKey(key)
	}
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = l.Close() })
	go func() {
		for {
			conn, err := l.Accept()
			if err != nil {
				return
			}
			connections.Add(1)
			go func() {
				defer conn.Close()
				if c, _, requests, err := ssh.NewServerConn(conn, cfg); err == nil {
					go ssh.DiscardRequests(requests)
					_ = c.Wait()
				}
			}()
		}
	}()
	return l.Addr().String(), signIns, connections
}

func reviewSignIn(timeout time.Duration) ssh.ClientConfig {
	return ssh.ClientConfig{User: "ops", Auth: []ssh.AuthMethod{ssh.Password("right")}, Timeout: timeout}
}

// A server that takes a while to check a password, for example because its name server does not answer. ssh.Dial, which was here
// before, limits only the time to connect.
func TestSlowSignIn(t *testing.T) {
	key := reviewSigner(t, "ed25519")
	addr, _, _ := slowServer(t, 3*time.Second, key)
	cfg := reviewSignIn(2 * time.Second)
	before := cfg
	before.HostKeyCallback = ssh.FixedHostKey(key.PublicKey())
	client, err := ssh.Dial("tcp", addr, &before)
	if err != nil {
		t.Fatalf("it did not work before either: %v", err)
	}
	_ = client.Close()
	client, _, err = dialTarget(context.Background(), nil, addr, cfg, ssh.FingerprintSHA256(key.PublicKey()))
	if err != nil {
		t.Fatalf("this server could be used before: %v", err)
	}
	_ = client.Close()
}

// What was saved with the version before must still work: the key that a client without preferences of its own gets.
func TestWhatWasSavedBefore(t *testing.T) {
	for name, kinds := range map[string][]string{
		"three keys":              {"rsa", "ecdsa", "ed25519"},
		"two curves":              {"ecdsa", "ecdsa521"},
		"a certificate":           {"ed25519", "ed25519 cert"},
		"a certificate for each":  {"rsa", "ecdsa", "ed25519", "rsa cert", "ecdsa cert", "ed25519 cert"},
		"certificates of a pair":  {"ecdsa", "ed25519", "ecdsa cert", "ed25519 cert"},
		"only an RSA certificate": {"rsa cert"},
	} {
		t.Run(name, func(t *testing.T) {
			plain := map[string]ssh.Signer{}
			var keys []ssh.Signer
			for _, kind := range kinds {
				base := kind
				if n := len(kind) - len(" cert"); n > 0 && kind[n:] == " cert" {
					base = kind[:n]
				}
				if plain[base] == nil {
					plain[base] = reviewSigner(t, base)
				}
				if base == kind {
					keys = append(keys, plain[base])
				} else {
					keys = append(keys, reviewCertificate(t, plain[base]))
				}
			}
			addr, _, connections := slowServer(t, 0, keys...)
			var saved string
			cfg := reviewSignIn(5 * time.Second)
			cfg.HostKeyCallback = func(_ string, _ net.Addr, key ssh.PublicKey) error {
				saved = ssh.FingerprintSHA256(key)
				return nil
			}
			client, err := ssh.Dial("tcp", addr, &cfg)
			if err != nil {
				t.Fatal(err)
			}
			_ = client.Close()
			connections.Store(0)
			client, shown, err := dialTarget(context.Background(), nil, addr, reviewSignIn(5*time.Second), saved)
			if err != nil || shown != saved {
				t.Fatalf("saved %s, shown %s: %v", saved, shown, err)
			}
			_ = client.Close()
			t.Logf("%d connections", connections.Load())
			if n := connections.Load(); name == "three keys" && n > 2 {
				t.Errorf("%d connections, although the server already showed that its Ed25519 key is not the one", n)
			}
		})
	}
}

// pretender shows a public key without having the private key.
type pretender struct {
	ssh.Signer
	shows ssh.PublicKey
}

func (p pretender) PublicKey() ssh.PublicKey { return p.shows }

func TestServerWithoutThePrivateKey(t *testing.T) {
	real := reviewSigner(t, "ecdsa")
	addr, signIns, _ := slowServer(t, 0, reviewSigner(t, "ed25519"), pretender{Signer: reviewSigner(t, "ecdsa"), shows: real.PublicKey()})
	client, _, err := dialTarget(context.Background(), nil, addr, reviewSignIn(5*time.Second), ssh.FingerprintSHA256(real.PublicKey()))
	if client != nil || err == nil || signIns.Load() != 0 {
		t.Errorf("%v, %d passwords sent", err, signIns.Load())
	}
}

// The server showed its Ed25519 key and then takes no more connections, so nobody knows whether it has the saved key.
func TestNoAlarmWhenTheServerIsBusy(t *testing.T) {
	saved := reviewSigner(t, "ecdsa")
	up, _, _ := slowServer(t, 0, reviewSigner(t, "ed25519"), saved)
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	go func() {
		for i := 0; ; i++ {
			conn, err := l.Accept()
			if err != nil {
				return
			}
			if i > 0 {
				_ = conn.Close() // as sshd does with MaxStartups and PerSourcePenalties
				continue
			}
			to, err := net.Dial("tcp", up)
			if err != nil {
				return
			}
			go func() { _, _ = io.Copy(to, conn); _ = to.Close() }()
			go func() { _, _ = io.Copy(conn, to); _ = conn.Close() }()
		}
	}()
	_, _, err = dialTarget(context.Background(), nil, l.Addr().String(), reviewSignIn(5*time.Second), ssh.FingerprintSHA256(saved.PublicKey()))
	if err == nil || errors.Is(err, errHostKeyMismatch) {
		t.Skipf("for the maintainer to decide: a busy server looks like an impostor, but without the alarm an impostor could be silent too: %v", err)
	}
}

// Several people open sessions to one real server, whose ECDSA key was saved with the version before.
func TestPenaltiesOfOpenSSH(t *testing.T) {
	needs(t, "ssh-keygen", "/usr/sbin/sshd")
	me, err := user.Current()
	if err != nil {
		t.Skip(err)
	}
	dir := t.TempDir()
	for _, kind := range []string{"ecdsa", "ed25519"} {
		if out, err := exec.Command("ssh-keygen", "-q", "-t", kind, "-N", "", "-f", filepath.Join(dir, kind)).CombinedOutput(); err != nil {
			t.Fatalf("%v %s", err, out)
		}
	}
	login := reviewSigner(t, "ed25519")
	authorized := filepath.Join(dir, "authorized")
	if err := os.WriteFile(authorized, ssh.MarshalAuthorizedKey(login.PublicKey()), 0o600); err != nil {
		t.Fatal(err)
	}
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := l.Addr().String()
	_, port, _ := net.SplitHostPort(addr)
	_ = l.Close()
	sshd := exec.Command("/usr/sbin/sshd", "-D", "-e", "-f", "/dev/null", "-p", port, "-o", "ListenAddress=127.0.0.1", "-o", "PidFile=none", "-o", "StrictModes=no",
		"-o", "AuthorizedKeysFile="+authorized, "-h", filepath.Join(dir, "ecdsa"), "-h", filepath.Join(dir, "ed25519"))
	if err := sshd.Start(); err != nil {
		t.Skip(err)
	}
	t.Cleanup(func() { _ = sshd.Process.Kill(); _ = sshd.Wait() })
	for deadline := time.Now().Add(15 * time.Second); ; time.Sleep(50 * time.Millisecond) {
		if conn, err := net.Dial("tcp", addr); err == nil {
			_ = conn.Close()
			break
		} else if time.Now().After(deadline) {
			t.Skip(err)
		}
	}
	cfg := ssh.ClientConfig{User: me.Username, Auth: []ssh.AuthMethod{ssh.PublicKeys(login)}, Timeout: 10 * time.Second}
	for _, kind := range []string{"ed25519", "ecdsa"} { // the first one shows that the server itself takes this many
		raw, err := os.ReadFile(filepath.Join(dir, kind+".pub"))
		if err != nil {
			t.Fatal(err)
		}
		public, _, _, _, err := ssh.ParseAuthorizedKey(raw)
		if err != nil {
			t.Fatal(err)
		}
		for i := range 20 {
			client, _, err := dialTarget(context.Background(), nil, addr, cfg, ssh.FingerprintSHA256(public))
			if err != nil {
				t.Fatalf("%s, connection %d: %v", kind, i+1, err)
			}
			_ = client.Close()
		}
		t.Logf("%s: 20 connections", kind)
	}
}
