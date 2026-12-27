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
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
)

// severalKeys is a server with the host keys that Debian and Ubuntu create.
type severalKeys struct {
	addr         string
	fingerprints map[string]string
	mu           sync.Mutex
	signIns      int // how often someone sent a password
	connections  int
}

func startSeveralKeys(t *testing.T, kinds ...string) *severalKeys {
	t.Helper()
	s := &severalKeys{fingerprints: map[string]string{}}
	cfg := &ssh.ServerConfig{PasswordCallback: func(_ ssh.ConnMetadata, password []byte) (*ssh.Permissions, error) {
		s.mu.Lock()
		defer s.mu.Unlock()
		s.signIns++
		if string(password) != "right" {
			return nil, errors.New("no")
		}
		return nil, nil
	}}
	for _, kind := range kinds {
		var key any
		var err error
		switch kind {
		case "rsa":
			key, err = rsa.GenerateKey(rand.Reader, 2048)
		case "ecdsa":
			key, err = ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		case "ed25519":
			_, key, err = ed25519.GenerateKey(rand.Reader)
		}
		if err != nil {
			t.Fatal(err)
		}
		signer, err := ssh.NewSignerFromKey(key)
		if err != nil {
			t.Fatal(err)
		}
		cfg.AddHostKey(signer)
		s.fingerprints[kind] = ssh.FingerprintSHA256(signer.PublicKey())
	}
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = l.Close() })
	s.addr = l.Addr().String()
	go func() {
		for {
			conn, err := l.Accept()
			if err != nil {
				return
			}
			s.mu.Lock()
			s.connections++
			s.mu.Unlock()
			go func() {
				defer conn.Close()
				if c, channels, requests, err := ssh.NewServerConn(conn, cfg); err == nil {
					go ssh.DiscardRequests(requests)
					go func() {
						for ch := range channels {
							_ = ch.Reject(ssh.Prohibited, "no")
						}
					}()
					_ = c.Wait()
				}
			}()
		}
	}()
	return s
}

func TestAnyHostKeyOfAServerCanBeSaved(t *testing.T) {
	sign := func(password string) ssh.ClientConfig {
		return ssh.ClientConfig{User: "ops", Auth: []ssh.AuthMethod{ssh.Password(password)}, Timeout: 5 * time.Second}
	}
	for _, kind := range []string{"ed25519", "ecdsa", "rsa"} {
		s := startSeveralKeys(t, "rsa", "ecdsa", "ed25519")
		client, shown, err := dialTarget(context.Background(), nil, s.addr, sign("right"), s.fingerprints[kind])
		if err != nil || shown != s.fingerprints[kind] {
			t.Fatalf("%s: %s, %v", kind, shown, err)
		}
		_ = client.Close()
		if kind == "ed25519" && s.connections != 1 {
			t.Errorf("the usual key takes %d connections", s.connections)
		}
	}

	// The key is right and the password is not. That is one failed sign-in, and says so.
	for _, kind := range []string{"ed25519", "ecdsa"} {
		s := startSeveralKeys(t, "rsa", "ecdsa", "ed25519")
		_, shown, err := dialTarget(context.Background(), nil, s.addr, sign("wrong"), s.fingerprints[kind])
		if err == nil || errors.Is(err, errHostKeyMismatch) || shown != s.fingerprints[kind] || s.signIns != 1 {
			t.Errorf("%s, wrong password: %d sign-ins, %s, %v", kind, s.signIns, shown, err)
		}
	}

	// None of its keys is the saved one. It must not see the password.
	for _, kinds := range [][]string{{"rsa", "ecdsa", "ed25519"}, {"rsa"}, {"ed25519"}} {
		s := startSeveralKeys(t, kinds...)
		client, shown, err := dialTarget(context.Background(), nil, s.addr, sign("right"), "SHA256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA")
		if client != nil || !errors.Is(err, errHostKeyMismatch) || s.signIns != 0 || shown == "" {
			t.Errorf("%v: %d sign-ins, %s, %v", kinds, s.signIns, shown, err)
		}
	}
}

// What someone reads from the host is the key that OpenSSH shows too.
func TestProbeReadsTheEd25519Key(t *testing.T) {
	s := startSeveralKeys(t, "rsa", "ecdsa", "ed25519")
	host, port, _ := net.SplitHostPort(s.addr)
	n, _ := strconv.Atoi(port)
	res, err := ProbeHostKey(context.Background(), host, n)
	if err != nil || res.Fingerprint != s.fingerprints["ed25519"] || res.KeyType != ssh.KeyAlgoED25519 {
		t.Errorf("%+v %v", res, err)
	}
	old := startSeveralKeys(t, "rsa")
	host, port, _ = net.SplitHostPort(old.addr)
	n, _ = strconv.Atoi(port)
	if res, err := ProbeHostKey(context.Background(), host, n); err != nil || res.Fingerprint != old.fingerprints["rsa"] {
		t.Errorf("a server with only an RSA key: %+v %v", res, err)
	}
}

// A server that shows a wrong key and then stops answering must not hold anyone up for long.
func TestHostKeyOfAServerThatGoesSilent(t *testing.T) {
	s := startSeveralKeys(t, "ed25519")
	proxy, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer proxy.Close()
	go func() {
		for i := 0; ; i++ {
			conn, err := proxy.Accept()
			if err != nil {
				return
			}
			if i > 0 {
				continue // open, and silent
			}
			up, err := net.Dial("tcp", s.addr)
			if err != nil {
				return
			}
			go func() { _, _ = io.Copy(up, conn) }()
			go func() { _, _ = io.Copy(conn, up); _ = conn.Close() }()
		}
	}()
	ctx, cancel := context.WithTimeout(context.Background(), 700*time.Millisecond)
	defer cancel()
	started := time.Now()
	_, _, err = dialTarget(ctx, nil, proxy.Addr().String(), ssh.ClientConfig{User: "ops", Timeout: 300 * time.Millisecond}, "SHA256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA")
	if took := time.Since(started); !errors.Is(err, errHostKeyMismatch) || took > 3*time.Second {
		t.Errorf("%v after %v", err, took)
	}
}

// The commands of docs/deployment.md for a real OpenSSH server with several keys.
func TestHostKeysOfOpenSSH(t *testing.T) {
	needs(t, "ssh-keygen", "/usr/sbin/sshd")
	dir := t.TempDir()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	_, port, _ := net.SplitHostPort(l.Addr().String())
	_ = l.Close()
	args := []string{"-D", "-e", "-f", "/dev/null", "-o", "ListenAddress=127.0.0.1", "-p", port, "-o", "PidFile=none", "-o", "StrictModes=no"}
	want := map[string]string{}
	for _, kind := range []string{"rsa", "ecdsa", "ed25519"} {
		file := filepath.Join(dir, "ssh_host_"+kind+"_key")
		if out, err := exec.Command("ssh-keygen", "-q", "-t", kind, "-N", "", "-f", file).CombinedOutput(); err != nil {
			t.Fatalf("%v %s", err, out)
		}
		out, err := exec.Command("ssh-keygen", "-lf", file+".pub").Output()
		if err != nil {
			t.Fatal(err)
		}
		want[kind] = strings.Fields(string(out))[1]
		args = append(args, "-h", file)
	}
	sshd := exec.Command("/usr/sbin/sshd", args...)
	if err := sshd.Start(); err != nil {
		t.Skip(err)
	}
	t.Cleanup(func() { _ = sshd.Process.Kill(); _ = sshd.Wait() })
	n, _ := strconv.Atoi(port)
	var res HostKeyProbeResult
	for deadline := time.Now().Add(20 * time.Second); ; time.Sleep(50 * time.Millisecond) {
		if res, err = ProbeHostKey(context.Background(), "127.0.0.1", n); err == nil {
			break
		}
		if time.Now().After(deadline) {
			t.Skipf("sshd does not start here: %v", err)
		}
	}
	if res.Fingerprint != want["ed25519"] {
		t.Errorf("the console shows %s (%s), and the command in the guide shows %s", res.Fingerprint, res.KeyType, want["ed25519"])
	}
	for kind, fingerprint := range want {
		_, shown, err := dialTarget(context.Background(), nil, "127.0.0.1:"+port, ssh.ClientConfig{User: "nobody", Auth: []ssh.AuthMethod{ssh.Password("x")}, Timeout: 10 * time.Second}, fingerprint)
		if errors.Is(err, errHostKeyMismatch) || shown != fingerprint {
			t.Errorf("%s: %s, %v", kind, shown, err)
		}
	}
}
