package sshproxy

import (
	"context"
	"errors"
	"fmt"
	"net"
	"slices"
	"strings"
	"sync"
	"time"

	"golang.org/x/crypto/ssh"
)

// Most servers have several host keys, and the client chooses which one the server shows. Ed25519 comes first, as in OpenSSH, so
// that a fingerprint is the one that people see elsewhere. Anything newer than these kinds comes last.
var hostKeyKinds = func() (kinds [][]string) {
	names := []string{"ssh-ed25519", "ecdsa-", "rsa-", "ssh-rsa", ""}
	kinds = make([][]string, len(names))
	for _, algorithm := range slices.Concat(ssh.SupportedAlgorithms().HostKeys, []string{ssh.KeyAlgoRSA}) {
		i := slices.IndexFunc(names, func(name string) bool { return strings.HasPrefix(algorithm, name) })
		if strings.Contains(algorithm, "-cert-") {
			i = len(names) - 1
		}
		kinds[i] = append(kinds[i], algorithm)
	}
	return slices.DeleteFunc(kinds, func(kind []string) bool { return len(kind) == 0 })
}()

// errHostKeyMismatch says that a server has none of the keys that were saved for it.
var errHostKeyMismatch = errors.New("SSH host key mismatch")

// signInLimit is how long a server can take to check a credential. Some wait for a name server or a directory.
const signInLimit = time.Minute

// kindOfSaved remembers what kind of key a fingerprint is of, which never changes. OpenSSH counts every connection that ends before
// a sign-in, and soon refuses an address that makes many.
var kindOfSaved sync.Map

// dialTarget connects to a target and signs in, but only if the server has the host key that was saved for it. That can be any of its
// keys. With another one than Ed25519, the server gets asked for each kind until it shows that key. It never sees a password or a
// signature before that. The first connection can be open already. shown is the fingerprint of the key that the server showed.
func dialTarget(ctx context.Context, conn net.Conn, addr string, cfg ssh.ClientConfig, saved string) (client *ssh.Client, shown string, err error) {
	saved = strings.TrimSpace(saved)
	var kindShown string
	try := func(conn net.Conn, algorithms []string) (*ssh.Client, string, error) {
		if conn == nil {
			d := net.Dialer{Timeout: cfg.Timeout}
			var err error
			if conn, err = d.DialContext(ctx, "tcp", addr); err != nil {
				return nil, "", err
			}
		}
		if cfg.Timeout > 0 {
			_ = conn.SetDeadline(time.Now().Add(cfg.Timeout))
		}
		stop := context.AfterFunc(ctx, func() { _ = conn.Close() })
		defer stop()
		var fingerprint string
		var accepted sync.Once // only the first time, because a long session exchanges keys again
		cfg := cfg
		cfg.HostKeyAlgorithms = algorithms
		cfg.HostKeyCallback = func(_ string, _ net.Addr, key ssh.PublicKey) error {
			fingerprint = ssh.FingerprintSHA256(key)
			if saved != "" && !hostKeyFingerprintMatches(saved, fingerprint) {
				kindShown = key.Type()
				return fmt.Errorf("%w: expected %s, got %s", errHostKeyMismatch, saved, fingerprint)
			}
			accepted.Do(func() {
				if cfg.Timeout > 0 {
					_ = conn.SetDeadline(time.Now().Add(max(cfg.Timeout, signInLimit)))
				}
			})
			return nil
		}
		c, channels, requests, err := ssh.NewClientConn(conn, addr, &cfg)
		if err != nil {
			_ = conn.Close()
			return nil, fingerprint, err
		}
		_ = conn.SetDeadline(time.Time{})
		return ssh.NewClient(c, channels, requests), fingerprint, nil
	}

	first := slices.Concat(hostKeyKinds...)
	if kind, ok := kindOfSaved.Load(saved); ok {
		first = slices.Concat(kind.([]string), first)
	}
	client, shown, err = try(conn, first)
	if !errors.Is(err, errHostKeyMismatch) {
		return client, shown, err
	}
	seen := kindShown
	for _, kind := range hostKeyKinds {
		if slices.Contains(kind, seen) || seen == ssh.KeyAlgoRSA && strings.HasPrefix(kind[0], "rsa-") {
			continue // it would show the same key again
		}
		other, fingerprint, otherErr := try(nil, kind)
		if fingerprint != "" && !errors.Is(otherErr, errHostKeyMismatch) {
			kindOfSaved.Store(saved, kind)
			return other, fingerprint, otherErr // this is the key, even if the server does not accept the credential
		}
		if ctx.Err() != nil {
			break
		}
	}
	return nil, shown, err
}
