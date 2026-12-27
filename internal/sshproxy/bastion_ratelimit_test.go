package sshproxy_test

import (
	"context"
	"crypto/rand"
	"path/filepath"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/jusso-dev/sliprail/internal/audit"
	"github.com/jusso-dev/sliprail/internal/broker"
	"github.com/jusso-dev/sliprail/internal/config"
	"github.com/jusso-dev/sliprail/internal/pam"
	"github.com/jusso-dev/sliprail/internal/sshproxy"
	"github.com/jusso-dev/sliprail/internal/store"
	"github.com/jusso-dev/sliprail/internal/vault"
)

func TestNativeSSHBastionPerIPBruteForceRateLimiting(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	tmpDir := t.TempDir()
	st, err := store.Open(filepath.Join(tmpDir, "bastion-rl.db"))
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	defer st.Close()

	key := make([]byte, 32)
	_, _ = rand.Read(key)
	cfg := &config.Config{
		DBPath:        filepath.Join(tmpDir, "bastion-rl.db"),
		BaseURL:       "http://127.0.0.1:8080",
		RecordingsDir: filepath.Join(tmpDir, "recordings"),
		AuthMode:      config.AuthModeLocal,
		VaultKey:      key,
	}

	auditLog := audit.NewLogger(st, nil)
	c, _ := vault.NewCipher(key)
	credBroker := broker.NewBroker(st, c, auditLog)
	pamSvc := pam.NewService(st, auditLog, false, key)
	registry := sshproxy.NewSessionRegistry()
	gw := sshproxy.NewGateway(cfg, auditLog, credBroker, pamSvc, registry)
	gw.SetBastionRateLimit(3, time.Minute)

	ln, _, err := gw.StartBastionServer(ctx, "127.0.0.1:0")
	if err != nil {
		t.Fatalf("start bastion: %v", err)
	}
	defer ln.Close()

	bastionAddr := ln.Addr().String()
	// Exhaust the 3-failure per-IP sliding window using bogus bastion tickets.
	for i := 0; i < 3; i++ {
		if conn, dErr := ssh.Dial("tcp", bastionAddr, &ssh.ClientConfig{
			User:            "bstr_invalid_ticket_probe",
			HostKeyCallback: ssh.InsecureIgnoreHostKey(),
			Timeout:         2 * time.Second,
		}); dErr == nil {
			conn.Close()
			t.Fatalf("expected bogus bastion ticket attempt %d to fail", i+1)
		}
	}

	// 4th attempt must be rejected immediately before SSH handshake and audited as session.bastion_rate_limited.
	if conn, dErr := ssh.Dial("tcp", bastionAddr, &ssh.ClientConfig{
		User:            "bstr_fourth_attempt_blocked",
		HostKeyCallback: ssh.InsecureIgnoreHostKey(),
		Timeout:         2 * time.Second,
	}); dErr == nil {
		conn.Close()
		t.Fatalf("expected 4th bastion connection to be throttled by rate limiter")
	}

	deadline := time.Now().Add(3 * time.Second)
	for {
		rlEvents, qErr := auditLog.Query(ctx, audit.QueryFilter{Action: "session.bastion_rate_limited", Limit: 10}, false)
		if qErr == nil && len(rlEvents) >= 1 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("expected session.bastion_rate_limited audit event after exceeding failure threshold")
		}
		time.Sleep(40 * time.Millisecond)
	}

	authFailed, err := auditLog.Query(ctx, audit.QueryFilter{Action: "session.bastion_auth_failed", Limit: 20}, false)
	if err != nil || len(authFailed) < 3 {
		t.Fatalf("expected at least 3 session.bastion_auth_failed events before rate limiting, got %d (err=%v)", len(authFailed), err)
	}
}
