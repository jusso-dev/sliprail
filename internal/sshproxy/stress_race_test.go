package sshproxy_test

import (
	"context"
	"crypto/rand"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strconv"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/jusso-dev/sliprail/internal/api"
	"github.com/jusso-dev/sliprail/internal/audit"
	"github.com/jusso-dev/sliprail/internal/auth"
	"github.com/jusso-dev/sliprail/internal/broker"
	"github.com/jusso-dev/sliprail/internal/config"
	"github.com/jusso-dev/sliprail/internal/demossh"
	"github.com/jusso-dev/sliprail/internal/pam"
	"github.com/jusso-dev/sliprail/internal/sshproxy"
	"github.com/jusso-dev/sliprail/internal/store"
	"github.com/jusso-dev/sliprail/internal/vault"
)

func TestConcurrentBastionTicketRedemptionAllowsStrictlyOneWinner(t *testing.T) {
	ctx := context.Background()

	sshd, err := demossh.Start(demossh.Config{
		ListenAddr:      "127.0.0.1:0",
		Hostname:        "syd-race-bastion",
		AllowedUser:     "opsadmin",
		AllowedPassword: "race-bastion-password",
	})
	if err != nil {
		t.Fatalf("start demo sshd: %v", err)
	}
	defer sshd.Close()
	sshHost, sshPortStr, _ := net.SplitHostPort(sshd.Addr())
	sshPort, _ := strconv.Atoi(sshPortStr)

	tmpDir := t.TempDir()
	st, err := store.Open(filepath.Join(tmpDir, "bastion-race.db"))
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	defer st.Close()

	key := make([]byte, 32)
	_, _ = rand.Read(key)
	cfg := &config.Config{
		BaseURL:       "http://127.0.0.1",
		RecordingsDir: filepath.Join(tmpDir, "recordings"),
		AuthMode:      config.AuthModeLocal,
		DemoMode:      true,
		SessionTTL:    time.Hour,
		SSHListenAddr: "127.0.0.1:0",
		VaultKey:      key,
	}

	auditLog := audit.NewLogger(st, nil)
	authSvc := auth.NewService(st, cfg, auditLog)
	_ = authSvc.SeedDemoUsers(ctx)
	c, _ := vault.NewCipher(key)
	credBroker := broker.NewBroker(st, c, auditLog)
	pamSvc := pam.NewService(st, auditLog, false, key)
	registry := sshproxy.NewSessionRegistry()
	pamSvc.SetSessionTerminator(registry)
	gw := sshproxy.NewGateway(cfg, auditLog, credBroker, pamSvc, registry)

	bastionLn, _, err := gw.StartBastionServer(ctx, "127.0.0.1:0")
	if err != nil {
		t.Fatalf("start bastion: %v", err)
	}
	defer bastionLn.Close()

	srv := httptest.NewServer(api.NewServer(cfg, st, auditLog, authSvc, credBroker, pamSvc, gw.RegisterRoutes))
	defer srv.Close()

	admCk := demoSignIn(t, srv.URL, "carol.admin@acme.demo")
	opCk := demoSignIn(t, srv.URL, "alice.operator@acme.demo")
	appCk := demoSignIn(t, srv.URL, "bob.approver@acme.demo")

	var credResp struct {
		Credential broker.CredentialMetadata `json:"credential"`
	}
	httpJSON(t, http.MethodPost, srv.URL+"/api/v1/credentials", admCk, map[string]any{
		"name":     "race-ssh-cred",
		"provider": "local",
		"kind":     "ssh_password",
		"username": "opsadmin",
		"password": "race-bastion-password",
	}, http.StatusCreated, &credResp)

	var tgtResp struct {
		Target pam.Target `json:"target"`
	}
	httpJSON(t, http.MethodPost, srv.URL+"/api/v1/targets", admCk, map[string]any{
		"name":          "syd-race-target",
		"protocol":      "ssh",
		"hostname":      sshHost,
		"port":          sshPort,
		"credential_id": credResp.Credential.ID,
	}, http.StatusCreated, &tgtResp)

	var reqResp struct {
		Request pam.AccessRequest `json:"request"`
	}
	httpJSON(t, http.MethodPost, srv.URL+"/api/v1/requests", opCk, map[string]any{
		"target_id":        tgtResp.Target.ID,
		"duration_minutes": 15,
		"reason":           "Concurrent single-use bastion ticket replay stress test",
		"ticket_ref":       "CHG-2026-RACE",
	}, http.StatusCreated, &reqResp)
	httpJSON(t, http.MethodPost, srv.URL+"/api/v1/requests/"+reqResp.Request.ID+"/approve", appCk, map[string]string{"note": "Approved"}, http.StatusOK, nil)

	var tickResp struct {
		Ticket sshproxy.BastionTicket `json:"ticket"`
	}
	httpJSON(t, http.MethodPost, srv.URL+"/api/v1/requests/"+reqResp.Request.ID+"/ssh-bastion-ticket", opCk, nil, http.StatusCreated, &tickResp)

	// Launch 10 simultaneous SSH dials racing to redeem the exact same single-use ticket!
	const racers = 10
	start := make(chan struct{})
	var winners, losers atomic.Int32
	var wg sync.WaitGroup
	for i := 0; i < racers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			client, dialErr := ssh.Dial("tcp", bastionLn.Addr().String(), &ssh.ClientConfig{
				User:            tickResp.Ticket.Token,
				HostKeyCallback: ssh.InsecureIgnoreHostKey(),
				Timeout:         5 * time.Second,
			})
			if dialErr != nil {
				losers.Add(1)
				return
			}
			winners.Add(1)
			_ = client.Close()
		}()
	}
	close(start)
	wg.Wait()

	if winners.Load() != 1 || losers.Load() != racers-1 {
		t.Fatalf("single-use bastion ticket race violated: winners=%d losers=%d (want 1 and %d)", winners.Load(), losers.Load(), racers-1)
	}
}

func TestConcurrentExclusiveSlotAndConcurrencyCapEnforcement(t *testing.T) {
	reg := sshproxy.NewSessionRegistry()

	// 1. Exclusive target lock under 20 simultaneous racers: strictly 1 acquires, 19 conflict.
	const racers = 20
	start := make(chan struct{})
	var acquired, conflicted atomic.Int32
	var winnerID sync.Map
	var wg sync.WaitGroup
	for i := 0; i < racers; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			sid := fmt.Sprintf("ses-excl-%d", idx)
			<-start
			conflict, ok := reg.TryAcquireSessionSlot(sshproxy.LiveSessionMeta{
				SessionID: sid,
				TargetID:  "target-tier0-exclusive",
				UserEmail: fmt.Sprintf("op%d@acme.demo", idx),
			}, true, 0, 0)
			if ok {
				acquired.Add(1)
				winnerID.Store("id", sid)
			} else {
				if conflict == nil || conflict.Kind != sshproxy.SlotConflictExclusiveTarget {
					t.Errorf("expected SlotConflictExclusiveTarget, got %+v", conflict)
				}
				conflicted.Add(1)
			}
		}(i)
	}
	close(start)
	wg.Wait()

	if acquired.Load() != 1 || conflicted.Load() != racers-1 {
		t.Fatalf("exclusive target lock race failed: acquired=%d conflicted=%d", acquired.Load(), conflicted.Load())
	}
	winRaw, _ := winnerID.Load("id")
	reg.ReleaseSessionSlot("target-tier0-exclusive", winRaw.(string))

	// 2. Global cap=3 and per-user cap=2 under 24 concurrent racers across 3 operators.
	start2 := make(chan struct{})
	var totalOK atomic.Int32
	userCounts := map[string]*atomic.Int32{
		"a@acme.demo": {},
		"b@acme.demo": {},
		"c@acme.demo": {},
	}
	users := []string{"a@acme.demo", "b@acme.demo", "c@acme.demo"}
	for i := 0; i < 24; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			u := users[idx%len(users)]
			<-start2
			_, ok := reg.TryAcquireSessionSlot(sshproxy.LiveSessionMeta{
				SessionID: fmt.Sprintf("ses-cap-%d", idx),
				TargetID:  fmt.Sprintf("tgt-%d", idx),
				UserEmail: u,
			}, false, 3, 2)
			if ok {
				totalOK.Add(1)
				userCounts[u].Add(1)
			}
		}(i)
	}
	close(start2)
	wg.Wait()

	if totalOK.Load() != 3 {
		t.Fatalf("expected exactly 3 global slots acquired, got %d", totalOK.Load())
	}
	for u, cnt := range userCounts {
		if cnt.Load() > 2 {
			t.Fatalf("user %s exceeded per-user cap of 2 with %d slots", u, cnt.Load())
		}
	}
}

func TestConcurrentSSHCAIssuanceProducesUniqueContiguousSerials(t *testing.T) {
	ctx := context.Background()
	st, err := store.Open(filepath.Join(t.TempDir(), "ca-race.db"))
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	defer st.Close()

	key := make([]byte, 32)
	_, _ = rand.Read(key)
	c, _ := vault.NewCipher(key)
	auditLog := audit.NewLogger(st, nil)
	credBroker := broker.NewBroker(st, c, auditLog)

	admin := broker.ActorContext{UserID: "u-admin", Email: "admin@acme.demo", Role: "admin", ClientIP: "127.0.0.1"}
	if _, err := credBroker.InitOrRotateSSHCA(ctx, admin, false, ""); err != nil {
		t.Fatalf("init ssh ca: %v", err)
	}

	const count = 12
	start := make(chan struct{})
	serialCh := make(chan uint64, count)
	errCh := make(chan error, count)
	var wg sync.WaitGroup
	for i := 0; i < count; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			<-start
			issued, issueErr := credBroker.IssueEphemeralUserCert(
				ctx,
				admin,
				"opsadmin",
				"tgt-ca",
				"syd-ca-host",
				fmt.Sprintf("ses-%d", idx),
				fmt.Sprintf("grant-%d", idx),
				time.Now().UTC().Add(10*time.Minute),
			)
			if issueErr != nil {
				errCh <- issueErr
				return
			}
			serialCh <- issued.Serial
		}(i)
	}
	close(start)
	wg.Wait()
	close(serialCh)
	close(errCh)

	for issueErr := range errCh {
		t.Fatalf("concurrent SSH CA cert issuance failed: %v", issueErr)
	}

	seen := make(map[uint64]bool, count)
	for s := range serialCh {
		if seen[s] {
			t.Fatalf("duplicate SSH CA certificate serial issued under concurrency: %d", s)
		}
		seen[s] = true
	}
	for expected := uint64(1); expected <= count; expected++ {
		if !seen[expected] {
			t.Fatalf("missing contiguous SSH CA certificate serial %d (got %+v)", expected, seen)
		}
	}

	chain, err := auditLog.VerifyChain(ctx)
	if err != nil || !chain.Valid {
		t.Fatalf("audit chain invalid after concurrent SSH CA issuance: err=%v chain=%+v", err, chain)
	}
}

func TestConcurrentRegistryKillExtendAndBroadcasterRaces(t *testing.T) {
	reg := sshproxy.NewSessionRegistry()
	bc := sshproxy.NewSessionBroadcaster()

	var killCalls, extendCalls atomic.Int32
	meta := sshproxy.LiveSessionMeta{
		SessionID:  "ses-race-live",
		GrantID:    "grant-race-live",
		TargetID:   "tgt-race-live",
		TargetName: "syd-race-live",
		UserEmail:  "alice@acme.demo",
		ExpiresAt:  time.Now().UTC().Add(10 * time.Minute).Format(time.RFC3339),
	}
	reg.RegisterObservable(
		meta,
		bc,
		func(_ string, _ string, _ bool) { killCalls.Add(1) },
	)
	reg.SetExtendCallback(meta.SessionID, func(_ time.Time, _ string, _ string) { extendCalls.Add(1) })

	// Attach 4 concurrent spectators while 12 goroutines publish output, extend, inspect, and kill simultaneously.
	const spectators = 4
	var wg sync.WaitGroup
	start := make(chan struct{})
	for i := 0; i < spectators; i++ {
		_, ch, unsub, closed := bc.Subscribe()
		if closed || ch == nil {
			t.Fatalf("unexpected closed broadcaster before start")
		}
		wg.Add(1)
		go func(c <-chan sshproxy.SpectatorEvent, stop func()) {
			defer wg.Done()
			defer stop()
			<-start
			for range c {
			}
		}(ch, unsub)
	}
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			<-start
			bc.PublishOutput([]byte(fmt.Sprintf("frame-%d\r\n", idx)))
			_ = reg.ActiveCount()
			_, _ = reg.ActiveSessionForTarget(meta.TargetID)
			reg.ExtendByGrant(meta.GrantID, time.Now().UTC().Add(20*time.Minute), "bob@acme.demo", "concurrent extend")
		}(i)
	}
	for i := 0; i < 4; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			reg.KillSession(meta.SessionID, "bob@acme.demo", "concurrent kill", false)
		}()
	}
	close(start)
	// Ensure broadcaster closes so spectator drain goroutines always exit cleanly.
	time.Sleep(15 * time.Millisecond)
	bc.Close("killed", "concurrent stress end")
	reg.Unregister(meta.SessionID)
	wg.Wait()

	if killCalls.Load() < 1 {
		t.Fatalf("expected kill callback invoked at least once, got %d", killCalls.Load())
	}
}
