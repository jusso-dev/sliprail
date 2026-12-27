package sshproxy_test

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/coder/websocket"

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

func TestSessionRegistryAcquireSlotLimitsAndRace(t *testing.T) {
	reg := sshproxy.NewSessionRegistry()

	// Concurrent race: 20 goroutines race for a global cap of 3 slots.
	var acquired atomic.Int32
	var wg sync.WaitGroup
	for i := 0; i < 20; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			meta := sshproxy.LiveSessionMeta{
				SessionID:  fmt.Sprintf("sess-%d", idx),
				GrantID:    fmt.Sprintf("grant-%d", idx),
				TargetID:   "tgt-shared",
				TargetName: "shared-host",
				UserEmail:  fmt.Sprintf("user-%d@acme.demo", idx),
			}
			if _, ok := reg.TryAcquireSessionSlot(meta, false, 3, 2); ok {
				acquired.Add(1)
			}
		}(i)
	}
	wg.Wait()
	if got := acquired.Load(); got != 3 {
		t.Fatalf("expected exactly 3 slots acquired under global cap 3, got %d", got)
	}

	// Cleanly release all pending slots and verify per-user cap (maxPerUser=1) + RegisterObservable deduplication.
	for i := 0; i < 20; i++ {
		reg.ReleaseSessionSlot("tgt-shared", fmt.Sprintf("sess-%d", i))
	}

	m1 := sshproxy.LiveSessionMeta{
		SessionID:  "alice-1",
		GrantID:    "g1",
		TargetID:   "tgt-a",
		TargetName: "host-a",
		UserEmail:  "alice@acme.demo",
	}
	if conflict, ok := reg.TryAcquireSessionSlot(m1, false, 10, 1); !ok {
		t.Fatalf("expected alice-1 to acquire slot, got conflict=%+v", conflict)
	}
	// Promote alice-1 from pendingSlots into active sessions; must NOT double-count.
	reg.RegisterObservable(m1, nil, nil)

	m2 := sshproxy.LiveSessionMeta{
		SessionID:  "alice-2",
		GrantID:    "g2",
		TargetID:   "tgt-b",
		TargetName: "host-b",
		UserEmail:  "ALICE@acme.demo", // case-insensitive match
	}
	if conflict, ok := reg.TryAcquireSessionSlot(m2, false, 10, 1); ok || conflict == nil || conflict.Kind != sshproxy.SlotConflictUserLimit {
		t.Fatalf("expected per-user limit conflict for alice-2, got ok=%v conflict=%+v", ok, conflict)
	}

	// Distinct user succeeds under global cap 2, then 3rd user hits global cap.
	b1 := sshproxy.LiveSessionMeta{
		SessionID:  "bob-1",
		GrantID:    "g3",
		TargetID:   "tgt-b",
		TargetName: "host-b",
		UserEmail:  "bob@acme.demo",
	}
	if conflict, ok := reg.TryAcquireSessionSlot(b1, false, 2, 1); !ok {
		t.Fatalf("expected bob-1 to acquire slot, got conflict=%+v", conflict)
	}
	c1 := sshproxy.LiveSessionMeta{
		SessionID:  "carol-1",
		GrantID:    "g4",
		TargetID:   "tgt-c",
		TargetName: "host-c",
		UserEmail:  "carol@acme.demo",
	}
	if conflict, ok := reg.TryAcquireSessionSlot(c1, false, 2, 1); ok || conflict == nil || conflict.Kind != sshproxy.SlotConflictGlobalLimit {
		t.Fatalf("expected global limit conflict for carol-1, got ok=%v conflict=%+v", ok, conflict)
	}

	// Unregister alice-1 frees the slot for carol-1.
	reg.Unregister("alice-1")
	if conflict, ok := reg.TryAcquireSessionSlot(c1, false, 2, 1); !ok {
		t.Fatalf("expected carol-1 to acquire slot after alice-1 unregistered, got conflict=%+v", conflict)
	}
	reg.ReleaseSessionSlot("tgt-b", "bob-1")
	reg.ReleaseSessionSlot("tgt-c", "carol-1")
}

func TestConcurrentSessionGuardrailsLiveWebSocket(t *testing.T) {
	ctx := context.Background()
	sshd, err := demossh.Start(demossh.Config{
		ListenAddr:      "127.0.0.1:0",
		Hostname:        "syd-cap-01",
		AllowedUser:     "opsadmin",
		AllowedPassword: "cap-password",
	})
	if err != nil {
		t.Fatalf("start demo sshd: %v", err)
	}
	defer sshd.Close()

	sshHost, sshPortStr, _ := net.SplitHostPort(sshd.Addr())
	sshPort, _ := strconv.Atoi(sshPortStr)

	tmpDir := t.TempDir()
	st, err := store.Open(filepath.Join(tmpDir, "cap.db"))
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	defer st.Close()

	key := make([]byte, 32)
	_, _ = rand.Read(key)
	cfg := &config.Config{
		BaseURL:               "http://127.0.0.1",
		OrgName:               "Acme IT AU",
		DataResidency:         "Australia (Sydney)",
		RecordingsDir:         filepath.Join(tmpDir, "recordings"),
		AuthMode:              config.AuthModeLocal,
		DemoMode:              true,
		SessionTTL:            time.Hour,
		MaxRecordingBytes:     1024 * 1024,
		MaxConcurrentSessions: 2,
		MaxUserSessions:       1,
		VaultKey:              key,
	}

	auditLog := audit.NewLogger(st, nil)
	authSvc := auth.NewService(st, cfg, auditLog)
	_ = authSvc.SeedDemoUsers(ctx)
	c, _ := vault.NewCipher(key)
	credBroker := broker.NewBroker(st, c, auditLog)
	pamSvc := pam.NewService(st, auditLog, false, key)
	registry := sshproxy.NewSessionRegistry()
	gw := sshproxy.NewGateway(cfg, auditLog, credBroker, pamSvc, registry)
	srv := httptest.NewServer(api.NewServer(cfg, st, auditLog, authSvc, credBroker, pamSvc, gw.RegisterRoutes))
	defer srv.Close()

	adminCookie := demoSignIn(t, srv.URL, "carol.admin@acme.demo")
	aliceCookie := demoSignIn(t, srv.URL, "alice.operator@acme.demo")
	bobCookie := demoSignIn(t, srv.URL, "bob.approver@acme.demo")

	var credOut struct {
		Credential broker.CredentialMetadata `json:"credential"`
	}
	httpJSON(t, http.MethodPost, srv.URL+"/api/v1/credentials", adminCookie, map[string]any{
		"name":     "cap-cred",
		"provider": "local",
		"kind":     "ssh_password",
		"username": "opsadmin",
		"password": "cap-password",
	}, http.StatusCreated, &credOut)

	var tgtOut struct {
		Target pam.Target `json:"target"`
	}
	httpJSON(t, http.MethodPost, srv.URL+"/api/v1/targets", adminCookie, map[string]any{
		"name":                 "syd-cap-01",
		"protocol":             "ssh",
		"hostname":             sshHost,
		"port":                 sshPort,
		"environment":          "staging",
		"eam_tier":             1,
		"credential_id":        credOut.Credential.ID,
		"max_duration_minutes": 30,
		"require_approval":     true,
		"exclusive_session":    false,
	}, http.StatusCreated, &tgtOut)

	approveGrant := func(reqCookie, appCookie *http.Cookie, reason string) string {
		var reqOut struct {
			Request pam.AccessRequest `json:"request"`
		}
		httpJSON(t, http.MethodPost, srv.URL+"/api/v1/requests", reqCookie, map[string]any{
			"target_id":        tgtOut.Target.ID,
			"duration_minutes": 15,
			"reason":           reason,
		}, http.StatusCreated, &reqOut)
		httpJSON(t, http.MethodPost, srv.URL+"/api/v1/requests/"+reqOut.Request.ID+"/approve", appCookie, map[string]string{
			"note": "Approved for concurrency guardrail test",
		}, http.StatusOK, nil)
		return reqOut.Request.ID
	}

	aliceGrant := approveGrant(aliceCookie, bobCookie, "Alice session 1")
	bobGrant := approveGrant(bobCookie, adminCookie, "Bob session 1")
	carolGrant := approveGrant(adminCookie, bobCookie, "Carol session 1")

	dialWS := func(grantID string, ck *http.Cookie) (*websocket.Conn, *http.Response, error) {
		wsURL := "ws" + strings.TrimPrefix(srv.URL, "http") + "/api/v1/sessions/connect/ssh?grant_id=" + grantID
		dialCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
		defer cancel()
		return websocket.Dial(dialCtx, wsURL, &websocket.DialOptions{
			HTTPHeader: http.Header{"Cookie": []string{ck.Name + "=" + ck.Value}},
		})
	}
	waitPrompt := func(conn *websocket.Conn) {
		t.Helper()
		readCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
		defer cancel()
		for {
			_, raw, rErr := conn.Read(readCtx)
			if rErr != nil {
				t.Fatalf("read ws waiting for prompt: %v", rErr)
			}
			var msg struct {
				Type string `json:"type"`
				Data string `json:"data"`
			}
			if json.Unmarshal(raw, &msg) == nil && msg.Type == "output" && strings.Contains(msg.Data, "syd-cap-01") {
				return
			}
		}
	}

	// 1. Alice opens session #1 (succeeds).
	aliceConn1, _, err := dialWS(aliceGrant, aliceCookie)
	if err != nil {
		t.Fatalf("alice session #1 failed: %v", err)
	}
	waitPrompt(aliceConn1)

	// 2. Alice attempts simultaneous session #2 -> blocked by MaxUserSessions=1 with HTTP 429!
	aliceConn2, resp2, err2 := dialWS(aliceGrant, aliceCookie)
	if err2 == nil {
		aliceConn2.CloseNow()
		t.Fatalf("expected Alice's 2nd concurrent session to be rejected under MaxUserSessions=1")
	}
	if resp2 == nil || resp2.StatusCode != http.StatusTooManyRequests {
		t.Fatalf("expected 429 Too Many Requests for per-user limit, got resp=%v err=%v", resp2, err2)
	}

	// 3. Bob opens session #1 (distinct operator -> succeeds, reaching global ceiling 2/2).
	bobConn1, _, err := dialWS(bobGrant, bobCookie)
	if err != nil {
		t.Fatalf("bob session #1 failed: %v", err)
	}
	defer bobConn1.CloseNow()
	waitPrompt(bobConn1)

	// 4. Carol attempts session #1 -> blocked by MaxConcurrentSessions=2 with HTTP 429!
	carolConn1, resp3, err3 := dialWS(carolGrant, adminCookie)
	if err3 == nil {
		carolConn1.CloseNow()
		t.Fatalf("expected Carol's session to be rejected under MaxConcurrentSessions=2")
	}
	if resp3 == nil || resp3.StatusCode != http.StatusTooManyRequests {
		t.Fatalf("expected 429 Too Many Requests for global limit, got resp=%v err=%v", resp3, err3)
	}

	// 5. Close Alice's first session -> slot frees -> Alice can reconnect cleanly!
	_ = aliceConn1.Close(websocket.StatusNormalClosure, "done")
	deadline := time.Now().Add(4 * time.Second)
	for time.Now().Before(deadline) && registry.ActiveCount() >= 2 {
		time.Sleep(50 * time.Millisecond)
	}
	aliceConn3, _, err := dialWS(aliceGrant, aliceCookie)
	if err != nil {
		t.Fatalf("expected Alice to reconnect after closing session #1: %v", err)
	}
	aliceConn3.CloseNow()

	// 6. Verify both capacity refusals were audited in the hash-chained ledger.
	events, err := auditLog.Query(ctx, audit.QueryFilter{Action: "session.capacity_refused", Limit: 10}, false)
	if err != nil || len(events) < 2 {
		t.Fatalf("expected at least 2 session.capacity_refused audit events, got %d (err=%v)", len(events), err)
	}
}
