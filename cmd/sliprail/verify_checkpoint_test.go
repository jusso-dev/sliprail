package main

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/jusso-dev/sliprail/internal/audit"
	"github.com/jusso-dev/sliprail/internal/store"
)

func TestVerifyCheckpointCLIDetectsHistoryRewriteTruncationAndReceiptTampering(t *testing.T) {
	ctx := context.Background()
	tmpDir := t.TempDir()
	dbPath := filepath.Join(tmpDir, "audit-live.db")
	cpPath := filepath.Join(tmpDir, "worm-checkpoint.json")
	jsonlPath := filepath.Join(tmpDir, "export.jsonl")
	hmacKey := []byte("sliprail-worm-checkpoint-hmac-key")
	t.Setenv("SLIPRAIL_AUDIT_HMAC_KEY", base64.StdEncoding.EncodeToString(hmacKey))

	st, err := store.Open(dbPath)
	if err != nil {
		t.Fatalf("open db: %v", err)
	}
	logger := audit.NewLogger(st, hmacKey)
	for _, action := range []string{"auth.login", "access.requested", "access.approved"} {
		if _, err := logger.Record(ctx, audit.Entry{Action: action, ActorEmail: "alice@acme.au"}); err != nil {
			t.Fatalf("record %s: %v", action, err)
		}
	}

	// Mint WORM checkpoint at seq 3.
	cp, err := logger.GenerateCheckpoint(ctx, "Acme IT AU", "Australia (Sydney)")
	if err != nil {
		t.Fatalf("generate checkpoint: %v", err)
	}
	if cp.LastSeq != 3 || !cp.HMACAnchored || cp.CheckpointHMAC == "" {
		t.Fatalf("unexpected checkpoint: %+v", cp)
	}
	cpBytes, _ := json.MarshalIndent(cp, "", "  ")
	if err := os.WriteFile(cpPath, cpBytes, 0o600); err != nil {
		t.Fatalf("write checkpoint: %v", err)
	}

	// Append 2 more events (seq 4..5) after the checkpoint was archived!
	for _, action := range []string{"session.started", "session.ended"} {
		if _, err := logger.Record(ctx, audit.Entry{Action: action, ActorEmail: "alice@acme.au"}); err != nil {
			t.Fatalf("record %s: %v", action, err)
		}
	}

	// 1. Live WAL DB still verifies cleanly against the archived seq-3 checkpoint!
	if rc := runVerifyCheckpoint([]string{"--checkpoint", cpPath, "--db", dbPath, "--json"}); rc != 0 {
		t.Fatalf("expected valid checkpoint verification against live WAL DB to exit 0, got %d", rc)
	}

	// 2. Exported JSONL also verifies cleanly against the archived seq-3 checkpoint!
	events, _ := logger.Query(ctx, audit.QueryFilter{Limit: 100}, true)
	var jBuf bytes.Buffer
	_ = audit.ExportJSONL(&jBuf, events)
	if err := os.WriteFile(jsonlPath, jBuf.Bytes(), 0o600); err != nil {
		t.Fatalf("write jsonl: %v", err)
	}
	if rc := runVerifyCheckpoint([]string{"--checkpoint", cpPath, "--file", jsonlPath}); rc != 0 {
		t.Fatalf("expected valid checkpoint verification against JSONL to exit 0, got %d", rc)
	}
	_ = st.Close()

	// 3. Full-database history rewrite attack (brand-new valid chain seq 1..5 with rewritten events) -> CAUGHT!
	rewrittenDBPath := filepath.Join(tmpDir, "rewritten.db")
	st2, _ := store.Open(rewrittenDBPath)
	logger2 := audit.NewLogger(st2, hmacKey)
	for _, action := range []string{"auth.login", "access.requested", "access.approved", "session.started", "session.ended"} {
		_, _ = logger2.Record(ctx, audit.Entry{Action: action, ActorEmail: "attacker-rewrote-history@acme.au"})
	}
	_ = st2.Close()
	if rc := runVerifyCheckpoint([]string{"--checkpoint", cpPath, "--db", rewrittenDBPath}); rc == 0 {
		t.Fatalf("expected full-database rewrite attack to be caught by archived checkpoint!")
	}

	// 4. Truncated audit log attack (only seq 1..2 present) -> CAUGHT!
	truncPath := filepath.Join(tmpDir, "truncated.jsonl")
	var tBuf bytes.Buffer
	_ = audit.ExportJSONL(&tBuf, events[:2])
	_ = os.WriteFile(truncPath, tBuf.Bytes(), 0o600)
	if rc := runVerifyCheckpoint([]string{"--checkpoint", cpPath, "--file", truncPath}); rc == 0 {
		t.Fatalf("expected truncated audit log to be caught by archived checkpoint!")
	}

	// 5. Tampered checkpoint JSON receipt -> CAUGHT!
	tamperedCP := cp
	tamperedCP.Organisation = "Evil Tampered Org"
	tCPBytes, _ := json.Marshal(tamperedCP)
	tCPPath := filepath.Join(tmpDir, "tampered-cp.json")
	_ = os.WriteFile(tCPPath, tCPBytes, 0o600)
	if rc := runVerifyCheckpoint([]string{"--checkpoint", tCPPath, "--db", dbPath}); rc == 0 {
		t.Fatalf("expected tampered checkpoint receipt to be rejected!")
	}
}
