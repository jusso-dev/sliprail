package pam_test

import (
	"context"
	"path/filepath"
	"strings"
	"testing"

	"github.com/jusso-dev/sliprail/internal/audit"
	"github.com/jusso-dev/sliprail/internal/auth"
	"github.com/jusso-dev/sliprail/internal/pam"
	"github.com/jusso-dev/sliprail/internal/store"
)

func TestImportTargetsBundleAllOrNothingDryRunAndIdempotentUpsert(t *testing.T) {
	ctx := context.Background()
	st, err := store.Open(filepath.Join(t.TempDir(), "sync.db"))
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	defer st.Close()

	auditLog := audit.NewLogger(st, nil)
	svc := pam.NewService(st, auditLog, false, make([]byte, 32))
	admin := &auth.User{ID: "u-admin", Email: "carol@acme.au", Role: auth.RoleAdmin}
	op := &auth.User{ID: "u-op", Email: "alice@acme.au", Role: auth.RoleOperator}

	// Non-admin must be refused.
	if _, err := svc.ImportTargetsBundle(ctx, op, "10.0.0.1", []pam.TargetInput{{Name: "a", Protocol: pam.ProtocolSSH, Hostname: "10.0.0.2", Port: 22}}, false); err != pam.ErrForbidden {
		t.Fatalf("expected ErrForbidden for operator import, got %v", err)
	}

	// Batch with item 0 valid and item 1 having an invalid weekday/CIDR must reject ALL items with zero DB mutations.
	badRes, err := svc.ImportTargetsBundle(ctx, admin, "10.0.0.1", []pam.TargetInput{
		{
			Name:        "syd-good-01",
			Protocol:    pam.ProtocolSSH,
			Hostname:    "10.10.0.10",
			Port:        22,
			Environment: pam.EnvProduction,
			EAMTier:     1,
		},
		{
			Name:         "syd-bad-02",
			Protocol:     pam.ProtocolSSH,
			Hostname:     "10.10.0.11",
			Port:         22,
			Environment:  pam.EnvProduction,
			EAMTier:      0,
			AllowedDays:  "Monty",
			WindowStart:  "08:00",
			WindowEnd:    "18:00",
			AllowedCIDRs: "10.10.0.0/16",
		},
	}, false)
	if err == nil || len(badRes.Errors) != 1 {
		t.Fatalf("expected validation error on bad batch item, got err=%v res=%+v", err, badRes)
	}
	if list, _ := svc.ListTargets(ctx); len(list) != 0 {
		t.Fatalf("expected zero targets persisted after rejected batch, got %d", len(list))
	}

	// Dry-run validates and reports planned creations without mutating SQLite.
	validBatch := []pam.TargetInput{
		{
			Name:              "syd-app-01",
			Protocol:          pam.ProtocolSSH,
			Hostname:          "10.20.0.10",
			Port:              22,
			Environment:       pam.EnvProduction,
			EAMTier:           1,
			AllowedCIDRs:      "::ffff:10.20.0.0/112",
			AllowedPrincipals: "*@sre.acme.au",
			AllowedDays:       "Monday,Friday",
			WindowStart:       "08:00",
			WindowEnd:         "18:00",
			WindowTimezone:    "Australia/Sydney",
		},
	}
	dryRes, err := svc.ImportTargetsBundle(ctx, admin, "10.0.0.1", validBatch, true)
	if err != nil || !dryRes.DryRun || len(dryRes.Created) != 1 {
		t.Fatalf("unexpected dry-run result: err=%v res=%+v", err, dryRes)
	}
	if list, _ := svc.ListTargets(ctx); len(list) != 0 {
		t.Fatalf("expected zero targets after dry-run, got %d", len(list))
	}

	// Real import creates target with normalised CIDRs, principals, and days.
	applyRes, err := svc.ImportTargetsBundle(ctx, admin, "10.0.0.1", validBatch, false)
	if err != nil || len(applyRes.Created) != 1 || len(applyRes.Updated) != 0 {
		t.Fatalf("unexpected apply result: err=%v res=%+v", err, applyRes)
	}
	// Re-importing the same name idempotently updates instead of duplicating.
	validBatch[0].Hostname = "10.20.0.99"
	updateRes, err := svc.ImportTargetsBundle(ctx, admin, "10.0.0.1", validBatch, false)
	if err != nil || len(updateRes.Created) != 0 || len(updateRes.Updated) != 1 {
		t.Fatalf("unexpected idempotent update result: err=%v res=%+v", err, updateRes)
	}

	bundle, err := svc.ExportTargetsBundle(ctx, "Acme IT")
	if err != nil || len(bundle.Targets) != 1 {
		t.Fatalf("export targets bundle: err=%v count=%d", err, len(bundle.Targets))
	}
	got := bundle.Targets[0]
	if got.Hostname != "10.20.0.99" || got.AllowedCIDRs != "10.20.0.0/16" || got.AllowedDays != "Mon,Fri" {
		t.Fatalf("unexpected exported target state: %+v", got)
	}

	// Missing foreign-key credential_id in item[1] must fail upfront in Phase 1 with ZERO DB writes for item[0]!
	missingCredRes, err := svc.ImportTargetsBundle(ctx, admin, "10.0.0.1", []pam.TargetInput{
		{
			Name:        "syd-never-created",
			Protocol:    pam.ProtocolSSH,
			Hostname:    "10.20.0.50",
			Port:        22,
			Environment: pam.EnvStaging,
			EAMTier:     1,
		},
		{
			Name:         "syd-missing-cred",
			Protocol:     pam.ProtocolSSH,
			Hostname:     "10.20.0.51",
			Port:         22,
			Environment:  pam.EnvStaging,
			EAMTier:      1,
			CredentialID: "nonexistent-cred-id",
		},
	}, false)
	if err == nil || len(missingCredRes.Errors) != 1 || len(missingCredRes.Created) != 0 {
		t.Fatalf("expected upfront missing credential_id rejection with 0 created, got err=%v res=%+v", err, missingCredRes)
	}
	if list, _ := svc.ListTargets(ctx); len(list) != 1 {
		t.Fatalf("expected zero partial targets written on missing credential_id, got %d", len(list))
	}
}

func TestTargetAndCommandPolicyValidationHardening(t *testing.T) {
	ctx := context.Background()
	st, err := store.Open(filepath.Join(t.TempDir(), "val.db"))
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	defer st.Close()

	svc := pam.NewService(st, audit.NewLogger(st, nil), false, make([]byte, 32))
	admin := &auth.User{ID: "u-admin", Email: "carol@acme.au", Role: auth.RoleAdmin}

	// 1. Target hostname option-injection, URL scheme, and whitespace must be rejected.
	for _, badHost := range []string{
		"-oProxyCommand=id",
		"ssh://10.0.0.1",
		"host.internal /etc/passwd",
		"host..internal",
		"bad\nhost.internal",
	} {
		if _, err := svc.CreateTarget(ctx, admin, "127.0.0.1", pam.TargetInput{
			Name: "bad-host-test", Protocol: pam.ProtocolSSH, Hostname: badHost, Port: 22, EAMTier: 1,
		}); err == nil {
			t.Fatalf("expected invalid hostname %q rejected", badHost)
		}
	}

	// 2. Invalid host-key fingerprint format and invalid SSH CA principal must fail fast.
	if _, err := svc.CreateTarget(ctx, admin, "127.0.0.1", pam.TargetInput{
		Name: "bad-fp", Protocol: pam.ProtocolSSH, Hostname: "10.0.0.5", Port: 22, EAMTier: 1,
		HostKeyFingerprint: "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAI",
	}); err == nil {
		t.Fatalf("expected non-SHA256 host_key_fingerprint rejected")
	}
	useCA := true
	if _, err := svc.CreateTarget(ctx, admin, "127.0.0.1", pam.TargetInput{
		Name: "bad-principal", Protocol: pam.ProtocolSSH, Hostname: "10.0.0.5", Port: 22, EAMTier: 1,
		UseSSHCA: &useCA, SSHCertPrincipal: "root;id",
	}); err == nil {
		t.Fatalf("expected invalid ssh_cert_principal rejected")
	}

	// 3. Valid IPv6/DNS target with duplicate/whitespace tags normalises cleanly.
	good, err := svc.CreateTarget(ctx, admin, "127.0.0.1", pam.TargetInput{
		Name:               "syd-ipv6-node",
		Protocol:           pam.ProtocolSSH,
		Hostname:           "2001:db8::10",
		Port:               22,
		EAMTier:            1,
		UseSSHCA:           &useCA,
		SSHCertPrincipal:   "ops_admin-01",
		HostKeyFingerprint: "SHA256:AbCdEfGhIjKlMnOpQrStUvWxYz0123456789+/=",
		Tags:               []string{"  prod ", "", "PROD", "sydney"},
	})
	if err != nil {
		t.Fatalf("expected valid IPv6 + SSH CA target accepted, got %v", err)
	}
	if len(good.Tags) != 2 || good.Tags[0] != "prod" || good.Tags[1] != "sydney" {
		t.Fatalf("expected normalised deduplicated tags [prod sydney], got %v", good.Tags)
	}

	// 4. Anti-match-all safeguard on kill command policies (both direct create and GitOps import).
	for _, broad := range []string{".*", "^", "a*", "(?i)"} {
		if _, err := svc.CreateCommandPolicy(ctx, admin, "127.0.0.1", pam.CreateCommandPolicyInput{
			Name:    "too-broad",
			Pattern: broad,
			Action:  pam.PolicyActionKill,
			Reason:  "Accidental match-all kill rule",
		}); err == nil {
			t.Fatalf("expected overly broad kill regex %q rejected", broad)
		}
	}
	if _, err := svc.ImportCommandPoliciesBundle(ctx, admin, "127.0.0.1", []pam.CommandPolicyImportItem{
		{Name: "import-broad-kill", Pattern: ".*", Action: pam.PolicyActionKill, Reason: "Match all"},
	}, false); err == nil {
		t.Fatalf("expected ImportCommandPoliciesBundle to reject match-all kill regex")
	}

	// Legitimate specific kill rule succeeds cleanly.
	if _, err := svc.CreateCommandPolicy(ctx, admin, "127.0.0.1", pam.CreateCommandPolicyInput{
		Name:    "block-terraform-destroy",
		Pattern: `(?i)\bterraform\s+destroy\b`,
		Action:  pam.PolicyActionKill,
		Reason:  "Block unapproved terraform destroy on production",
	}); err != nil {
		t.Fatalf("expected legitimate kill policy accepted, got %v", err)
	}

	// 5. Separator-only allowlists/days must fail closed rather than silently disabling restrictions!
	if _, err := pam.NormaliseAllowedCIDRs(" , ; "); err == nil {
		t.Fatalf("expected separator-only allowed_cidrs rejected")
	}
	if _, err := pam.NormaliseAllowedPrincipals(" , ; "); err == nil {
		t.Fatalf("expected separator-only allowed_principals rejected")
	}
	if _, _, _, _, err := pam.NormaliseAccessWindow(" , , ", "", "", "Australia/Sydney"); err == nil {
		t.Fatalf("expected separator-only allowed_days rejected")
	}

	// 6. Malformed bracketed hostnames, control-char metadata, and oversized BlakTail tags must be rejected cleanly.
	for _, badHost := range []string{"[10.0.0.1", "10.0.0.1]", "[10.0.0.1]"} {
		if _, err := svc.CreateTarget(ctx, admin, "127.0.0.1", pam.TargetInput{
			Name: "bad-bracket-host", Protocol: pam.ProtocolSSH, Hostname: badHost, Port: 22, EAMTier: 1,
		}); err == nil {
			t.Fatalf("expected malformed bracket hostname %q rejected", badHost)
		}
	}
	if _, err := svc.CreateTarget(ctx, admin, "127.0.0.1", pam.TargetInput{
		Name: "bad-meta", Protocol: pam.ProtocolKubernetes, Hostname: "k8s.acme.au", Port: 6443, EAMTier: 1,
		Metadata: map[string]string{"namespace": "prod\n--as=system:masters"},
	}); err == nil {
		t.Fatalf("expected control-character metadata rejected")
	}
	if _, err := svc.CreateTarget(ctx, admin, "127.0.0.1", pam.TargetInput{
		Name: "bad-bt-tag", Protocol: pam.ProtocolSSH, Hostname: "10.0.0.8", Port: 22, EAMTier: 1,
		BlakTailTags: []string{"ok-tag", "bad\x00tag"},
	}); err == nil {
		t.Fatalf("expected control-character blaktail_tags rejected")
	}
	if _, err := svc.CreateTarget(ctx, admin, "127.0.0.1", pam.TargetInput{
		Name: "good-bracket-ipv6", Protocol: pam.ProtocolSSH, Hostname: "[2001:db8::99]", Port: 22, EAMTier: 1,
	}); err != nil {
		t.Fatalf("expected valid bracketed IPv6 hostname accepted, got %v", err)
	}

	// 7. Control characters in command policy pattern or reason must be rejected cleanly.
	if _, err := svc.CreateCommandPolicy(ctx, admin, "127.0.0.1", pam.CreateCommandPolicyInput{
		Name:    "ctrl-pattern",
		Pattern: "rm\x1b[31m -rf",
		Action:  pam.PolicyActionAlert,
		Reason:  "Block destructive delete",
	}); err == nil {
		t.Fatalf("expected control character in policy pattern rejected")
	}
	if _, err := svc.CreateCommandPolicy(ctx, admin, "127.0.0.1", pam.CreateCommandPolicyInput{
		Name:    "ctrl-reason",
		Pattern: `rm\s+-rf`,
		Action:  pam.PolicyActionAlert,
		Reason:  "Block\x00delete",
	}); err == nil {
		t.Fatalf("expected control character in policy reason rejected")
	}
}

func TestUpdatingATargetKeepsSettingsTheCallerLeftOut(t *testing.T) {
	ctx := context.Background()
	st, err := store.Open(filepath.Join(t.TempDir(), "keep.db"))
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	defer st.Close()
	auditLog := audit.NewLogger(st, nil)
	svc := pam.NewService(st, auditLog, false, make([]byte, 32))
	admin := &auth.User{ID: "a", Email: "admin@acme.au", Role: auth.RoleAdmin}
	in := pam.TargetInput{
		Name: "syd-aks-01", Protocol: pam.ProtocolKubernetes, Hostname: "10.0.0.9", Port: 6443, Environment: pam.EnvDevelopment, EAMTier: 2,
		NetworkPath: pam.NetworkPathBlakTail, BlakTailTags: []string{"tier2"},
		Metadata: map[string]string{"namespace": "payments", "impersonate_group": "ops"},
	}
	created, err := svc.CreateTarget(ctx, admin, "", in)
	if err != nil {
		t.Fatalf("create target: %v", err)
	}

	in.Description, in.Metadata, in.BlakTailTags = "Payments cluster", nil, nil
	updated, err := svc.UpdateTarget(ctx, admin, "", created.ID, in)
	if err != nil {
		t.Fatalf("update target: %v", err)
	}
	if updated.Metadata["namespace"] != "payments" || updated.Metadata["impersonate_group"] != "ops" || len(updated.BlakTailTags) != 1 {
		t.Fatalf("editing the description erased other settings: %+v", updated)
	}

	in.Metadata = map[string]string{"namespace": "payments", "impersonate_group": "ops", "allow_exec": "true"}
	if _, err = svc.UpdateTarget(ctx, admin, "", created.ID, in); err != nil {
		t.Fatalf("allow exec: %v", err)
	}
	events, err := auditLog.Query(ctx, audit.QueryFilter{Action: "target.updated", Limit: 1}, false)
	if err != nil || len(events) != 1 || !strings.Contains(events[0].DetailsJSON, `"changed":["metadata.allow_exec"]`) {
		t.Fatalf("the ledger must name the setting that changed, got %+v (err=%v)", events, err)
	}

	in.Metadata, in.BlakTailTags = map[string]string{}, []string{}
	if updated, err = svc.UpdateTarget(ctx, admin, "", created.ID, in); err != nil || len(updated.Metadata) != 0 || len(updated.BlakTailTags) != 0 {
		t.Fatalf("empty values must clear the settings, got %+v (err=%v)", updated, err)
	}
}
