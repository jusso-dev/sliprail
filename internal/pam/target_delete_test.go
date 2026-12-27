package pam_test

import (
	"context"
	"errors"
	"path/filepath"
	"testing"
	"time"

	"github.com/jusso-dev/sliprail/internal/audit"
	"github.com/jusso-dev/sliprail/internal/auth"
	"github.com/jusso-dev/sliprail/internal/pam"
	"github.com/jusso-dev/sliprail/internal/store"
)

func TestDeletingATargetKeepsItsAccessHistory(t *testing.T) {
	ctx := context.Background()
	st, err := store.Open(filepath.Join(t.TempDir(), "delete.db"))
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	defer st.Close()
	svc := pam.NewService(st, audit.NewLogger(st, nil), false, make([]byte, 32))
	admin := &auth.User{ID: "admin", Email: "admin@acme.au", Role: auth.RoleAdmin, Enabled: true}
	if _, err := st.DB().Exec(`INSERT INTO users (id, email, display_name, role, auth_provider, created_at, updated_at) VALUES ('admin', 'admin@acme.au', 'Admin', 'admin', 'local', '', '')`); err != nil {
		t.Fatalf("insert user: %v", err)
	}
	auto := false
	in := pam.TargetInput{Name: "syd-db-01", Protocol: pam.ProtocolSSH, Hostname: "10.0.0.9", Port: 22, Environment: pam.EnvDevelopment, EAMTier: 2, RequireApproval: &auto}
	target, err := svc.CreateTarget(ctx, admin, "", in)
	if err != nil {
		t.Fatalf("create target: %v", err)
	}
	grant, err := svc.CreateRequest(ctx, admin, "", pam.CreateRequestInput{TargetID: target.ID, DurationMinutes: 30, Reason: "Export customer table"})
	if err != nil {
		t.Fatalf("create request: %v", err)
	}
	if _, err := svc.CreateSession(ctx, pam.PAMSession{ID: "ses-1", GrantID: grant.ID, TargetID: target.ID, TargetName: target.Name, Protocol: pam.ProtocolSSH,
		UserID: admin.ID, UserEmail: admin.Email, Status: pam.SessionEnded, ExpiresAt: store.FormatTime(time.Now().Add(time.Hour))}); err != nil {
		t.Fatalf("create session: %v", err)
	}
	if err := svc.RecordCommand(ctx, "ses-1", 1, 1, "pg_dump customers", false, true, "Bulk export"); err != nil {
		t.Fatalf("record command: %v", err)
	}

	if err := svc.DeleteTarget(ctx, admin, "", target.ID); err != nil {
		t.Fatalf("delete target: %v", err)
	}
	if ses, err := svc.GetSession(ctx, "ses-1"); err != nil || ses.TargetName != "syd-db-01" {
		t.Fatalf("deleting the target erased the session: %+v (err=%v)", ses, err)
	}
	if cmds, err := svc.ListSessionCommands(ctx, "ses-1"); err != nil || len(cmds) != 1 {
		t.Fatalf("deleting the target erased the command log: %+v (err=%v)", cmds, err)
	}
	if req, err := svc.GetRequest(ctx, grant.ID); err != nil || req.Status != pam.RequestRevoked {
		t.Fatalf("the open grant must be kept and revoked, got %+v (err=%v)", req, err)
	}

	if targets, err := svc.ListTargets(ctx); err != nil || len(targets) != 0 {
		t.Fatalf("a deleted target must leave the inventory, got %+v (err=%v)", targets, err)
	}
	if _, err := svc.GetTarget(ctx, target.ID); !errors.Is(err, pam.ErrTargetNotFound) {
		t.Fatalf("a deleted target must not be found, got %v", err)
	}
	on := true
	in.Enabled = &on
	if _, err := svc.UpdateTarget(ctx, admin, "", target.ID, in); err == nil {
		t.Fatalf("a deleted target must not be revived by an update")
	}
	if _, err := svc.CreateTarget(ctx, admin, "", in); err != nil {
		t.Fatalf("the name must be free to use again: %v", err)
	}
}
