package pam

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/jusso-dev/sliprail/internal/audit"
	"github.com/jusso-dev/sliprail/internal/auth"
	"github.com/jusso-dev/sliprail/internal/store"
)

// ErrTargetChanged refuses a decision or an edit that was made while someone else changed the target.
var ErrTargetChanged = errors.New("someone else has changed this target, so open it again and check it first")

// unchangedSince makes sure, inside the transaction that relies on a target, that nobody has changed it since it was read.
func unchangedSince(ctx context.Context, tx *sql.Tx, read Target) error {
	var updatedAt string
	if err := tx.QueryRowContext(ctx, `SELECT updated_at FROM targets WHERE id = ?`, read.ID).Scan(&updatedAt); err != nil || updatedAt != read.UpdatedAt {
		return errors.Join(ErrTargetChanged, err)
	}
	return nil
}

// changeTime is the time of a change to a target. It always differs from the time of the one before it, because
// unchangedSince tells changes apart by it.
func changeTime(previous string, now time.Time) string {
	if before, err := store.ParseTime(previous); err == nil && !now.Truncate(time.Millisecond).After(before) {
		now = before.Add(time.Millisecond)
	}
	return store.FormatTime(now)
}

// change makes a change to the database and logs it, or does neither.
func (s *Service) change(ctx context.Context, fn func(tx *sql.Tx) ([]audit.Entry, error)) error {
	return audit.Change(ctx, s.db, s.audit, fn)
}

// approvalsEndWith returns the changes after which an earlier approval no longer holds. The target is then another
// system, or gives other rights, or needs a stricter approval than the one that was given.
func approvalsEndWith(before, after Target) (changes []string) {
	add := func(changed bool, name string) {
		if changed {
			changes = append(changes, name)
		}
	}
	hadCredential := before.CredentialID != "" || before.UseSSHCA // without one nobody could connect
	add(before.Protocol != after.Protocol, "type")
	add(before.Hostname != after.Hostname || before.Port != after.Port, "host")
	add(hadCredential && (before.CredentialID != after.CredentialID || before.UseSSHCA != after.UseSSHCA || after.UseSSHCA && before.SSHCertPrincipal != after.SSHCertPrincipal), "credential")
	add(after.EAMTier < before.EAMTier, "tier")
	add(before.Environment != after.Environment && after.Environment == EnvProduction, "environment")
	add(!before.RequireApproval && after.RequireApproval || after.ApprovalsRequired > before.ApprovalsRequired, "approvals needed")
	for _, key := range []string{"namespace", "impersonate_group", "role_arn", "cloud_provider"} {
		add(before.Metadata[key] != after.Metadata[key], strings.ReplaceAll(key, "_", " "))
	}
	add(before.Metadata["allow_exec"] != "true" && after.Metadata["allow_exec"] == "true", "shells in pods")
	was, is := before.FileTransfer(), after.FileTransfer()
	add(!was.AllowsDownload() && is.AllowsDownload() || !was.AllowsUpload() && is.AllowsUpload(), "copying files")
	return changes
}

// saveTargetChange stores a changed target. If earlier approvals no longer hold, it ends them, and takes back the
// sign-offs that waiting requests already have.
func saveTargetChange(ctx context.Context, tx *sql.Tx, before, after Target) (ended []AccessRequest, reason string, err error) {
	if err := unchangedSince(ctx, tx, before); err != nil {
		return nil, "", err
	}
	if err := updateTargetRow(ctx, tx, after); err != nil {
		return nil, "", err
	}
	if _, err := tx.ExecContext(ctx, `UPDATE access_requests SET approvals_required = MAX(approvals_required, ?) WHERE target_id = ? AND status = 'pending'`,
		after.ApprovalsRequired, after.ID); err != nil {
		return nil, "", err
	}
	ended, reason, err = approvalsThatEnd(ctx, tx, before, after)
	if err != nil || reason == "" {
		return nil, "", err
	}
	if len(approvalsEndWith(before, after)) > 0 {
		if err := forgetSignOffs(ctx, tx, after.ID); err != nil {
			return nil, "", err
		}
	}
	return ended, reason, endApprovals(ctx, tx, ended, reason, after.UpdatedAt)
}

// approvalsThatEnd finds the approvals that no longer hold after a change, and says why. It changes nothing.
func approvalsThatEnd(ctx context.Context, q querier, before, after Target) (ending []AccessRequest, reason string, err error) {
	changes := approvalsEndWith(before, after)
	if len(changes) == 0 && before.Approvers == after.Approvers {
		return nil, "", nil
	}
	approved, err := approvedFor(ctx, q, after)
	if err != nil {
		return nil, "", err
	}
	if len(changes) > 0 {
		return approved, "The target was changed (" + strings.Join(changes, ", ") + "), so access to it has to be approved again", nil
	}
	// Only the list of approvers is different. Approvals by people who are on the new list stay.
	for _, r := range approved {
		if r.ReviewerID == "" { // emergency access, or a target that needs no approval
			continue
		}
		people, err := signOffs(ctx, q, r.ID)
		if err != nil {
			return nil, "", err
		}
		stand := 0
		for _, p := range people {
			if IsPrincipalAllowed(after.Approvers, p.email, p.groups...) {
				stand++
			}
		}
		if stand < max(r.ApprovalsRequired, 1) {
			ending = append(ending, r)
		}
	}
	return ending, "The people who can approve access to the target were changed, so access to it has to be approved again", nil
}

// querier reads from the database, inside a transaction or not.
type querier interface {
	QueryContext(ctx context.Context, query string, args ...any) (*sql.Rows, error)
}

// approvedFor lists the open approvals for a target.
func approvedFor(ctx context.Context, q querier, t Target) (approved []AccessRequest, err error) {
	rows, err := q.QueryContext(ctx, `SELECT id, requester_email, reviewer_id, approvals_required FROM access_requests WHERE target_id = ? AND status = 'approved'`, t.ID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		r := AccessRequest{TargetID: t.ID, TargetName: t.Name}
		if err := rows.Scan(&r.ID, &r.RequesterEmail, &r.ReviewerID, &r.ApprovalsRequired); err != nil {
			return nil, err
		}
		approved = append(approved, r)
	}
	return approved, rows.Err()
}

func endApprovals(ctx context.Context, tx *sql.Tx, ending []AccessRequest, reason, now string) error {
	for _, r := range ending {
		if _, err := tx.ExecContext(ctx, `UPDATE access_requests SET status = 'revoked', revoked_at = ?, review_note = ? WHERE id = ? AND status = 'approved'`, now, reason, r.ID); err != nil {
			return err
		}
	}
	return nil
}

// forgetSignOffs takes back what people have approved on requests that still wait for someone else.
func forgetSignOffs(ctx context.Context, tx *sql.Tx, targetID string) error {
	if _, err := tx.ExecContext(ctx, `DELETE FROM request_approvals WHERE request_id IN (SELECT id FROM access_requests WHERE target_id = ? AND status = 'pending')`, targetID); err != nil {
		return err
	}
	_, err := tx.ExecContext(ctx, `UPDATE access_requests SET approvals_count = 0 WHERE target_id = ? AND status = 'pending'`, targetID)
	return err
}

// CredentialChanged ends the approvals of every target that uses a credential, because it now signs in to another
// account, or is about to be deleted. It runs inside the transaction that changes the credential. Afterwards the
// caller runs finish, which ends the open sessions.
func (s *Service) CredentialChanged(ctx context.Context, tx *sql.Tx, credentialID, what string) (ended int, finish func(ctx context.Context, actor *auth.User, clientIP string), err error) {
	rows, err := tx.QueryContext(ctx, `SELECT id, name, updated_at FROM targets WHERE credential_id = ?`, credentialID)
	if err != nil {
		return 0, nil, err
	}
	defer rows.Close()
	var targets []Target
	for rows.Next() {
		var t Target
		if err := rows.Scan(&t.ID, &t.Name, &t.UpdatedAt); err != nil {
			return 0, nil, err
		}
		targets = append(targets, t)
	}
	if err := rows.Err(); err != nil {
		return 0, nil, err
	}
	reason := "The credential of the target was changed (" + what + "), so access to it has to be approved again"
	var all []AccessRequest
	for _, t := range targets {
		approved, err := approvedFor(ctx, tx, t)
		if err != nil {
			return 0, nil, err
		}
		now := changeTime(t.UpdatedAt, s.nowUTC())
		if _, err := tx.ExecContext(ctx, `UPDATE targets SET updated_at = ? WHERE id = ?`, now, t.ID); err != nil { // so that a decision made just now is refused
			return 0, nil, err
		}
		if err := errors.Join(endApprovals(ctx, tx, approved, reason, now), forgetSignOffs(ctx, tx, t.ID)); err != nil {
			return 0, nil, err
		}
		all = append(all, approved...)
	}
	return len(all), func(ctx context.Context, actor *auth.User, clientIP string) {
		for _, r := range all {
			s.closeRevoked(context.WithoutCancel(ctx), actor, clientIP, r, reason)
		}
	}, nil
}

// closeRevoked ends the sessions of access that has been revoked, and logs it.
func (s *Service) closeRevoked(ctx context.Context, actor *auth.User, clientIP string, req AccessRequest, reason string) (killed int) {
	if s.terminator != nil {
		killed = s.terminator.KillByGrant(req.ID, actorEmail(actor), reason, false)
	}
	if s.certRevokeHook != nil {
		s.certRevokeHook(ctx, actor, clientIP, "", req.ID, "Auto-revoked on grant revocation: "+reason)
	}
	_, _ = s.db.ExecContext(ctx, `
		UPDATE pam_sessions
		SET status = 'killed', ended_at = ?, terminated_by = ?, termination_reason = ?
		WHERE grant_id = ? AND status = 'active'`,
		store.FormatTime(s.nowUTC()), actorEmail(actor), reason, req.ID,
	)
	if s.audit != nil {
		_, _ = s.audit.Record(ctx, audit.Entry{
			Action:     "access.revoked",
			Outcome:    "success",
			Severity:   "high",
			ActorID:    actorID(actor),
			ActorEmail: actorEmail(actor),
			ActorRole:  actorRole(actor),
			TargetID:   req.TargetID,
			TargetName: req.TargetName,
			GrantID:    req.ID,
			ClientIP:   clientIP,
			Reason:     reason,
			TicketRef:  req.TicketRef,
			Details:    map[string]any{"requester_email": req.RequesterEmail, "sessions_killed": killed},
		})
	}
	return killed
}

func targetCreated(actor *auth.User, clientIP string, t Target) audit.Entry {
	return audit.Entry{
		Action: "target.created", Outcome: "success", ActorID: actorID(actor), ActorEmail: actorEmail(actor), ActorRole: actorRole(actor),
		TargetID: t.ID, TargetName: t.Name, ClientIP: clientIP,
		Details: map[string]any{
			"protocol": string(t.Protocol), "environment": string(t.Environment), "eam_tier": t.EAMTier, "network_path": string(t.NetworkPath),
			"hostname": t.Hostname, "port": t.Port, "credential_id": t.CredentialID, "use_ssh_ca": t.UseSSHCA,
			"require_approval": t.RequireApproval, "approvals_required": t.ApprovalsRequired, "approvers": t.Approvers, "allowed_principals": t.AllowedPrincipals,
		},
	}
}

func targetUpdated(actor *auth.User, clientIP string, before, after Target, ended int) audit.Entry {
	changed, changes := changedTargetFields(before, after)
	return audit.Entry{
		Action: "target.updated", Outcome: "success", ActorID: actorID(actor), ActorEmail: actorEmail(actor), ActorRole: actorRole(actor),
		TargetID: after.ID, TargetName: after.Name, ClientIP: clientIP,
		Details: map[string]any{
			"protocol": string(after.Protocol), "eam_tier": after.EAMTier, "environment": string(after.Environment), "enabled": after.Enabled,
			"changed": changed, "changes": changes, "approvals_ended": ended,
		},
	}
}

// signOff is one person's approval of a request, with what is known about that person now.
type signOff struct {
	email      string
	groups     []string
	canApprove bool // the account is on, and has the role
}

func signOffs(ctx context.Context, q querier, requestID string) (people []signOff, err error) {
	rows, err := q.QueryContext(ctx, `
		SELECT u.email, u.idp_groups, u.enabled = 1 AND u.role IN ('approver', 'admin')
		FROM request_approvals a JOIN users u ON u.id = a.reviewer_id WHERE a.request_id = ?`, requestID)
	if err != nil {
		return nil, fmt.Errorf("read request approvals: %w", err)
	}
	defer rows.Close()
	for rows.Next() {
		var p signOff
		var raw string
		if err := rows.Scan(&p.email, &raw, &p.canApprove); err != nil {
			return nil, err
		}
		_ = json.Unmarshal([]byte(raw), &p.groups)
		people = append(people, p)
	}
	return people, rows.Err()
}

// standingApprovals counts the sign-offs on a request by people who could still give them.
func standingApprovals(ctx context.Context, tx *sql.Tx, requestID string, target Target) (n int, err error) {
	people, err := signOffs(ctx, tx, requestID)
	for _, p := range people {
		if p.canApprove && IsPrincipalAllowed(target.Approvers, p.email, p.groups...) {
			n++
		}
	}
	return n, err
}
