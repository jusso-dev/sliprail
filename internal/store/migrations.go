package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
)

type migration struct {
	version int
	name    string
	sql     string
}

var migrations = []migration{
	{
		version: 1,
		name:    "initial_schema",
		sql: `
CREATE TABLE IF NOT EXISTS users (
	id TEXT PRIMARY KEY,
	email TEXT NOT NULL UNIQUE,
	display_name TEXT NOT NULL,
	role TEXT NOT NULL CHECK (role IN ('operator', 'approver', 'auditor', 'admin')),
	auth_provider TEXT NOT NULL CHECK (auth_provider IN ('local', 'oidc')),
	external_subject TEXT NOT NULL DEFAULT '',
	tenant_id TEXT NOT NULL DEFAULT '',
	password_hash TEXT NOT NULL DEFAULT '',
	enabled INTEGER NOT NULL DEFAULT 1,
	created_at TEXT NOT NULL,
	updated_at TEXT NOT NULL,
	last_login_at TEXT NOT NULL DEFAULT ''
);

CREATE TABLE IF NOT EXISTS auth_sessions (
	token_hash TEXT PRIMARY KEY,
	user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
	auth_method TEXT NOT NULL,
	client_ip TEXT NOT NULL DEFAULT '',
	user_agent TEXT NOT NULL DEFAULT '',
	created_at TEXT NOT NULL,
	expires_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_auth_sessions_user ON auth_sessions(user_id);
CREATE INDEX IF NOT EXISTS idx_auth_sessions_expires ON auth_sessions(expires_at);

CREATE TABLE IF NOT EXISTS credentials (
	id TEXT PRIMARY KEY,
	name TEXT NOT NULL UNIQUE,
	provider TEXT NOT NULL CHECK (provider IN ('local', 'keyring', 'azure_key_vault')),
	kind TEXT NOT NULL CHECK (kind IN ('ssh_private_key', 'ssh_password', 'rdp_password', 'cloud_token', 'kube_token')),
	username TEXT NOT NULL DEFAULT '',
	external_ref TEXT NOT NULL DEFAULT '',
	fingerprint TEXT NOT NULL DEFAULT '',
	ciphertext BLOB,
	nonce BLOB,
	description TEXT NOT NULL DEFAULT '',
	created_by TEXT NOT NULL DEFAULT '',
	created_at TEXT NOT NULL,
	rotated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS targets (
	id TEXT PRIMARY KEY,
	name TEXT NOT NULL UNIQUE,
	protocol TEXT NOT NULL CHECK (protocol IN ('ssh', 'rdp', 'kubernetes', 'cloud_cli')),
	hostname TEXT NOT NULL,
	port INTEGER NOT NULL,
	description TEXT NOT NULL DEFAULT '',
	environment TEXT NOT NULL DEFAULT 'production' CHECK (environment IN ('production', 'staging', 'development')),
	eam_tier INTEGER NOT NULL DEFAULT 1 CHECK (eam_tier IN (0, 1, 2)),
	network_path TEXT NOT NULL DEFAULT 'direct' CHECK (network_path IN ('direct', 'blaktail')),
	blaktail_node TEXT NOT NULL DEFAULT '',
	blaktail_tags TEXT NOT NULL DEFAULT '[]',
	host_key_fingerprint TEXT NOT NULL DEFAULT '',
	credential_id TEXT REFERENCES credentials(id) ON DELETE SET NULL,
	max_duration_minutes INTEGER NOT NULL DEFAULT 60,
	require_approval INTEGER NOT NULL DEFAULT 1,
	require_ticket INTEGER NOT NULL DEFAULT 0,
	tags TEXT NOT NULL DEFAULT '[]',
	metadata_json TEXT NOT NULL DEFAULT '{}',
	enabled INTEGER NOT NULL DEFAULT 1,
	created_at TEXT NOT NULL,
	updated_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_targets_protocol ON targets(protocol);
CREATE INDEX IF NOT EXISTS idx_targets_eam_tier ON targets(eam_tier);

CREATE TABLE IF NOT EXISTS access_requests (
	id TEXT PRIMARY KEY,
	target_id TEXT NOT NULL REFERENCES targets(id) ON DELETE CASCADE,
	requester_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
	requester_email TEXT NOT NULL,
	duration_minutes INTEGER NOT NULL,
	reason TEXT NOT NULL,
	ticket_ref TEXT NOT NULL DEFAULT '',
	status TEXT NOT NULL CHECK (status IN ('pending', 'approved', 'denied', 'cancelled', 'expired', 'revoked')),
	reviewer_id TEXT NOT NULL DEFAULT '',
	reviewer_email TEXT NOT NULL DEFAULT '',
	review_note TEXT NOT NULL DEFAULT '',
	created_at TEXT NOT NULL,
	reviewed_at TEXT NOT NULL DEFAULT '',
	approved_at TEXT NOT NULL DEFAULT '',
	expires_at TEXT NOT NULL DEFAULT '',
	revoked_at TEXT NOT NULL DEFAULT ''
);
CREATE INDEX IF NOT EXISTS idx_access_requests_status ON access_requests(status);
CREATE INDEX IF NOT EXISTS idx_access_requests_requester ON access_requests(requester_id);
CREATE INDEX IF NOT EXISTS idx_access_requests_target ON access_requests(target_id);
CREATE INDEX IF NOT EXISTS idx_access_requests_expires ON access_requests(expires_at);

CREATE TABLE IF NOT EXISTS pam_sessions (
	id TEXT PRIMARY KEY,
	grant_id TEXT NOT NULL REFERENCES access_requests(id) ON DELETE CASCADE,
	target_id TEXT NOT NULL REFERENCES targets(id) ON DELETE CASCADE,
	target_name TEXT NOT NULL,
	protocol TEXT NOT NULL,
	user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
	user_email TEXT NOT NULL,
	client_ip TEXT NOT NULL DEFAULT '',
	status TEXT NOT NULL CHECK (status IN ('active', 'ended', 'killed', 'expired', 'failed')),
	host_key_fingerprint TEXT NOT NULL DEFAULT '',
	recording_path TEXT NOT NULL DEFAULT '',
	recording_sha256 TEXT NOT NULL DEFAULT '',
	recording_bytes INTEGER NOT NULL DEFAULT 0,
	command_count INTEGER NOT NULL DEFAULT 0,
	started_at TEXT NOT NULL,
	ended_at TEXT NOT NULL DEFAULT '',
	expires_at TEXT NOT NULL,
	terminated_by TEXT NOT NULL DEFAULT '',
	termination_reason TEXT NOT NULL DEFAULT ''
);
CREATE INDEX IF NOT EXISTS idx_pam_sessions_status ON pam_sessions(status);
CREATE INDEX IF NOT EXISTS idx_pam_sessions_grant ON pam_sessions(grant_id);
CREATE INDEX IF NOT EXISTS idx_pam_sessions_user ON pam_sessions(user_id);

CREATE TABLE IF NOT EXISTS session_commands (
	id INTEGER PRIMARY KEY AUTOINCREMENT,
	session_id TEXT NOT NULL REFERENCES pam_sessions(id) ON DELETE CASCADE,
	seq INTEGER NOT NULL,
	elapsed_seconds REAL NOT NULL,
	command TEXT NOT NULL,
	redacted INTEGER NOT NULL DEFAULT 0,
	recorded_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_session_commands_session ON session_commands(session_id, seq);

CREATE TABLE IF NOT EXISTS audit_events (
	seq INTEGER PRIMARY KEY,
	event_id TEXT NOT NULL UNIQUE,
	timestamp TEXT NOT NULL,
	action TEXT NOT NULL,
	outcome TEXT NOT NULL CHECK (outcome IN ('success', 'denied', 'refused', 'failed')),
	severity TEXT NOT NULL CHECK (severity IN ('info', 'low', 'medium', 'high', 'critical')),
	actor_id TEXT NOT NULL DEFAULT '',
	actor_email TEXT NOT NULL DEFAULT '',
	actor_role TEXT NOT NULL DEFAULT '',
	target_id TEXT NOT NULL DEFAULT '',
	target_name TEXT NOT NULL DEFAULT '',
	session_id TEXT NOT NULL DEFAULT '',
	grant_id TEXT NOT NULL DEFAULT '',
	client_ip TEXT NOT NULL DEFAULT '',
	reason TEXT NOT NULL DEFAULT '',
	ticket_ref TEXT NOT NULL DEFAULT '',
	details_json TEXT NOT NULL DEFAULT '{}',
	prev_hash TEXT NOT NULL,
	event_hash TEXT NOT NULL UNIQUE,
	hmac_sig TEXT NOT NULL DEFAULT ''
);
CREATE INDEX IF NOT EXISTS idx_audit_events_timestamp ON audit_events(timestamp);
CREATE INDEX IF NOT EXISTS idx_audit_events_action ON audit_events(action);
CREATE INDEX IF NOT EXISTS idx_audit_events_actor ON audit_events(actor_email);
CREATE INDEX IF NOT EXISTS idx_audit_events_session ON audit_events(session_id);
`,
	},
	{
		version: 2,
		name:    "dual_approval_and_break_glass",
		sql: `
ALTER TABLE targets ADD COLUMN approvals_required INTEGER NOT NULL DEFAULT 1;
ALTER TABLE targets ADD COLUMN allow_break_glass INTEGER NOT NULL DEFAULT 1;

ALTER TABLE access_requests ADD COLUMN approvals_required INTEGER NOT NULL DEFAULT 1;
ALTER TABLE access_requests ADD COLUMN approvals_count INTEGER NOT NULL DEFAULT 0;
ALTER TABLE access_requests ADD COLUMN is_break_glass INTEGER NOT NULL DEFAULT 0;
ALTER TABLE access_requests ADD COLUMN break_glass_reviewed_at TEXT NOT NULL DEFAULT '';
ALTER TABLE access_requests ADD COLUMN break_glass_reviewed_by TEXT NOT NULL DEFAULT '';
ALTER TABLE access_requests ADD COLUMN break_glass_review_note TEXT NOT NULL DEFAULT '';

CREATE TABLE IF NOT EXISTS request_approvals (
	id TEXT PRIMARY KEY,
	request_id TEXT NOT NULL REFERENCES access_requests(id) ON DELETE CASCADE,
	reviewer_id TEXT NOT NULL,
	reviewer_email TEXT NOT NULL,
	note TEXT NOT NULL DEFAULT '',
	approved_at TEXT NOT NULL,
	UNIQUE(request_id, reviewer_id)
);
CREATE INDEX IF NOT EXISTS idx_request_approvals_req ON request_approvals(request_id);
`,
	},
	{
		version: 3,
		name:    "command_alerts_and_session_flags",
		sql: `
ALTER TABLE session_commands ADD COLUMN flagged INTEGER NOT NULL DEFAULT 0;
ALTER TABLE session_commands ADD COLUMN flag_reason TEXT NOT NULL DEFAULT '';
ALTER TABLE pam_sessions ADD COLUMN flagged_command_count INTEGER NOT NULL DEFAULT 0;
`,
	},
	{
		version: 4,
		name:    "ssh_user_ca",
		sql: `
CREATE TABLE IF NOT EXISTS ssh_ca_keys (
	id TEXT PRIMARY KEY,
	public_key TEXT NOT NULL,
	fingerprint TEXT NOT NULL,
	ciphertext BLOB NOT NULL,
	nonce BLOB NOT NULL,
	serial_counter INTEGER NOT NULL DEFAULT 0,
	created_at TEXT NOT NULL,
	rotated_at TEXT NOT NULL
);

ALTER TABLE targets ADD COLUMN use_ssh_ca INTEGER NOT NULL DEFAULT 0;
ALTER TABLE targets ADD COLUMN ssh_cert_principal TEXT NOT NULL DEFAULT '';
`,
	},
	{
		version: 5,
		name:    "system_settings_and_emergency_freeze",
		sql: `
CREATE TABLE IF NOT EXISTS system_settings (
	key TEXT PRIMARY KEY,
	value_json TEXT NOT NULL,
	updated_by TEXT NOT NULL DEFAULT '',
	updated_at TEXT NOT NULL
);
`,
	},
	{
		version: 6,
		name:    "user_totp_mfa",
		sql: `
ALTER TABLE users ADD COLUMN totp_enabled INTEGER NOT NULL DEFAULT 0;
ALTER TABLE users ADD COLUMN totp_secret_ct BLOB;
ALTER TABLE users ADD COLUMN totp_secret_nonce BLOB;
ALTER TABLE users ADD COLUMN totp_last_step INTEGER NOT NULL DEFAULT 0;
`,
	},
	{
		version: 7,
		name:    "custom_command_policies",
		sql: `
CREATE TABLE IF NOT EXISTS command_policies (
	id TEXT PRIMARY KEY,
	name TEXT NOT NULL UNIQUE,
	pattern TEXT NOT NULL,
	action TEXT NOT NULL CHECK (action IN ('alert', 'kill')),
	reason TEXT NOT NULL,
	max_eam_tier INTEGER NOT NULL DEFAULT 2 CHECK (max_eam_tier IN (0, 1, 2)),
	enabled INTEGER NOT NULL DEFAULT 1,
	created_by TEXT NOT NULL DEFAULT '',
	created_at TEXT NOT NULL
);
`,
	},
	{
		version: 8,
		name:    "target_maintenance_windows",
		sql: `
ALTER TABLE targets ADD COLUMN allowed_days TEXT NOT NULL DEFAULT '';
ALTER TABLE targets ADD COLUMN window_start TEXT NOT NULL DEFAULT '';
ALTER TABLE targets ADD COLUMN window_end TEXT NOT NULL DEFAULT '';
ALTER TABLE targets ADD COLUMN window_timezone TEXT NOT NULL DEFAULT 'Australia/Sydney';
`,
	},
	{
		version: 9,
		name:    "scoped_automation_api_tokens",
		sql: `
CREATE TABLE IF NOT EXISTS api_tokens (
	id TEXT PRIMARY KEY,
	name TEXT NOT NULL,
	prefix TEXT NOT NULL,
	token_hash TEXT NOT NULL UNIQUE,
	scopes TEXT NOT NULL,
	created_by_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
	created_by_email TEXT NOT NULL,
	created_at TEXT NOT NULL,
	expires_at TEXT NOT NULL,
	last_used_at TEXT NOT NULL DEFAULT '',
	revoked_at TEXT NOT NULL DEFAULT ''
);
CREATE INDEX IF NOT EXISTS idx_api_tokens_hash ON api_tokens(token_hash);
`,
	},
	{
		version: 10,
		name:    "exclusive_target_lock_and_session_notes",
		sql: `
ALTER TABLE targets ADD COLUMN exclusive_session INTEGER NOT NULL DEFAULT 0;

CREATE TABLE IF NOT EXISTS session_notes (
	id TEXT PRIMARY KEY,
	session_id TEXT NOT NULL REFERENCES pam_sessions(id) ON DELETE CASCADE,
	author_id TEXT NOT NULL,
	author_email TEXT NOT NULL,
	author_role TEXT NOT NULL,
	note TEXT NOT NULL,
	created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_session_notes_session ON session_notes(session_id, created_at);
`,
	},
	{
		version: 11,
		name:    "target_cidr_allowlists",
		sql: `
ALTER TABLE targets ADD COLUMN allowed_cidrs TEXT NOT NULL DEFAULT '';
`,
	},
	{
		version: 12,
		name:    "target_principal_allowlists",
		sql: `
ALTER TABLE targets ADD COLUMN allowed_principals TEXT NOT NULL DEFAULT '';
`,
	},
	{
		version: 13,
		name:    "scheduled_access_request_start",
		sql: `
ALTER TABLE access_requests ADD COLUMN starts_at TEXT NOT NULL DEFAULT '';
`,
	},
	{
		version: 14,
		name:    "user_account_lockout",
		sql: `
ALTER TABLE users ADD COLUMN failed_login_count INTEGER NOT NULL DEFAULT 0;
ALTER TABLE users ADD COLUMN locked_until TEXT NOT NULL DEFAULT '';
`,
	},
	{
		version: 15,
		name:    "target_idle_timeout",
		sql: `
ALTER TABLE targets ADD COLUMN idle_timeout_minutes INTEGER NOT NULL DEFAULT 0;
`,
	},
	{
		version: 16,
		name:    "ssh_ca_revocations",
		sql: `
CREATE TABLE IF NOT EXISTS ssh_ca_revocations (
	serial INTEGER PRIMARY KEY,
	key_id TEXT NOT NULL DEFAULT '',
	reason TEXT NOT NULL DEFAULT '',
	revoked_by TEXT NOT NULL,
	revoked_at TEXT NOT NULL
);
`,
	},
	{
		version: 17,
		name:    "access_revalidation_and_inactivity",
		// access_validated_at stays empty for existing accounts, which are then measured from created_at.
		sql: `
ALTER TABLE users ADD COLUMN access_validated_at TEXT NOT NULL DEFAULT '';
ALTER TABLE users ADD COLUMN access_validated_by TEXT NOT NULL DEFAULT '';
ALTER TABLE users ADD COLUMN access_validation_note TEXT NOT NULL DEFAULT '';
ALTER TABLE users ADD COLUMN disabled_reason TEXT NOT NULL DEFAULT '';
`,
	},
	{
		version: 18,
		name:    "auth_session_activity",
		sql: `
ALTER TABLE auth_sessions ADD COLUMN last_active_at TEXT NOT NULL DEFAULT '';
UPDATE auth_sessions SET last_active_at = created_at;
`,
	},
	{
		version: 19,
		name:    "keep_history_of_deleted_targets",
		sql: `
ALTER TABLE targets ADD COLUMN deleted_at TEXT NOT NULL DEFAULT '';
`,
	},
	{
		version: 20,
		name:    "index_requests_and_sessions_by_time",
		sql: `
CREATE INDEX IF NOT EXISTS idx_access_requests_created ON access_requests(created_at);
CREATE INDEX IF NOT EXISTS idx_pam_sessions_started ON pam_sessions(started_at);
`,
	},
	{
		version: 21,
		name:    "limit_credentials_to_hosts",
		sql:     `ALTER TABLE credentials ADD COLUMN allowed_hosts TEXT NOT NULL DEFAULT '';`,
	},
	{
		version: 22,
		name:    "approvers_per_target_and_identity_provider_groups",
		sql: `
ALTER TABLE targets ADD COLUMN approvers TEXT NOT NULL DEFAULT '';
ALTER TABLE users ADD COLUMN idp_groups TEXT NOT NULL DEFAULT '[]';
`,
	},
	{
		version: 23,
		name:    "remind_approvers_once",
		sql:     `ALTER TABLE access_requests ADD COLUMN reminded_at TEXT NOT NULL DEFAULT '';`,
	},
	{
		version: 24,
		name:    "keys_of_encrypted_recordings",
		sql:     `ALTER TABLE pam_sessions ADD COLUMN recording_key TEXT NOT NULL DEFAULT '';`,
	},
}

// ErrNewerDatabase refuses a database that a newer version of Sliprail has changed. This program does not know what
// those changes mean, so it could do harm.
var ErrNewerDatabase = errors.New("a newer version of Sliprail has updated this database, so use that version, or restore the backup from before the upgrade")

func (s *Store) checkVersion(ctx context.Context) error {
	var version int
	if err := s.db.QueryRowContext(ctx, `SELECT COALESCE(MAX(version), 0) FROM schema_migrations`).Scan(&version); err != nil {
		return fmt.Errorf("read the version of the database: %w", err)
	}
	if known := migrations[len(migrations)-1].version; version > known {
		return fmt.Errorf("%w (it has version %d, and this program knows %d)", ErrNewerDatabase, version, known)
	}
	return nil
}

// Migrate applies all pending schema migrations transactionally.
func (s *Store) Migrate(ctx context.Context) error {
	if _, err := s.db.ExecContext(ctx, `
		CREATE TABLE IF NOT EXISTS schema_migrations (
			version INTEGER PRIMARY KEY,
			name TEXT NOT NULL,
			applied_at TEXT NOT NULL
		);
	`); err != nil {
		return fmt.Errorf("create schema_migrations table: %w", err)
	}

	if err := s.checkVersion(ctx); err != nil {
		return err
	}
	for _, m := range migrations {
		var exists int
		err := s.db.QueryRowContext(ctx, `SELECT 1 FROM schema_migrations WHERE version = ?`, m.version).Scan(&exists)
		if err == nil {
			continue
		}
		if err != sql.ErrNoRows {
			return fmt.Errorf("check migration %d: %w", m.version, err)
		}

		tx, err := s.db.BeginTx(ctx, nil)
		if err != nil {
			return fmt.Errorf("begin migration %d: %w", m.version, err)
		}
		if _, err := tx.ExecContext(ctx, m.sql); err != nil {
			_ = tx.Rollback()
			return fmt.Errorf("execute migration %d (%s): %w", m.version, m.name, err)
		}
		if _, err := tx.ExecContext(ctx,
			`INSERT INTO schema_migrations (version, name, applied_at) VALUES (?, ?, ?)`,
			m.version, m.name, FormatTime(NowUTC()),
		); err != nil {
			_ = tx.Rollback()
			return fmt.Errorf("record migration %d: %w", m.version, err)
		}
		if err := tx.Commit(); err != nil {
			return fmt.Errorf("commit migration %d: %w", m.version, err)
		}
	}
	return nil
}
