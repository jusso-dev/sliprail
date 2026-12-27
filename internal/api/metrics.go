package api

import (
	"context"
	"crypto/subtle"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/jusso-dev/sliprail/internal/auth"
	"github.com/jusso-dev/sliprail/internal/config"
	"github.com/jusso-dev/sliprail/internal/store"
)

// integrityMaxAge is how old the last check of the database file may be.
const integrityMaxAge = 15 * time.Minute

// handleMetrics exposes Sliprail operational and compliance metrics in Prometheus text exposition format (0.0.4).
// Access requires either a matching SLIPRAIL_METRICS_TOKEN Bearer token or an authenticated admin/auditor session.
func (s *Server) handleMetrics(w http.ResponseWriter, r *http.Request) {
	if !s.authoriseMetricsRequest(w, r) {
		return
	}

	ctx := r.Context()
	db := s.Store.Reader()

	var b strings.Builder
	b.Grow(2048)

	b.WriteString("# HELP sliprail_info Build and deployment metadata for this Sliprail instance.\n")
	b.WriteString("# TYPE sliprail_info gauge\n")
	fmt.Fprintf(&b, "sliprail_info{version=\"%s\",auth_mode=\"%s\",data_residency=\"%s\"} 1\n",
		escapePromLabel(config.Version), escapePromLabel(string(s.Cfg.AuthMode)), escapePromLabel(s.Cfg.DataResidency))

	// Targets grouped by protocol and EAM tier.
	b.WriteString("# HELP sliprail_targets_total Registered privileged targets by protocol and EAM tier.\n")
	b.WriteString("# TYPE sliprail_targets_total gauge\n")
	if rows, err := db.QueryContext(ctx, `SELECT protocol, eam_tier, COUNT(*) FROM targets WHERE deleted_at = '' GROUP BY protocol, eam_tier ORDER BY protocol, eam_tier`); err == nil {
		for rows.Next() {
			var proto string
			var tier, cnt int
			if rows.Scan(&proto, &tier, &cnt) == nil {
				fmt.Fprintf(&b, "sliprail_targets_total{protocol=\"%s\",eam_tier=\"%d\"} %d\n", escapePromLabel(proto), tier, cnt)
			}
		}
		rows.Close()
	}

	// Credentials grouped by vault provider.
	b.WriteString("# HELP sliprail_credentials_total Managed credentials by vault provider.\n")
	b.WriteString("# TYPE sliprail_credentials_total gauge\n")
	if rows, err := db.QueryContext(ctx, `SELECT provider, COUNT(*) FROM credentials GROUP BY provider ORDER BY provider`); err == nil {
		for rows.Next() {
			var prov string
			var cnt int
			if rows.Scan(&prov, &cnt) == nil {
				fmt.Fprintf(&b, "sliprail_credentials_total{provider=\"%s\"} %d\n", escapePromLabel(prov), cnt)
			}
		}
		rows.Close()
	}

	maxAgeDays := s.Cfg.CredentialMaxAgeDays
	if maxAgeDays <= 0 {
		maxAgeDays = 90
	}
	staleCutoff := store.FormatTime(store.NowUTC().Add(-time.Duration(maxAgeDays) * 24 * time.Hour))
	var staleCreds int
	_ = db.QueryRowContext(ctx, `SELECT COUNT(*) FROM credentials WHERE rotated_at != '' AND rotated_at < ?`, staleCutoff).Scan(&staleCreds)
	b.WriteString("# HELP sliprail_credentials_stale_total Vaulted credentials whose rotation age exceeds SLIPRAIL_CREDENTIAL_MAX_AGE_DAYS.\n")
	b.WriteString("# TYPE sliprail_credentials_stale_total gauge\n")
	fmt.Fprintf(&b, "sliprail_credentials_stale_total %d\n", staleCreds)

	// Access requests grouped by status.
	b.WriteString("# HELP sliprail_requests_total JIT access requests by status.\n")
	b.WriteString("# TYPE sliprail_requests_total gauge\n")
	if rows, err := db.QueryContext(ctx, `SELECT status, COUNT(*) FROM access_requests GROUP BY status ORDER BY status`); err == nil {
		for rows.Next() {
			var status string
			var cnt int
			if rows.Scan(&status, &cnt) == nil {
				fmt.Fprintf(&b, "sliprail_requests_total{status=\"%s\"} %d\n", escapePromLabel(status), cnt)
			}
		}
		rows.Close()
	}

	var unreviewedBG int
	_ = db.QueryRowContext(ctx, `SELECT COUNT(*) FROM access_requests WHERE is_break_glass = 1 AND break_glass_reviewed_at = ''`).Scan(&unreviewedBG)
	b.WriteString("# HELP sliprail_break_glass_unreviewed_total Emergency break-glass invocations awaiting independent post-hoc review.\n")
	b.WriteString("# TYPE sliprail_break_glass_unreviewed_total gauge\n")
	fmt.Fprintf(&b, "sliprail_break_glass_unreviewed_total %d\n", unreviewedBG)

	overdueCutoff := store.FormatTime(store.NowUTC().Add(-30 * time.Minute))
	var overduePending int
	_ = db.QueryRowContext(ctx, `SELECT COUNT(*) FROM access_requests WHERE status = 'pending' AND created_at <= ?`, overdueCutoff).Scan(&overduePending)
	b.WriteString("# HELP sliprail_requests_pending_overdue_total Pending JIT access requests waiting longer than the 30-minute approval SLA.\n")
	b.WriteString("# TYPE sliprail_requests_pending_overdue_total gauge\n")
	fmt.Fprintf(&b, "sliprail_requests_pending_overdue_total %d\n", overduePending)

	// Sessions grouped by status + explicit active gauge.
	b.WriteString("# HELP sliprail_sessions_total Brokered privileged sessions by lifecycle status.\n")
	b.WriteString("# TYPE sliprail_sessions_total gauge\n")
	activeSessions := 0
	if rows, err := db.QueryContext(ctx, `SELECT status, COUNT(*) FROM pam_sessions GROUP BY status ORDER BY status`); err == nil {
		for rows.Next() {
			var status string
			var cnt int
			if rows.Scan(&status, &cnt) == nil {
				fmt.Fprintf(&b, "sliprail_sessions_total{status=\"%s\"} %d\n", escapePromLabel(status), cnt)
				if status == "active" {
					activeSessions = cnt
				}
			}
		}
		rows.Close()
	}
	b.WriteString("# HELP sliprail_sessions_active Currently active privileged sessions.\n")
	b.WriteString("# TYPE sliprail_sessions_active gauge\n")
	fmt.Fprintf(&b, "sliprail_sessions_active %d\n", activeSessions)
	b.WriteString("# HELP sliprail_sessions_limit_global Configured global concurrent session ceiling (0 = unlimited).\n")
	b.WriteString("# TYPE sliprail_sessions_limit_global gauge\n")
	fmt.Fprintf(&b, "sliprail_sessions_limit_global %d\n", s.Cfg.MaxConcurrentSessions)
	b.WriteString("# HELP sliprail_sessions_limit_per_user Configured per-operator concurrent session ceiling (0 = unlimited).\n")
	b.WriteString("# TYPE sliprail_sessions_limit_per_user gauge\n")
	fmt.Fprintf(&b, "sliprail_sessions_limit_per_user %d\n", s.Cfg.MaxUserSessions)

	recStorage := s.recordings.get(s.Cfg.RecordingsDir, time.Now())
	b.WriteString("# HELP sliprail_recordings_files_total Number of recorded session files stored onshore.\n")
	b.WriteString("# TYPE sliprail_recordings_files_total gauge\n")
	fmt.Fprintf(&b, "sliprail_recordings_files_total %d\n", recStorage.FileCount)
	b.WriteString("# HELP sliprail_recordings_bytes_total Total disk space consumed by onshore session recordings in bytes.\n")
	b.WriteString("# TYPE sliprail_recordings_bytes_total gauge\n")
	fmt.Fprintf(&b, "sliprail_recordings_bytes_total %d\n", recStorage.TotalBytes)

	var totalCmds, flaggedCmds int
	_ = db.QueryRowContext(ctx, `SELECT COUNT(*), COALESCE(SUM(flagged), 0) FROM session_commands`).Scan(&totalCmds, &flaggedCmds)
	b.WriteString("# HELP sliprail_disk_free_bytes Space left on the disk with the database or the recordings, in bytes.\n")
	b.WriteString("# TYPE sliprail_disk_free_bytes gauge\n")
	for _, folder := range s.dataFolders() {
		if free, known := store.FreeSpace(folder.path); known {
			fmt.Fprintf(&b, "sliprail_disk_free_bytes{folder=\"%s\"} %d\n", folder.name, free)
		}
	}
	b.WriteString("# HELP sliprail_commands_total Total audited SSH commands recorded across sessions.\n")
	b.WriteString("# TYPE sliprail_commands_total counter\n")
	fmt.Fprintf(&b, "sliprail_commands_total %d\n", totalCmds)
	b.WriteString("# HELP sliprail_commands_flagged_total Audited SSH commands flagged by high-risk command guardrails.\n")
	b.WriteString("# TYPE sliprail_commands_flagged_total counter\n")
	fmt.Fprintf(&b, "sliprail_commands_flagged_total %d\n", flaggedCmds)

	// Audit ledger integrity and SIEM sink delivery health.
	var (
		chainValid       int
		auditEventsTotal int64
		lastVerifiedUnix int64
		sinkConfigured   int
		sinkHealthy      int
		sinkDelivered    int64
		sinkFailed       int64
		sinkDropped      int64
		sinkWaiting      int64
	)
	if s.Audit != nil {
		if chain, chainErr := s.Audit.Status(ctx); chainErr == nil {
			auditEventsTotal = int64(chain.TotalEvents)
			if chain.Valid {
				chainValid = 1
			}
		}
		if _, ts, ok := s.Audit.LastVerification(); ok {
			lastVerifiedUnix = ts.Unix()
		}
		sink := s.Audit.SinkHealth()
		sinkConfigured = boolGauge(sink.Configured)
		sinkHealthy = boolGauge(sink.Healthy)
		sinkDelivered = sink.DeliveredCount
		sinkFailed = sink.FailedCount
		sinkDropped, sinkWaiting = sink.DroppedCount, sink.WaitingCount
	}
	b.WriteString("# HELP sliprail_audit_events_total Total hash-chained audit events stored in SQLite.\n")
	b.WriteString("# TYPE sliprail_audit_events_total counter\n")
	fmt.Fprintf(&b, "sliprail_audit_events_total %d\n", auditEventsTotal)
	b.WriteString("# HELP sliprail_audit_chain_valid Cryptographic audit hash-chain integrity status (1 = intact, 0 = broken).\n")
	b.WriteString("# TYPE sliprail_audit_chain_valid gauge\n")
	fmt.Fprintf(&b, "sliprail_audit_chain_valid %d\n", chainValid)
	b.WriteString("# HELP sliprail_audit_last_verified_timestamp_seconds Unix timestamp of the most recent cryptographic audit hash-chain verification.\n")
	b.WriteString("# TYPE sliprail_audit_last_verified_timestamp_seconds gauge\n")
	fmt.Fprintf(&b, "sliprail_audit_last_verified_timestamp_seconds %d\n", lastVerifiedUnix)

	b.WriteString("# HELP sliprail_audit_sink_configured Whether an external SIEM HTTP sink is configured (1 = yes, 0 = no).\n")
	b.WriteString("# TYPE sliprail_audit_sink_configured gauge\n")
	fmt.Fprintf(&b, "sliprail_audit_sink_configured %d\n", sinkConfigured)
	b.WriteString("# HELP sliprail_audit_sink_healthy Whether the external SIEM HTTP sink is healthy (1 = healthy, 0 = degraded).\n")
	b.WriteString("# TYPE sliprail_audit_sink_healthy gauge\n")
	fmt.Fprintf(&b, "sliprail_audit_sink_healthy %d\n", sinkHealthy)
	b.WriteString("# HELP sliprail_audit_sink_delivered_total Audit events that the SIEM has taken since the server started.\n")
	b.WriteString("# TYPE sliprail_audit_sink_delivered_total counter\n")
	fmt.Fprintf(&b, "sliprail_audit_sink_delivered_total %d\n", sinkDelivered)
	b.WriteString("# HELP sliprail_audit_sink_failed_total Attempts to send audit events to the SIEM that failed. They are sent again.\n")
	b.WriteString("# TYPE sliprail_audit_sink_failed_total counter\n")
	fmt.Fprintf(&b, "sliprail_audit_sink_failed_total %d\n", sinkFailed)
	b.WriteString("# HELP sliprail_audit_sink_dropped_total Audit events that the SIEM refused, although it took later ones.\n")
	b.WriteString("# TYPE sliprail_audit_sink_dropped_total counter\n")
	fmt.Fprintf(&b, "sliprail_audit_sink_dropped_total %d\n", sinkDropped)
	b.WriteString("# HELP sliprail_audit_sink_waiting Audit events that the SIEM does not have yet.\n")
	b.WriteString("# TYPE sliprail_audit_sink_waiting gauge\n")
	fmt.Fprintf(&b, "sliprail_audit_sink_waiting %d\n", sinkWaiting)

	systemFrozen := 0
	if s.PAM != nil {
		// Fail closed: report frozen=1 if emergency freeze state cannot be read cleanly.
		if freezeState, fErr := s.PAM.GetFreezeState(ctx); fErr != nil || freezeState.Frozen {
			systemFrozen = 1
		}
	}
	b.WriteString("# HELP sliprail_system_frozen Whether the global emergency privileged access freeze is active (1 = frozen, 0 = normal).\n")
	b.WriteString("# TYPE sliprail_system_frozen gauge\n")
	fmt.Fprintf(&b, "sliprail_system_frozen %d\n", systemFrozen)

	nowTS := store.FormatTime(store.NowUTC())
	var lockedAccounts, revokedSSHCerts, sshCAInit int
	var sshCACertsIssued int64
	_ = db.QueryRowContext(ctx, `SELECT COUNT(*) FROM users WHERE locked_until != '' AND locked_until > ?`, nowTS).Scan(&lockedAccounts)
	_ = db.QueryRowContext(ctx, `SELECT COUNT(*) FROM ssh_ca_revocations`).Scan(&revokedSSHCerts)
	if err := db.QueryRowContext(ctx, `SELECT serial_counter FROM ssh_ca_keys WHERE id = 'user_ca'`).Scan(&sshCACertsIssued); err == nil {
		sshCAInit = 1
	}
	b.WriteString("# HELP sliprail_accounts_locked_total Local user accounts currently locked due to repeated failed sign-ins.\n")
	b.WriteString("# TYPE sliprail_accounts_locked_total gauge\n")
	fmt.Fprintf(&b, "sliprail_accounts_locked_total %d\n", lockedAccounts)
	b.WriteString("# HELP sliprail_ssh_ca_initialised Whether Sliprail's ephemeral OpenSSH User CA is initialised (1 = yes, 0 = no).\n")
	b.WriteString("# TYPE sliprail_ssh_ca_initialised gauge\n")
	fmt.Fprintf(&b, "sliprail_ssh_ca_initialised %d\n", sshCAInit)
	b.WriteString("# HELP sliprail_ssh_ca_certs_issued_total Cumulative ephemeral OpenSSH User CA certificates minted.\n")
	b.WriteString("# TYPE sliprail_ssh_ca_certs_issued_total counter\n")
	fmt.Fprintf(&b, "sliprail_ssh_ca_certs_issued_total %d\n", sshCACertsIssued)
	b.WriteString("# HELP sliprail_ssh_ca_revoked_certs_total Ephemeral OpenSSH User CA certificate serials revoked in the KRL.\n")
	b.WriteString("# TYPE sliprail_ssh_ca_revoked_certs_total gauge\n")
	fmt.Fprintf(&b, "sliprail_ssh_ca_revoked_certs_total %d\n", revokedSSHCerts)

	if dbStats, err := s.Store.Sizes(ctx, s.Cfg.DBPath); err == nil {
		b.WriteString("# HELP sliprail_db_schema_version Applied Sliprail SQLite database schema migration version.\n")
		b.WriteString("# TYPE sliprail_db_schema_version gauge\n")
		fmt.Fprintf(&b, "sliprail_db_schema_version %d\n", dbStats.SchemaVersion)
		b.WriteString("# HELP sliprail_db_bytes On-disk size of the Sliprail SQLite database file in bytes.\n")
		b.WriteString("# TYPE sliprail_db_bytes gauge\n")
		fmt.Fprintf(&b, "sliprail_db_bytes %d\n", dbStats.DBBytes)
		b.WriteString("# HELP sliprail_db_wal_bytes On-disk size of the SQLite write-ahead log (WAL) sidecar file in bytes.\n")
		b.WriteString("# TYPE sliprail_db_wal_bytes gauge\n")
		fmt.Fprintf(&b, "sliprail_db_wal_bytes %d\n", dbStats.WALBytes)
	}
	// The check reads the whole file. Until the first one has ended, there is nothing to report.
	wait, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	if known, err := s.Store.Integrity(wait, integrityMaxAge); known {
		b.WriteString("# HELP sliprail_db_integrity_ok SQLite PRAGMA quick_check integrity status, at most 15 minutes old (1 = ok, 0 = failed).\n")
		b.WriteString("# TYPE sliprail_db_integrity_ok gauge\n")
		fmt.Fprintf(&b, "sliprail_db_integrity_ok %d\n", boolGauge(err == nil))
	}

	w.Header().Set("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Pragma", "no-cache")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write([]byte(b.String()))
}

func (s *Server) authoriseMetricsRequest(w http.ResponseWriter, r *http.Request) bool {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Pragma", "no-cache")
	if s.Cfg.MetricsToken != "" {
		authz := strings.TrimSpace(r.Header.Get("Authorization"))
		if len(authz) > 7 && strings.EqualFold(authz[:7], "bearer ") {
			presented := strings.TrimSpace(authz[7:])
			if subtle.ConstantTimeCompare([]byte(presented), []byte(s.Cfg.MetricsToken)) == 1 {
				return true
			}
			w.Header().Set("WWW-Authenticate", `Bearer realm="sliprail-metrics"`)
			WriteError(w, http.StatusUnauthorized, "invalid metrics bearer token")
			return false
		}
	}

	rawToken := auth.ExtractSessionToken(r)
	if rawToken == "" {
		w.Header().Set("WWW-Authenticate", `Bearer realm="sliprail-metrics"`)
		WriteError(w, http.StatusUnauthorized, "authentication required for /metrics")
		return false
	}
	user, err := s.Auth.AuthenticateSession(r.Context(), rawToken)
	if err != nil {
		w.Header().Set("WWW-Authenticate", `Bearer realm="sliprail-metrics"`)
		WriteError(w, http.StatusUnauthorized, "authentication required for /metrics")
		return false
	}
	if !user.HasAnyRole(auth.RoleAdmin, auth.RoleAuditor) {
		WriteError(w, http.StatusForbidden, "admin or auditor role required for /metrics")
		return false
	}
	return true
}

func boolGauge(v bool) int {
	if v {
		return 1
	}
	return 0
}

// escapePromLabel escapes a Prometheus text exposition 0.0.4 label value (\\, \", \n)
// and strips C0/DEL control characters while preserving valid UTF-8.
func escapePromLabel(s string) string {
	var b strings.Builder
	b.Grow(len(s))
	for _, r := range s {
		switch {
		case r == '\\':
			b.WriteString(`\\`)
		case r == '"':
			b.WriteString(`\"`)
		case r == '\n':
			b.WriteString(`\n`)
		case r < 0x20 || r == 0x7f:
			// Drop raw control characters (including \r and \x00) to protect scrape parsers.
		default:
			b.WriteRune(r)
		}
	}
	return b.String()
}
