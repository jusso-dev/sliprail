package compliance

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/jusso-dev/sliprail/internal/api"
	"github.com/jusso-dev/sliprail/internal/audit"
	"github.com/jusso-dev/sliprail/internal/auth"
	"github.com/jusso-dev/sliprail/internal/config"
	"github.com/jusso-dev/sliprail/internal/pam"
	"github.com/jusso-dev/sliprail/internal/store"
)

// PostureCheck represents a single sovereign security posture or infrastructure check.
type PostureCheck struct {
	ID             string `json:"id"`
	Status         string `json:"status"` // pass | warn | fail
	Summary        string `json:"summary"`
	Recommendation string `json:"recommendation,omitempty"`
}

// PostureReport summarises all diagnostic checks shared by `sliprail doctor` and `GET /api/v1/compliance/posture`.
type PostureReport struct {
	CheckedAt     string         `json:"checked_at"`
	Version       string         `json:"version"`
	Organisation  string         `json:"organisation,omitempty"`
	DataResidency string         `json:"data_residency,omitempty"`
	DBPath        string         `json:"db_path"`
	Passed        int            `json:"passed"`
	Warnings      int            `json:"warnings"`
	Failures      int            `json:"failures"`
	OverallStatus string         `json:"overall_status"` // pass | warn | fail
	Checks        []PostureCheck `json:"checks"`
}

// EvaluatePosture runs Sliprail's sovereign security posture, storage hygiene, and cryptographic
// integrity checks. When liveStore is nil (offline CLI mode), dbPath is opened strictly read-only.
func EvaluatePosture(ctx context.Context, cfg *config.Config, cfgErr error, liveStore *store.Store, dbOverride, recOverride string) PostureReport {
	report := PostureReport{
		CheckedAt: store.FormatTime(store.NowUTC()),
		Version:   config.Version,
		Checks:    make([]PostureCheck, 0, 20),
	}

	add := func(c PostureCheck) {
		switch c.Status {
		case "pass":
			report.Passed++
		case "warn":
			report.Warnings++
		case "fail":
			report.Failures++
		}
		report.Checks = append(report.Checks, c)
	}

	if cfgErr != nil || cfg == nil {
		add(PostureCheck{
			ID:             "config.validation",
			Status:         "fail",
			Summary:        fmt.Sprintf("A setting is not valid: %v", cfgErr),
			Recommendation: "Correct it before you start Sliprail.",
		})
		report.DBPath = dbOverride
		report.OverallStatus = "fail"
		return report
	}

	report.Organisation = cfg.OrgName
	report.DataResidency = cfg.DataResidency
	dbPath := cfg.DBPath
	if dbOverride != "" {
		dbPath = dbOverride
	}
	recDir := cfg.RecordingsDir
	if recOverride != "" {
		recDir = recOverride
	}
	report.DBPath = dbPath

	// 1. Auth mode & Demo mode
	if !cfg.DemoMode && (cfg.AuthMode == config.AuthModeOIDC || cfg.AuthMode == config.AuthModeHybrid) {
		add(PostureCheck{
			ID:      "auth.mode_and_demo",
			Status:  "pass",
			Summary: fmt.Sprintf("Demo mode is off, and the sign-in mode is %s.", cfg.AuthMode),
		})
	} else if cfg.DemoMode {
		add(PostureCheck{
			ID:             "auth.mode_and_demo",
			Status:         "warn",
			Summary:        "Demo mode is on, so anyone who can open the console can sign in as an administrator.",
			Recommendation: "Set SLIPRAIL_DEMO_MODE=false before you add a real server.",
		})
	} else {
		add(PostureCheck{
			ID:             "auth.mode_and_demo",
			Status:         "warn",
			Summary:        "People sign in with Sliprail accounts, not with your identity provider.",
			Recommendation: "Set SLIPRAIL_AUTH_MODE=oidc to use Microsoft Entra ID.",
		})
	}

	// 2. HTTPS & Secure cookies
	if cfg.CookieSecure && strings.HasPrefix(strings.ToLower(cfg.BaseURL), "https://") {
		add(PostureCheck{
			ID:      "auth.cookie_secure",
			Status:  "pass",
			Summary: "The console uses HTTPS, and its cookies are only sent over HTTPS.",
		})
	} else {
		add(PostureCheck{
			ID:             "auth.cookie_secure",
			Status:         "warn",
			Summary:        fmt.Sprintf("The console at %s does not use HTTPS for everything.", cfg.BaseURL),
			Recommendation: "Put Sliprail behind HTTPS, and set SLIPRAIL_BASE_URL to its https:// address and SLIPRAIL_COOKIE_SECURE=true.",
		})
	}

	// 3. Separation of duties (self-approval)
	if !cfg.AllowSelfApproval {
		add(PostureCheck{
			ID:      "pam.separation_of_duties",
			Status:  "pass",
			Summary: "Nobody can approve their own request.",
		})
	} else {
		add(PostureCheck{
			ID:             "pam.separation_of_duties",
			Status:         "fail",
			Summary:        "People can approve their own requests.",
			Recommendation: "Set SLIPRAIL_ALLOW_SELF_APPROVAL=false.",
		})
	}

	// 4. Vault master key hygiene
	if len(cfg.VaultKey) == 32 && cfg.VaultKeyFile == "" {
		add(PostureCheck{
			ID:      "vault.master_key",
			Status:  "pass",
			Summary: "The key that encrypts stored secrets comes from SLIPRAIL_VAULT_KEY.",
		})
	} else {
		keyPath := cfg.VaultKeyFile // a server that runs has read it already
		if keyPath == "" {
			keyPath = filepath.Join(filepath.Dir(dbPath), "vault.key")
		}
		if info, err := os.Lstat(keyPath); err == nil {
			if !info.Mode().IsRegular() {
				add(PostureCheck{
					ID:             "vault.master_key",
					Status:         "fail",
					Summary:        fmt.Sprintf("The vault key %s is a symlink or a special file.", keyPath),
					Recommendation: fmt.Sprintf("Replace %s with a regular file that only Sliprail can read, or set SLIPRAIL_VAULT_KEY.", keyPath),
				})
			} else if info.Mode().Perm()&0o077 != 0 {
				add(PostureCheck{
					ID:             "vault.master_key",
					Status:         "fail",
					Summary:        fmt.Sprintf("Other accounts on this server can open the vault key %s (mode %04o).", keyPath, info.Mode().Perm()),
					Recommendation: fmt.Sprintf("Run chmod 0600 %s now, or set SLIPRAIL_VAULT_KEY instead.", keyPath),
				})
			} else {
				add(PostureCheck{
					ID:      "vault.master_key",
					Status:  "pass",
					Summary: fmt.Sprintf("Only Sliprail can open the vault key %s.", keyPath),
				})
			}
		} else if !errors.Is(err, os.ErrNotExist) {
			add(PostureCheck{
				ID:             "vault.master_key",
				Status:         "fail",
				Summary:        fmt.Sprintf("The vault key %s could not be checked: %v", keyPath, err),
				Recommendation: fmt.Sprintf("Check the permissions of %s, or set SLIPRAIL_VAULT_KEY.", keyPath),
			})
		} else {
			add(PostureCheck{
				ID:             "vault.master_key",
				Status:         "warn",
				Summary:        "SLIPRAIL_VAULT_KEY is not set, and there is no vault.key file yet.",
				Recommendation: "Set SLIPRAIL_VAULT_KEY to 32 random bytes in base64. Otherwise, Sliprail makes a key file when it starts.",
			})
		}
	}

	// 5. Audit HMAC signing key
	if len(cfg.AuditHMACKey) >= 16 {
		add(PostureCheck{
			ID:      "audit.hmac_key",
			Status:  "pass",
			Summary: "The audit log is signed with its own key.",
		})
	} else {
		add(PostureCheck{
			ID:             "audit.hmac_key",
			Status:         "warn",
			Summary:        "The audit log is not signed, so someone who can write to the database could rebuild it.",
			Recommendation: "Set SLIPRAIL_AUDIT_HMAC_KEY to 32 random bytes in base64 (ISM-1815).",
		})
	}

	// 6. SIEM real-time audit forwarding
	if cfg.AuditSinkURL != "" {
		if strings.HasPrefix(strings.ToLower(cfg.AuditSinkURL), "https://") {
			add(PostureCheck{
				ID:      "audit.siem_sink",
				Status:  "pass",
				Summary: "Events go to your SIEM over HTTPS, usually within a few seconds.",
			})
		} else {
			add(PostureCheck{
				ID:             "audit.siem_sink",
				Status:         "warn",
				Summary:        "Events go to your SIEM without encryption.",
				Recommendation: "Use an https:// address in SLIPRAIL_AUDIT_SINK_URL.",
			})
		}
	} else {
		add(PostureCheck{
			ID:             "audit.siem_sink",
			Status:         "warn",
			Summary:        "Events are not sent to a SIEM.",
			Recommendation: "Set SLIPRAIL_AUDIT_SINK_URL, or create an API token with audit:read so that your SIEM can collect them.",
		})
	}

	// 7. ISM-0428 SSH and RDP session idle timeout
	if cfg.SSHIdleTimeout > 0 && cfg.SSHIdleTimeout <= 15*time.Minute {
		add(PostureCheck{
			ID:      "ssh.idle_timeout",
			Status:  "pass",
			Summary: fmt.Sprintf("Sessions end after %s without activity.", pam.PlainDuration(cfg.SSHIdleTimeout)),
		})
	} else {
		add(PostureCheck{
			ID:             "ssh.idle_timeout",
			Status:         "warn",
			Summary:        fmt.Sprintf("Sessions end after %s without activity. ISM-0428 allows 15 minutes at most.", pam.PlainDuration(cfg.SSHIdleTimeout)),
			Recommendation: "Set SLIPRAIL_SSH_IDLE_TIMEOUT to 15m or less.",
		})
	}

	// 8. Recordings storage directory & size cap
	if info, err := os.Lstat(recDir); err == nil {
		if info.Mode()&os.ModeSymlink != 0 || !info.IsDir() {
			add(PostureCheck{
				ID:             "recordings.storage",
				Status:         "fail",
				Summary:        fmt.Sprintf("The recordings folder %s is a symlink or a file.", recDir),
				Recommendation: "Set SLIPRAIL_RECORDINGS_DIR to a real folder on this server that only Sliprail can open.",
			})
		} else if perm := info.Mode().Perm(); cfg.GuacdAddr != "" && perm&0o007 == 0 {
			// guacd writes remote desktop recordings, so its group needs access to the folder.
			add(PostureCheck{
				ID:      "recordings.storage",
				Status:  "pass",
				Summary: fmt.Sprintf("Only Sliprail and its group can open the recordings folder %s.", recDir),
			})
		} else if perm&0o077 != 0 {
			who, mode := "Other users", "0700"
			if cfg.GuacdAddr != "" {
				who, mode = "All users", "3770"
			}
			add(PostureCheck{
				ID:             "recordings.storage",
				Status:         "warn",
				Summary:        fmt.Sprintf("%s on this server can open the recordings folder %s (mode %04o).", who, recDir, perm),
				Recommendation: fmt.Sprintf("Run chmod %s %s.", mode, recDir),
			})
		} else {
			add(PostureCheck{
				ID:      "recordings.storage",
				Status:  "pass",
				Summary: fmt.Sprintf("Only Sliprail can open the recordings folder %s.", recDir),
			})
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		add(PostureCheck{
			ID:             "recordings.storage",
			Status:         "fail",
			Summary:        fmt.Sprintf("The recordings folder %s could not be checked: %v", recDir, err),
			Recommendation: "Check the permissions and the disk of SLIPRAIL_RECORDINGS_DIR.",
		})
	} else {
		add(PostureCheck{
			ID:             "recordings.storage",
			Status:         "warn",
			Summary:        fmt.Sprintf("The recordings folder %s does not exist yet. Sliprail makes it at the first session.", recDir),
			Recommendation: "Create it now on an encrypted disk, so that only Sliprail can open it.",
		})
	}

	// 9-13. Database, Audit Chain, Operational Hygiene, SSH User CA, and Credential Freshness checks.
	st := liveStore
	openedRO := false
	if st == nil {
		if fi, statErr := os.Lstat(dbPath); statErr != nil {
			if errors.Is(statErr, os.ErrNotExist) {
				add(PostureCheck{
					ID:             "db.sqlite_integrity",
					Status:         "fail",
					Summary:        fmt.Sprintf("There is no database at %s, so most checks were left out.", dbPath),
					Recommendation: "If systemd starts Sliprail, use the same settings: sliprail --env-file /etc/sliprail/sliprail.env doctor. On a new server, start Sliprail once to create the database.",
				})
			} else {
				add(PostureCheck{
					ID:             "db.sqlite_integrity",
					Status:         "fail",
					Summary:        fmt.Sprintf("The database %s could not be checked: %v", dbPath, statErr),
					Recommendation: "Check the permissions and the disk of SLIPRAIL_DB_PATH.",
				})
			}
		} else if fi.Mode()&os.ModeSymlink != 0 || !fi.Mode().IsRegular() {
			add(PostureCheck{
				ID:             "db.sqlite_integrity",
				Status:         "fail",
				Summary:        fmt.Sprintf("The database %s is a symlink or a special file.", dbPath),
				Recommendation: "Set SLIPRAIL_DB_PATH to a regular file on this server that only Sliprail can open.",
			})
		} else {
			ro, openErr := store.OpenReadOnly(dbPath)
			if openErr != nil {
				add(PostureCheck{
					ID:      "db.sqlite_integrity",
					Status:  "fail",
					Summary: fmt.Sprintf("The database could not be opened: %v", openErr),
				})
			} else {
				st = ro
				openedRO = true
				defer st.Close()
			}
		}
	}

	add(checkFreeSpace(dbPath, recDir))

	if st != nil {
		add(checkRecordingEncryption(ctx, st, cfg.EncryptRecordings))

		// 9. Is the database file damaged, and who can open it?
		if err := checkDatabaseFile(ctx, st, openedRO); err != nil {
			add(PostureCheck{
				ID:             "db.sqlite_integrity",
				Status:         "fail",
				Summary:        fmt.Sprintf("The database is damaged, or could not be checked (%v).", err),
				Recommendation: "Restore the latest backup that passed its check.",
			})
		} else if dbPath != "" && dbPath != ":memory:" && !strings.HasPrefix(dbPath, "file:") {
			dbInfo, dbStatErr := os.Lstat(dbPath)
			walInfo, walStatErr := os.Lstat(dbPath + "-wal")
			shmInfo, shmStatErr := os.Lstat(dbPath + "-shm")
			switch {
			case dbStatErr == nil && (dbInfo.Mode()&os.ModeSymlink != 0 || !dbInfo.Mode().IsRegular()):
				add(PostureCheck{
					ID:             "db.sqlite_integrity",
					Status:         "fail",
					Summary:        fmt.Sprintf("The database %s is a symlink or a special file.", dbPath),
					Recommendation: fmt.Sprintf("Set SLIPRAIL_DB_PATH to a regular file on this server that only Sliprail can open."),
				})
			case walStatErr == nil && (walInfo.Mode()&os.ModeSymlink != 0 || !walInfo.Mode().IsRegular()):
				add(PostureCheck{
					ID:             "db.sqlite_integrity",
					Status:         "fail",
					Summary:        fmt.Sprintf("The database file %s-wal is a symlink or a special file.", dbPath),
					Recommendation: "Stop Sliprail, remove the symlink, and find out who made it.",
				})
			case shmStatErr == nil && (shmInfo.Mode()&os.ModeSymlink != 0 || !shmInfo.Mode().IsRegular()):
				add(PostureCheck{
					ID:             "db.sqlite_integrity",
					Status:         "fail",
					Summary:        fmt.Sprintf("The database file %s-shm is a symlink or a special file.", dbPath),
					Recommendation: "Stop Sliprail, remove the symlink, and find out who made it.",
				})
			case dbStatErr == nil && dbInfo.Mode().Perm()&0o077 != 0:
				add(PostureCheck{
					ID:             "db.sqlite_integrity",
					Status:         "warn",
					Summary:        fmt.Sprintf("Other accounts on this server can open the database %s (mode %04o).", dbPath, dbInfo.Mode().Perm()),
					Recommendation: fmt.Sprintf("Run chmod 0600 %s.", dbPath),
				})
			case walStatErr == nil && walInfo.Mode().Perm()&0o077 != 0:
				add(PostureCheck{
					ID:             "db.sqlite_integrity",
					Status:         "warn",
					Summary:        fmt.Sprintf("Other accounts on this server can open the database file %s-wal (mode %04o).", dbPath, walInfo.Mode().Perm()),
					Recommendation: fmt.Sprintf("Run chmod 0600 %s-wal.", dbPath),
				})
			case shmStatErr == nil && shmInfo.Mode().Perm()&0o077 != 0:
				add(PostureCheck{
					ID:             "db.sqlite_integrity",
					Status:         "warn",
					Summary:        fmt.Sprintf("Other accounts on this server can open the database file %s-shm (mode %04o).", dbPath, shmInfo.Mode().Perm()),
					Recommendation: fmt.Sprintf("Run chmod 0600 %s-shm.", dbPath),
				})
			default:
				add(PostureCheck{
					ID:      "db.sqlite_integrity",
					Status:  "pass",
					Summary: "The database is not damaged, and only Sliprail can open it.",
				})
			}
		} else {
			add(PostureCheck{
				ID:      "db.sqlite_integrity",
				Status:  "pass",
				Summary: "The database is not damaged.",
			})
		}

		// 10. Cryptographic audit chain verification
		verifyRes, verErr := audit.NewLogger(st, cfg.AuditHMACKey).VerifyChain(ctx)
		if verErr != nil || !verifyRes.Valid {
			add(PostureCheck{
				ID:             "audit.hash_chain",
				Status:         "fail",
				Summary:        fmt.Sprintf("Somebody changed or removed events in the audit log, from event %d: %s (error %v).", verifyRes.BrokenAtSeq, verifyRes.Error, verErr),
				Recommendation: "Treat this as an incident. Compare the log with your SIEM and with a backup.",
			})
		} else {
			headPreview := verifyRes.HeadHash
			if len(headPreview) > 12 {
				headPreview = headPreview[:12] + "..."
			}
			add(PostureCheck{
				ID:      "audit.hash_chain",
				Status:  "pass",
				Summary: fmt.Sprintf("Nobody has tampered with the audit log (%s, latest hash %s).", count(int(verifyRes.TotalEvents), "event"), headPreview),
			})
		}

		// 11. Operational hygiene (unreviewed break-glass, freeze status)
		var unreviewedBG int
		bgErr := st.DB().QueryRowContext(ctx, `SELECT COUNT(*) FROM access_requests WHERE is_break_glass = 1 AND break_glass_reviewed_at = ''`).Scan(&unreviewedBG)
		var freezeJSON string
		freezeErr := st.DB().QueryRowContext(ctx, `SELECT value_json FROM system_settings WHERE key = 'global_freeze'`).Scan(&freezeJSON)
		if errors.Is(freezeErr, sql.ErrNoRows) {
			freezeErr = nil
		}
		var freezeState struct {
			Frozen bool   `json:"frozen"`
			Reason string `json:"reason"`
		}
		var freezeParseErr error
		if freezeErr == nil && freezeJSON != "" {
			freezeParseErr = json.Unmarshal([]byte(freezeJSON), &freezeState)
		}
		switch {
		case bgErr != nil || freezeErr != nil || freezeParseErr != nil:
			add(PostureCheck{
				ID:             "pam.operational_hygiene",
				Status:         "fail",
				Summary:        "Emergency access and the freeze could not be checked.",
				Recommendation: "Check the database.",
			})
		case freezeState.Frozen:
			add(PostureCheck{
				ID:             "pam.operational_hygiene",
				Status:         "warn",
				Summary:        fmt.Sprintf("All access is frozen: %s", freezeState.Reason),
				Recommendation: "Lift the freeze once the incident is over.",
			})
		case unreviewedBG > 0:
			add(PostureCheck{
				ID:             "pam.operational_hygiene",
				Status:         "warn",
				Summary:        fmt.Sprintf("Nobody has reviewed %s of emergency access yet.", count(unreviewedBG, "use")),
				Recommendation: "Review the emergency use under Requests.",
			})
		default:
			add(PostureCheck{
				ID:      "pam.operational_hygiene",
				Status:  "pass",
				Summary: "Access is not frozen, and every use of emergency access was reviewed.",
			})
		}

		// 12. Ephemeral SSH User CA posture
		var caCount int
		if caErr := st.DB().QueryRowContext(ctx, `SELECT COUNT(*) FROM ssh_ca_keys`).Scan(&caCount); caErr != nil {
			add(PostureCheck{
				ID:      "ssh.user_ca",
				Status:  "fail",
				Summary: fmt.Sprintf("Could not check SSH certificates: %v", caErr),
			})
		} else if caCount > 0 {
			add(PostureCheck{
				ID:      "ssh.user_ca",
				Status:  "pass",
				Summary: "SSH certificates are on, so Linux targets need no stored password or key.",
			})
		} else {
			add(PostureCheck{
				ID:             "ssh.user_ca",
				Status:         "warn",
				Summary:        "SSH certificates are off.",
				Recommendation: "Turn on SSH certificates in Credentials, so that you need not store keys for Linux targets.",
			})
		}

		// 13. Static vaulted credential rotation age
		maxAgeDays := cfg.CredentialMaxAgeDays
		if maxAgeDays <= 0 {
			maxAgeDays = 90
		}
		staleCutoff := store.FormatTime(store.NowUTC().Add(-time.Duration(maxAgeDays) * 24 * time.Hour))
		var staleCreds int
		if staleErr := st.DB().QueryRowContext(ctx, `SELECT COUNT(*) FROM credentials WHERE rotated_at != '' AND rotated_at < ?`, staleCutoff).Scan(&staleCreds); staleErr != nil {
			add(PostureCheck{
				ID:      "vault.credential_freshness",
				Status:  "fail",
				Summary: fmt.Sprintf("Could not check the age of credentials: %v", staleErr),
			})
		} else if staleCreds == 0 {
			add(PostureCheck{
				ID:      "vault.credential_freshness",
				Status:  "pass",
				Summary: fmt.Sprintf("Every credential was changed in the last %d days.", maxAgeDays),
			})
		} else {
			add(PostureCheck{
				ID:             "vault.credential_freshness",
				Status:         "warn",
				Summary:        fmt.Sprintf("%s not changed for %d days or more.", count(staleCreds, "credential was", "credentials were"), maxAgeDays),
				Recommendation: "Replace them in Credentials, or use SSH certificates for Linux targets.",
			})
		}

		// 14. Local account MFA enrolment
		var localNoMFA int
		if err := st.DB().QueryRowContext(ctx, `SELECT COUNT(*) FROM users WHERE auth_provider = 'local' AND enabled = 1 AND totp_enabled = 0`).Scan(&localNoMFA); err != nil {
			add(PostureCheck{
				ID:      "auth.local_mfa_hygiene",
				Status:  "fail",
				Summary: "The MFA of local accounts could not be checked.",
			})
		} else if localNoMFA == 0 {
			add(PostureCheck{
				ID:      "auth.local_mfa_hygiene",
				Status:  "pass",
				Summary: "Every enabled local account has MFA.",
			})
		} else {
			add(PostureCheck{
				ID:             "auth.local_mfa_hygiene",
				Status:         "warn",
				Summary:        fmt.Sprintf("%s no MFA.", count(localNoMFA, "enabled local account has", "enabled local accounts have")),
				Recommendation: "Turn on MFA for them, or use Microsoft Entra ID instead.",
			})
		}
		add(accessReviewCheck(ctx, st, cfg))
		add(backupCheck(ctx, st))

		// 15. SSH target host-key fingerprint pinning (MITM defence)
		var totalSSH, unpinnedSSH int
		totalErr := st.DB().QueryRowContext(ctx, `SELECT COUNT(*) FROM targets WHERE protocol = 'ssh' AND enabled = 1`).Scan(&totalSSH)
		unpinnedErr := st.DB().QueryRowContext(ctx, `SELECT COUNT(*) FROM targets WHERE protocol = 'ssh' AND enabled = 1 AND TRIM(host_key_fingerprint) = ''`).Scan(&unpinnedSSH)
		if totalErr != nil || unpinnedErr != nil {
			add(PostureCheck{
				ID:      "ssh.host_key_pinning",
				Status:  "fail",
				Summary: "The host keys of SSH targets could not be checked.",
			})
		} else if unpinnedSSH == 0 {
			add(PostureCheck{
				ID:      "ssh.host_key_pinning",
				Status:  "pass",
				Summary: "Every enabled SSH target has a pinned host key.",
			})
		} else {
			add(PostureCheck{
				ID:             "ssh.host_key_pinning",
				Status:         "warn",
				Summary:        fmt.Sprintf("%d of %s no pinned host key, so Sliprail cannot tell if someone replaces the server.", unpinnedSSH, count(totalSSH, "enabled SSH target has", "enabled SSH targets have")),
				Recommendation: "Edit each target to pin its host key, then set SLIPRAIL_SSH_STRICT_HOST_KEY=true.",
			})
		}

		// 16. Persistent local account lockouts (brute-force visibility, ISM-1403)
		nowTS := store.FormatTime(store.NowUTC())
		var lockedAccounts int
		if lockErr := st.DB().QueryRowContext(ctx, `SELECT COUNT(*) FROM users WHERE locked_until != '' AND locked_until > ?`, nowTS).Scan(&lockedAccounts); lockErr != nil {
			add(PostureCheck{
				ID:      "auth.account_lockouts",
				Status:  "fail",
				Summary: fmt.Sprintf("Locked accounts could not be checked: %v", lockErr),
			})
		} else if lockedAccounts == 0 {
			add(PostureCheck{
				ID:      "auth.account_lockouts",
				Status:  "pass",
				Summary: "No local account is locked.",
			})
		} else {
			add(PostureCheck{
				ID:             "auth.account_lockouts",
				Status:         "warn",
				Summary:        fmt.Sprintf("%s locked after failed sign-ins.", count(lockedAccounts, "local account is", "local accounts are")),
				Recommendation: "Look at the auth.login_failed events in the audit log before you unlock them.",
			})
		}
	}

	switch {
	case report.Failures > 0:
		report.OverallStatus = "fail"
	case report.Warnings > 0:
		report.OverallStatus = "warn"
	default:
		report.OverallStatus = "pass"
	}
	return report
}

// Posture evaluates the live server's sovereign security posture report.
func (s *Service) Posture(ctx context.Context) PostureReport {
	return EvaluatePosture(ctx, s.cfg, nil, s.store, "", "")
}

func (s *Service) handlePosture(w http.ResponseWriter, r *http.Request) {
	report := s.Posture(r.Context())
	api.WriteJSON(w, http.StatusOK, map[string]any{"posture": report})
}

// accessReviewCheck compares the access policy with ISM-1648 (45 days of inactivity) and
// ISM-1647 (12 months without revalidation), and reports accounts past either limit.
func accessReviewCheck(ctx context.Context, st *store.Store, cfg *config.Config) PostureCheck {
	const id = "auth.access_review"
	report, err := auth.ReviewStoredAccess(ctx, st, cfg)
	if err != nil {
		return PostureCheck{ID: id, Status: "fail", Summary: fmt.Sprintf("The access review could not be checked: %v", err)}
	}
	p := report.Policy
	if p.InactivityDays <= 0 || p.InactivityDays > config.DefaultAccessInactivityDays ||
		p.RevalidationDays <= 0 || p.RevalidationDays > config.DefaultAccessRevalidationDays {
		return PostureCheck{
			ID:             id,
			Status:         "warn",
			Summary:        fmt.Sprintf("Access limits are looser than the ISM allows: %d days without a sign-in, and %d days without a review. 0 means off.", p.InactivityDays, p.RevalidationDays),
			Recommendation: "Set SLIPRAIL_ACCESS_INACTIVITY_DAYS to 45 or less (ISM-1648) and SLIPRAIL_ACCESS_REVALIDATION_DAYS to 365 or less (ISM-1647).",
		}
	}
	if report.Summary.Overdue > 0 {
		return PostureCheck{
			ID:             id,
			Status:         "warn",
			Summary:        fmt.Sprintf("%s past the limit of %d days without a sign-in, or %d days without a review.", count(report.Summary.Overdue, "enabled account is", "enabled accounts are"), p.InactivityDays, p.RevalidationDays),
			Recommendation: "Review them in Users. An administrator is not suspended until another one has signed in recently, so ask a second administrator to sign in and review them.",
		}
	}
	return PostureCheck{
		ID:      id,
		Status:  "pass",
		Summary: fmt.Sprintf("Accounts are suspended after %d days without a sign-in or %d days without a review. None are overdue.", p.InactivityDays, p.RevalidationDays),
	}
}

// checkRecordingEncryption reports whether recordings are encrypted on the disk, and how many are not.
func checkRecordingEncryption(ctx context.Context, st *store.Store, on bool) PostureCheck {
	check := PostureCheck{ID: "recordings.encryption", Status: "warn"}
	if !on {
		check.Summary = "New recordings are not encrypted. They show what was on the screen, such as personal data."
		check.Recommendation = "Remove SLIPRAIL_ENCRYPT_RECORDINGS=false from the settings."
		return check
	}
	plain, err := countPlainRecordings(ctx, st)
	switch {
	case err != nil:
		check.Summary = fmt.Sprintf("It is not known whether all recordings are encrypted: %v", err)
		check.Recommendation = "Start this version of Sliprail once, so that it updates the database."
	case plain > 0:
		check.Summary = fmt.Sprintf("New recordings are encrypted, but %d earlier ones are not.", plain)
		check.Recommendation = "Run sliprail encrypt-recordings."
	default:
		check.Status, check.Summary = "pass", "Recordings are encrypted, and only the vault key opens them."
	}
	return check
}

// countPlainRecordings counts the finished recordings that are not encrypted, and that are still there.
func countPlainRecordings(ctx context.Context, st *store.Store) (count int, err error) {
	rows, err := st.DB().QueryContext(ctx, `SELECT recording_path FROM pam_sessions WHERE recording_path != '' AND recording_key = '' AND status != 'active'`)
	if err != nil {
		return 0, err
	}
	defer rows.Close()
	for rows.Next() {
		var path string
		if err := rows.Scan(&path); err != nil {
			return 0, err
		}
		if _, err := os.Lstat(path); err == nil {
			count++
		}
	}
	return count, rows.Err()
}

// checkFreeSpace looks at the disks with the database and the recordings. When one is full, open sessions end, and nobody can connect.
func checkFreeSpace(dbPath, recDir string) PostureCheck {
	const enough, little = 2 << 30, 200 << 20
	free, where := int64(-1), ""
	for _, dir := range []string{filepath.Dir(dbPath), recDir} {
		if dbPath == ":memory:" || strings.HasPrefix(dbPath, "file:") {
			break
		}
		if n, known := store.FreeSpace(dir); known && (free < 0 || n < free) {
			free, where = n, dir
		}
	}
	check := PostureCheck{ID: "storage.free_space", Status: "pass", Summary: "The free space on the disk is not known."}
	if free < 0 {
		return check
	}
	check.Summary = fmt.Sprintf("The disk with %s has %.1f GB free.", where, float64(free)/(1<<30))
	if free >= enough {
		return check
	}
	check.Status = "warn"
	if free < little {
		check.Status = "fail"
		check.Summary = fmt.Sprintf("The disk with %s has only %d MB free.", where, free>>20)
	}
	check.Recommendation = "Free some space, or move the data to a larger disk. When it is full, open sessions end, and nobody can sign in or connect."
	return check
}

// checkDatabaseFile returns an error if the database file is damaged. On its own, as in "sliprail doctor", it checks everything. That takes
// long, so a server that is running looks at less, and not again within 15 minutes.
func checkDatabaseFile(ctx context.Context, st *store.Store, thorough bool) error {
	if !thorough {
		known, err := st.Integrity(ctx, 15*time.Minute)
		if err == nil && !known {
			return ctx.Err()
		}
		return err
	}
	var result string
	if err := st.DB().QueryRowContext(ctx, `PRAGMA integrity_check`).Scan(&result); err != nil {
		return err
	}
	if result != "ok" {
		return fmt.Errorf("%w: %s", store.ErrDamaged, result)
	}
	return nil
}
