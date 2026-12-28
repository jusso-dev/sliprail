package main

import (
	"cmp"
	"context"
	"crypto/rand"
	"encoding/base64"

	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"log"
	"net"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"text/tabwriter"
	"time"

	"github.com/jusso-dev/sliprail/internal/api"
	"github.com/jusso-dev/sliprail/internal/audit"
	"github.com/jusso-dev/sliprail/internal/auth"
	"github.com/jusso-dev/sliprail/internal/broker"
	"github.com/jusso-dev/sliprail/internal/compliance"
	"github.com/jusso-dev/sliprail/internal/config"
	"github.com/jusso-dev/sliprail/internal/demossh"
	"github.com/jusso-dev/sliprail/internal/k8sproxy"
	"github.com/jusso-dev/sliprail/internal/notices"
	"github.com/jusso-dev/sliprail/internal/notify"
	"github.com/jusso-dev/sliprail/internal/pam"
	"github.com/jusso-dev/sliprail/internal/rdp"
	"github.com/jusso-dev/sliprail/internal/seed"
	"github.com/jusso-dev/sliprail/internal/sshproxy"
	"github.com/jusso-dev/sliprail/internal/store"
	"github.com/jusso-dev/sliprail/internal/vault"
	"github.com/jusso-dev/sliprail/internal/webui"
)

func main() {
	if len(os.Args) > 2 && os.Args[1] == "--env-file" {
		if err := loadEnvFile(os.Args[2]); err != nil {
			fmt.Fprintf(os.Stderr, "--env-file: %v\n", err)
			os.Exit(2)
		}
		os.Args = slices.Delete(os.Args, 1, 3)
	}
	if len(os.Args) < 2 {
		printUsage()
		os.Exit(2)
	}

	switch os.Args[1] {
	case "serve":
		os.Exit(runServe(os.Args[2:]))
	case "cli":
		os.Exit(runCLI(os.Args[2:]))
	case "demo-sshd":
		os.Exit(runDemoSSHD(os.Args[2:]))
	case "verify-audit":
		os.Exit(runVerifyAudit(os.Args[2:]))
	case "verify-checkpoint":
		os.Exit(runVerifyCheckpoint(os.Args[2:]))
	case "verify-bundle":
		os.Exit(runVerifyBundle(os.Args[2:]))
	case "verify-archive":
		os.Exit(runVerifyArchive(os.Args[2:]))
	case "transcript":
		os.Exit(runTranscript(os.Args[2:]))
	case "encrypt-recordings":
		os.Exit(runEncryptRecordings(os.Args[2:]))
	case "rotate-vault-key":
		os.Exit(runRotateVaultKey(os.Args[2:]))
	case "backup":
		os.Exit(runBackup(os.Args[2:]))
	case "restore-check":
		os.Exit(runRestoreCheck(os.Args[2:]))
	case "prune-recordings":
		os.Exit(runPruneRecordings(os.Args[2:]))
	case "recover-admin":
		os.Exit(runRecoverAdmin(os.Args[2:]))
	case "doctor":
		os.Exit(runDoctor(os.Args[2:]))
	case "db-stats":
		os.Exit(runDBStats(os.Args[2:]))
	case "version":
		fmt.Printf("sliprail %s\n", config.Version)
	case "licences", "licenses":
		fmt.Print(notices.Text)
	case "help", "-h", "--help":
		printUsage()
	default:
		fmt.Fprintf(os.Stderr, "unknown command: %s\n", os.Args[1])
		printUsage()
		os.Exit(2)
	}
}

func printUsage() {
	fmt.Println(`Sliprail: approve, limit, and record privileged access

Usage:
  sliprail serve [flags]                    Start the Sliprail PAM server and web console
  sliprail cli <subcommand> [flags]         Operator CLI (login, targets, request, approve, ssh, kill)
  sliprail demo-sshd [flags]                Run the built-in real SSH-2 demo target server
  sliprail verify-audit [flags]             Verify tamper-evident audit hash chain
  sliprail verify-checkpoint [flags]        Verify an archived WORM audit checkpoint receipt against a DB or JSONL log
  sliprail verify-bundle [flags]            Verify offline forensic session evidence bundle (.zip)
  sliprail verify-archive [flags]           Verify offline signed audit ledger archive (.zip)
  sliprail transcript [flags]               Render an ANSI-stripped plain-text transcript from an asciicast .cast file
  sliprail rotate-vault-key [flags]         Atomically re-encrypt local vault with a new master key
  sliprail encrypt-recordings [flags]       Encrypt the recordings from earlier versions
  sliprail backup [flags]                   Create a consistent online SQLite backup and verify its audit chain
  sliprail restore-check [flags]            Verify recoverability of a SQLite backup (integrity, vault decryption, audit, recordings)
  sliprail prune-recordings [flags]         Prune expired closed session recordings under retention policy
  sliprail recover-admin [flags]            Restore administrator access when nobody can sign in
  sliprail doctor [flags]                   Check the settings, storage, and database of this server
  sliprail db-stats [flags]                 Inspect SQLite storage, WAL size, schema version, and table row counts
  sliprail licences                         Show the licences of the software and fonts inside Sliprail
  sliprail version                          Print version information

Put --env-file <path> before a command to use the settings of a server that systemd starts, for example:
  sudo -u sliprail /usr/local/bin/sliprail --env-file /etc/sliprail/sliprail.env doctor`)
}

func runServe(args []string) int {
	fs := flag.NewFlagSet("serve", flag.ContinueOnError)
	embeddedDemoSSHD := fs.Bool("embedded-demo-sshd", false, "Start an in-process demo SSH target when SLIPRAIL_DEMO_MODE=true")
	if err := fs.Parse(args); err != nil {
		return 2
	}

	cfg, err := config.LoadFromEnv()
	if err != nil {
		log.Printf("configuration error: %v", err)
		return 1
	}
	store.ReportZone = cfg.TimeZone

	vaultKey, err := cfg.EnsureVaultKey()
	if err != nil {
		log.Printf("vault key error: %v", err)
		return 1
	}

	st, err := store.Open(cfg.DBPath)
	if err != nil {
		log.Printf("database error: %v", err)
		return 1
	}
	defer st.Close()
	if err := broker.CheckVaultKey(context.Background(), st, vaultKey); err != nil {
		log.Printf("vault key error: %v", err)
		return 1
	}
	if cfg.VaultKeyFile != "" {
		log.Printf("using the vault key in %s. Back it up somewhere other than the database: without it, stored credentials are lost", cfg.VaultKeyFile)
	}

	cipher, err := vault.NewCipher(vaultKey)
	if err != nil {
		log.Printf("cipher init error: %v", err)
		return 1
	}

	auditLog := audit.NewLogger(st, cfg.AuditHMACKey)
	if cfg.AuditSinkURL != "" {
		sink := audit.NewHTTPSink(audit.SinkConfig{
			Endpoint:    cfg.AuditSinkURL,
			Format:      cfg.AuditSinkFormat,
			BearerToken: cfg.AuditSinkToken,
			Required:    cfg.AuditSinkRequired,
		})
		auditLog.SetSink(sink)
		defer sink.Close()
		log.Printf("SIEM audit sink enabled (format=%s, fail_closed=%v)", cfg.AuditSinkFormat, cfg.AuditSinkRequired)
	}
	notifier := notify.NewDispatcher(notify.Config{
		Endpoint: cfg.WebhookURL,
		Format:   cfg.WebhookFormat,
		Secret:   cfg.WebhookSecret,
		Events:   cfg.WebhookEvents,
		BaseURL:  cfg.BaseURL,
		OrgName:  cfg.OrgName,
	}, auditLog)
	defer notifier.Close()
	if cfg.WebhookURL != "" {
		auditLog.AddListener(notifier.HandleAuditEvent)
		log.Printf("alert webhook dispatcher enabled (format=%s, signed=%v)", cfg.WebhookFormat, cfg.WebhookSecret != "")
	}
	// Runs once the SIEM and webhook are attached, so that turning on signing is reported to them.
	if err := auditLog.PrepareSigning(context.Background()); err != nil {
		log.Printf("audit ledger: %v", err)
		return 1
	}
	authSvc := auth.NewService(st, cfg, auditLog)
	mailer := notify.NewMailer(notify.MailConfig{
		Addr: cfg.SMTPAddr, From: cfg.SMTPFrom, Username: cfg.SMTPUsername, Password: cfg.SMTPPassword, Security: cfg.SMTPSecurity, BaseURL: cfg.BaseURL,
	}, auditLog, authSvc.ListUsers)
	defer mailer.Close()
	notifier.SetMailer(mailer)
	if cfg.SMTPAddr != "" {
		auditLog.AddListener(mailer.HandleAuditEvent)
		log.Printf("email to approvers enabled (relay=%s, security=%s)", cfg.SMTPAddr, cfg.SMTPSecurity)
	}
	defer auditLog.RecordCounted() // while alerts can still go out

	// Register pluggable Azure Key Vault and Keyring credential providers.
	kvTokenSrc := &broker.EntraClientCredentialsTokenSource{
		TenantID:      cfg.Azure.TenantID,
		ClientID:      cfg.Azure.ClientID,
		ClientSecret:  cfg.Azure.ClientSecret,
		TokenEndpoint: cfg.Azure.TokenEndpoint,
	}
	kvProvider := &broker.AzureKeyVaultProvider{
		DefaultVaultURL: cfg.Azure.KeyringVaultURL,
		TokenSource:     kvTokenSrc,
	}
	keyringProvider := &broker.KeyringProvider{
		KeyVault: kvProvider,
	}

	credBroker := broker.NewBroker(st, cipher, auditLog, kvProvider, keyringProvider)
	pamSvc := pam.NewService(st, auditLog, cfg.AllowSelfApproval, vaultKey)
	pamSvc.SetPendingRequestTTL(cfg.PendingRequestTTL)
	defer func() { // what could not be saved because the disk was full
		pamSvc.SaveEndedSessions(context.Background())
		if left := auditLog.LogWaiting(); left > 0 {
			log.Printf("audit: %d events about sessions that have ended are lost, because the disk is full", left)
		}
	}()
	pamSvc.SetRecordingsDir(cfg.RecordingsDir)
	pamSvc.EncryptRecordings(cfg.EncryptRecordings)
	if err := pamSvc.SetTicketPattern(cfg.TicketPattern); err != nil {
		log.Printf("ticket pattern error: %v", err)
		return 1
	}
	registry := sshproxy.NewSessionRegistry()
	pamSvc.SetSessionTerminator(registry)

	sshGateway := sshproxy.NewGateway(cfg, auditLog, credBroker, pamSvc, registry)
	rdpGateway := rdp.NewService(cfg, auditLog, credBroker, pamSvc, registry, nil)
	k8sProxy := k8sproxy.NewService(cfg, auditLog, credBroker, pamSvc, registry)
	sshGateway.AddConnectionTest(pam.ProtocolKubernetes, k8sProxy.TestConnection)
	sshGateway.AddConnectionTest(pam.ProtocolRDP, rdpGateway.TestConnection)
	compSvc := compliance.NewService(st, cfg, auditLog, credBroker, pamSvc)
	if compSvc.References, err = compliance.LoadReferences(cfg.ComplianceReferences); err != nil {
		log.Printf("SLIPRAIL_COMPLIANCE_REFERENCES: %v", err)
		return 1
	}

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	if recovered, recErr := pamSvc.RecoverOrphanedSessions(ctx); recErr != nil {
		log.Printf("warning: orphaned session recovery failed: %v", recErr)
	} else if recovered > 0 {
		log.Printf("startup crash recovery: closed and sealed %d orphaned active session(s)", recovered)
	}

	if cfg.DemoMode {
		if err := authSvc.SeedDemoUsers(ctx); err != nil {
			log.Printf("seed demo users error: %v", err)
			return 1
		}
		if *embeddedDemoSSHD {
			addr := net.JoinHostPort(cfg.DemoSSHHost, strconv.Itoa(cfg.DemoSSHPort))
			sshd, sshErr := demossh.Start(demossh.Config{
				ListenAddr:      addr,
				Hostname:        "syd-prod-bastion-01",
				AllowedUser:     "opsadmin",
				AllowedPassword: seed.DemoSSHPassword,
			})
			if sshErr != nil {
				log.Printf("warning: embedded demo-sshd could not bind %s: %v", addr, sshErr)
			} else {
				defer sshd.Close()
				log.Printf("embedded demo-sshd listening on %s (host key %s)", sshd.Addr(), sshd.HostKeyFingerprint())
			}
		}
		if err := seed.SeedDemoEstate(ctx, cfg, authSvc, credBroker, pamSvc); err != nil {
			log.Printf("seed demo estate error: %v", err)
			return 1
		}
	}

	pamSvc.StartReaper(ctx, cfg.ReaperInterval)
	go pamSvc.EncryptInterrupted(ctx)
	auditLog.StartIntegrityMonitor(ctx, 5*time.Minute, func(res audit.VerificationResult) {
		log.Printf("CRITICAL: periodic audit hash-chain self-check failed at seq %d: %s", res.BrokenAtSeq, res.Error)
	})

	apiSrv := api.NewServer(
		cfg, st, auditLog, authSvc, credBroker, pamSvc,
		sshGateway.RegisterRoutes,
		rdpGateway.RegisterRoutes,
		k8sProxy.RegisterRoutes,
		compSvc.RegisterRoutes,
		notifier.RegisterRoutes,
		webui.RegisterRoutes,
	)

	// Start after NewServer, which registers the callback that ends a suspended user's grants and sessions.
	authSvc.StartAccessPolicyMonitor(ctx, 15*time.Minute)

	if cfg.SSHListenAddr != "" {
		bastionLn, fp, bErr := sshGateway.StartBastionServer(ctx, cfg.SSHListenAddr)
		if bErr != nil {
			log.Printf("native SSH bastion error: %v", bErr)
			return 1
		}
		defer bastionLn.Close()
		log.Printf("native SSH bastion listening on %s (host key %s)", bastionLn.Addr().String(), fp)
	}

	httpServer := &http.Server{
		Addr:              cfg.ListenAddr,
		Handler:           apiSrv,
		ReadHeaderTimeout: 10 * time.Second,
		IdleTimeout:       120 * time.Second,
	}

	go func() {
		<-ctx.Done()
		killed := registry.KillAll("system:shutdown", "The Sliprail server was stopped, for example for an upgrade. Connect again in a few minutes.")
		if killed > 0 {
			log.Printf("graceful shutdown: terminating %d active privileged session(s)", killed)
		}
		// Also for a session that somebody has just killed. guacd can write on for some seconds, and must then be quiet for two.
		if !registry.WaitIdle(12 * time.Second) {
			log.Printf("graceful shutdown: timed out waiting for active sessions to seal recordings")
		}
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		_ = httpServer.Shutdown(shutdownCtx)
	}()

	log.Printf("Sliprail %s listening on %s (auth=%s, demo=%v, residency=%s)",
		config.Version, cfg.ListenAddr, cfg.AuthMode, cfg.DemoMode, cfg.DataResidency)

	if err := httpServer.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
		log.Printf("http server error: %v", err)
		return 1
	}
	return 0
}

func runDemoSSHD(args []string) int {
	fs := flag.NewFlagSet("demo-sshd", flag.ContinueOnError)
	listen := fs.String("listen", "0.0.0.0:2222", "TCP bind address for demo SSH server")
	hostname := fs.String("hostname", "syd-prod-bastion-01", "Simulated hostname shown in shell prompt")
	user := fs.String("user", "opsadmin", "Allowed SSH username")
	if err := fs.Parse(args); err != nil {
		return 2
	}

	password := strings.TrimSpace(os.Getenv("SLIPRAIL_DEMO_SSH_PASSWORD"))
	if password == "" {
		password = seed.DemoSSHPassword
	}

	srv, err := demossh.Start(demossh.Config{
		ListenAddr:      *listen,
		Hostname:        *hostname,
		AllowedUser:     *user,
		AllowedPassword: password,
	})
	if err != nil {
		log.Printf("start demo-sshd: %v", err)
		return 1
	}
	defer srv.Close()

	log.Printf("Sliprail demo-sshd listening on %s (hostname=%s, user=%s, host_key=%s)",
		srv.Addr(), *hostname, *user, srv.HostKeyFingerprint())

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	<-ctx.Done()
	return 0
}

func decodeBase64Flexible(raw string) ([]byte, error) {
	decoded, err := base64.StdEncoding.DecodeString(raw)
	if err != nil {
		decoded, err = base64.RawStdEncoding.DecodeString(raw)
		if err != nil {
			return nil, fmt.Errorf("must be base64 encoded: %w", err)
		}
	}
	return decoded, nil
}

func openExistingRegularFile(path, label string) (*os.File, os.FileInfo, error) {
	trimmed := strings.TrimSpace(path)
	if trimmed == "" {
		return nil, nil, fmt.Errorf("%s path is required", label)
	}
	lfi, err := os.Lstat(trimmed)
	if err != nil {
		return nil, nil, fmt.Errorf("stat %s: %w", label, err)
	}
	if !lfi.Mode().IsRegular() {
		return nil, nil, fmt.Errorf("%s must be a regular file (not a symlink or directory): %s", label, trimmed)
	}
	f, err := os.Open(trimmed)
	if err != nil {
		return nil, nil, fmt.Errorf("open %s: %w", label, err)
	}
	ffi, err := f.Stat()
	if err != nil {
		_ = f.Close()
		return nil, nil, fmt.Errorf("stat opened %s: %w", label, err)
	}
	if !ffi.Mode().IsRegular() || !os.SameFile(lfi, ffi) {
		_ = f.Close()
		return nil, nil, fmt.Errorf("%s changed or became a symlink during open: %s", label, trimmed)
	}
	return f, ffi, nil
}

func requireExistingRegularFile(path, label string) error {
	trimmed := strings.TrimSpace(path)
	if trimmed == "" {
		return fmt.Errorf("%s path is required", label)
	}
	fi, err := os.Lstat(trimmed)
	if err != nil {
		return fmt.Errorf("stat %s: %w", label, err)
	}
	if !fi.Mode().IsRegular() {
		return fmt.Errorf("%s must be a regular file (not a symlink or directory): %s", label, trimmed)
	}
	return nil
}

func runVerifyAudit(args []string) int {
	fs := flag.NewFlagSet("verify-audit", flag.ContinueOnError)
	dbPath := fs.String("db", "", "Path to Sliprail SQLite database (default: SLIPRAIL_DB_PATH, if there is no --file)")
	filePath := fs.String("file", "", "Path to exported SliprailAudit_CL JSONL file")
	hmacEnv := fs.String("hmac-key-env", "SLIPRAIL_AUDIT_HMAC_KEY", "Environment variable holding optional base64 HMAC key")
	asJSON := fs.Bool("json", false, "Output verification result as JSON")

	if err := fs.Parse(args); err != nil {
		return 2
	}
	if *dbPath == "" && *filePath == "" {
		*dbPath = os.Getenv("SLIPRAIL_DB_PATH")
	}
	if (*dbPath == "") == (*filePath == "") {
		fmt.Fprintln(os.Stderr, "specify exactly one of --db or --file")
		return 2
	}

	var hmacKey []byte
	if envName := strings.TrimSpace(*hmacEnv); envName != "" {
		if raw := strings.TrimSpace(os.Getenv(envName)); raw != "" {
			decoded, err := decodeBase64Flexible(raw)
			if err != nil {
				fmt.Fprintf(os.Stderr, "invalid base64 HMAC key in %s: %v\n", envName, err)
				return 2
			}
			hmacKey = decoded
			defer vault.ZeroBytes(hmacKey)
		}
	}

	var (
		res audit.VerificationResult
		err error
	)

	if *dbPath != "" {
		st, openErr := store.OpenReadOnly(*dbPath)
		if openErr != nil {
			fmt.Fprintf(os.Stderr, "open database read-only: %v\n", openErr)
			return 1
		}
		defer st.Close()
		logger := audit.NewLogger(st, hmacKey)
		res, err = logger.VerifyChain(context.Background())
	} else {
		f, _, openErr := openExistingRegularFile(*filePath, "export file")
		if openErr != nil {
			fmt.Fprintf(os.Stderr, "%v\n", openErr)
			return 1
		}
		defer f.Close()
		res, err = audit.VerifyJSONL(f, hmacKey)
	}

	if err != nil {
		fmt.Fprintf(os.Stderr, "the audit log could not be checked: %v\n", err)
		return 1
	}

	if *asJSON {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		_ = enc.Encode(res)
	} else if res.Valid {
		fmt.Printf("OK: the audit log is intact. It has %s, and the hash of the last one is %s. %s\n",
			count(res.TotalEvents, "event"), res.HeadHash, signatures(res.HMACChecked))
	} else {
		fmt.Fprintf(os.Stderr, "FAILED: the audit log is not intact. The first problem is at event %d: %s\n", res.BrokenAtSeq, res.Error)
	}

	if !res.Valid {
		return 1
	}
	return 0
}

func runRotateVaultKey(args []string) int {
	fs := flag.NewFlagSet("rotate-vault-key", flag.ContinueOnError)
	dbPath := fs.String("db", os.Getenv("SLIPRAIL_DB_PATH"), "Path to Sliprail SQLite database (default: SLIPRAIL_DB_PATH)")
	oldEnv := fs.String("old-key-env", "", "Environment variable holding current base64 32-byte vault key (default: SLIPRAIL_OLD_VAULT_KEY, or else SLIPRAIL_VAULT_KEY)")
	newEnv := fs.String("new-key-env", "SLIPRAIL_NEW_VAULT_KEY", "Environment variable holding new base64 32-byte vault key")
	hmacEnv := fs.String("hmac-key-env", "SLIPRAIL_AUDIT_HMAC_KEY", "Environment variable holding optional base64 audit HMAC key")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if strings.TrimSpace(*dbPath) == "" {
		fmt.Fprintln(os.Stderr, "--db is required")
		return 2
	}

	if *oldEnv == "" {
		if *oldEnv = "SLIPRAIL_OLD_VAULT_KEY"; os.Getenv(*oldEnv) == "" {
			*oldEnv = "SLIPRAIL_VAULT_KEY" // the settings of the server have the present key
		}
	}
	oldRaw := strings.TrimSpace(os.Getenv(*oldEnv))
	newRaw := strings.TrimSpace(os.Getenv(*newEnv))
	if oldRaw == "" || newRaw == "" {
		fmt.Fprintf(os.Stderr, "both %s and %s environment variables must be set\n", *oldEnv, *newEnv)
		return 2
	}
	oldKey, err := decodeBase64Key32(oldRaw)
	if err != nil {
		fmt.Fprintf(os.Stderr, "invalid 32-byte base64 key in %s: %v\n", *oldEnv, err)
		return 2
	}
	newKey, err := decodeBase64Key32(newRaw)
	if err != nil {
		fmt.Fprintf(os.Stderr, "invalid 32-byte base64 key in %s: %v\n", *newEnv, err)
		return 2
	}
	defer vault.ZeroBytes(oldKey)
	defer vault.ZeroBytes(newKey)

	var hmacKey []byte
	if envName := strings.TrimSpace(*hmacEnv); envName != "" {
		if raw := strings.TrimSpace(os.Getenv(envName)); raw != "" {
			decoded, decErr := decodeBase64Flexible(raw)
			if decErr != nil {
				fmt.Fprintf(os.Stderr, "invalid base64 HMAC key in %s: %v\n", envName, decErr)
				return 2
			}
			hmacKey = decoded
			defer vault.ZeroBytes(hmacKey)
		}
	}

	if err := requireExistingRegularFile(*dbPath, "database"); err != nil {
		fmt.Fprintf(os.Stderr, "%v\n", err)
		return 1
	}
	st, err := store.Open(strings.TrimSpace(*dbPath))
	if err != nil {
		fmt.Fprintf(os.Stderr, "open database: %v\n", err)
		return 1
	}
	defer st.Close()

	auditLog := audit.NewLogger(st, hmacKey)
	if err := auditLog.CheckSigningKey(context.Background()); err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 1
	}
	count, err := broker.RotateMasterKey(context.Background(), st, auditLog, oldKey, newKey)
	if err != nil {
		fmt.Fprintf(os.Stderr, "vault key rotation failed (rolled back): %v\n", err)
		return 1
	}
	var recordings int
	if err := st.DB().QueryRow(`SELECT COUNT(*) FROM pam_sessions WHERE recording_key != ''`).Scan(&recordings); err != nil {
		fmt.Fprintf(os.Stderr, "count the recordings: %v\n", err)
	}
	fmt.Printf("OK: the new vault key now opens %d stored credential(s) and %d recording(s).\nSet SLIPRAIL_VAULT_KEY to the new key before you start the server.\n", count, recordings)
	return 0
}

func runBackup(args []string) int {
	fs := flag.NewFlagSet("backup", flag.ContinueOnError)
	dbPath := fs.String("db", os.Getenv("SLIPRAIL_DB_PATH"), "Path to the database (default: SLIPRAIL_DB_PATH)")
	folder := fs.String("to", "", "Folder to back up the database and the recordings to. Each run adds a copy of the database and the new recordings")
	keep := fs.Int("keep", 14, "With --to, how many copies of the database to keep")
	recordingsDir := fs.String("recordings-dir", os.Getenv("SLIPRAIL_RECORDINGS_DIR"), "With --to, the recordings folder (default: SLIPRAIL_RECORDINGS_DIR, or recordings beside the database)")
	outPath := fs.String("out", "", "File to back up only the database to")
	overwrite := fs.Bool("overwrite", false, "With --out, replace the file if it exists")
	hmacEnv := fs.String("hmac-key-env", "SLIPRAIL_AUDIT_HMAC_KEY", "Environment variable that holds the key of the audit log, if it has one")
	asJSON := fs.Bool("json", false, "Print the result as JSON")
	if err := fs.Parse(args); err != nil {
		return 2
	}

	src, dst, to := strings.TrimSpace(*dbPath), strings.TrimSpace(*outPath), strings.TrimSpace(*folder)
	if src == "" || (dst == "") == (to == "") {
		fmt.Fprintln(os.Stderr, "backup needs the database (--db) and either a folder (--to) or a file (--out)")
		return 2
	}
	absSrc, err := filepath.Abs(src)
	if err != nil {
		fmt.Fprintf(os.Stderr, "resolve --db path: %v\n", err)
		return 2
	}
	var hmacKey []byte
	if envName := strings.TrimSpace(*hmacEnv); envName != "" {
		if raw := strings.TrimSpace(os.Getenv(envName)); raw != "" {
			decoded, decErr := decodeBase64Flexible(raw)
			if decErr != nil {
				fmt.Fprintf(os.Stderr, "invalid base64 HMAC key in %s: %v\n", envName, decErr)
				return 2
			}
			hmacKey = decoded
			defer vault.ZeroBytes(hmacKey)
		}
	}
	if to != "" {
		recordings := cmp.Or(strings.TrimSpace(*recordingsDir), filepath.Join(filepath.Dir(absSrc), "recordings"))
		return runBackupToFolder(absSrc, recordings, to, *keep, hmacKey, *asJSON)
	}

	absDst, err := filepath.Abs(dst)
	if err != nil {
		fmt.Fprintf(os.Stderr, "resolve --out path: %v\n", err)
		return 2
	}
	if absSrc == absDst {
		fmt.Fprintln(os.Stderr, "--out must differ from --db")
		return 2
	}
	verified, sizeBytes, err := backupDatabase(context.Background(), absSrc, absDst, *overwrite, hmacKey)
	if !errors.Is(err, errSameFile) {
		logBackup(absSrc, absDst, hmacKey, err)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		if errors.Is(err, errSameFile) {
			return 2
		}
		return 1
	}
	if *asJSON {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		_ = enc.Encode(map[string]any{
			"status":     "ok",
			"source_db":  absSrc,
			"backup_db":  absDst,
			"size_bytes": sizeBytes,
			"audit":      verified,
		})
	} else {
		fmt.Printf("OK: backed up the database to %s (%d bytes). Its audit log is intact, with %s. %s\n",
			absDst, sizeBytes, count(verified.TotalEvents, "event"), signatures(verified.HMACChecked))
	}
	return 0
}

// signatures says whether the signatures of an audit log were checked, which needs the key of the server.
func signatures(checked bool) string {
	if checked {
		return "Its signatures are right."
	}
	return "Its signatures were not checked, because there is no key in SLIPRAIL_AUDIT_HMAC_KEY."
}

var errSameFile = errors.New("--out must differ from --db")

// backupDatabase copies a database that can be in use, and checks the audit log in the copy before that gets its name.
func backupDatabase(ctx context.Context, absSrc, absDst string, overwrite bool, hmacKey []byte) (verified audit.VerificationResult, sizeBytes int64, err error) {
	srcInfo, err := os.Lstat(absSrc)
	if err != nil {
		return verified, 0, fmt.Errorf("stat source database: %w", err)
	}
	if !srcInfo.Mode().IsRegular() {
		return verified, 0, fmt.Errorf("source database must be a regular file (not a symlink or directory): %s", absSrc)
	}
	checkDestination := func() error {
		fi, err := os.Lstat(absDst)
		switch {
		case err != nil:
			return nil // there is nothing yet
		case os.SameFile(srcInfo, fi):
			return errSameFile
		case fi.Mode()&os.ModeSymlink != 0:
			return fmt.Errorf("refusing to write backup over symlink destination: %s", absDst)
		case fi.IsDir():
			return fmt.Errorf("backup destination is a directory: %s", absDst)
		case !fi.Mode().IsRegular():
			return fmt.Errorf("refusing to write backup over non-regular destination: %s", absDst)
		case !overwrite:
			return fmt.Errorf("backup destination already exists (use --overwrite to replace): %s", absDst)
		}
		return nil
	}
	if err := checkDestination(); err != nil {
		return verified, 0, err
	}

	// Read only: this program can be newer than the server that still uses the database, and must not update it.
	st, err := store.OpenForBackup(absSrc)
	if err != nil {
		return verified, 0, fmt.Errorf("open source database: %w", err)
	}
	defer st.Close()

	outDir := filepath.Dir(absDst)
	if err := os.MkdirAll(outDir, 0o700); err != nil {
		return verified, 0, fmt.Errorf("create output directory: %w", err)
	}
	tmpPath := filepath.Join(outDir, ".sliprail-backup-"+rand.Text()+".tmp")
	defer os.Remove(tmpPath)
	if err := st.BackupTo(ctx, tmpPath); err != nil {
		err = fmt.Errorf("create backup: %w", err)
		if strings.Contains(err.Error(), "readonly") {
			err = fmt.Errorf("%w\nSQLite must be able to write its working files beside the database. Run this as the user that owns %s.", err, filepath.Dir(absSrc))
		}
		return verified, 0, err
	}

	snapshot, err := store.OpenSnapshotReadOnly(tmpPath)
	if err != nil {
		return verified, 0, fmt.Errorf("open backup snapshot for verification: %w", err)
	}
	verified, err = audit.NewLogger(snapshot, hmacKey).VerifyChain(ctx)
	_ = snapshot.Close()
	if err != nil {
		return verified, 0, fmt.Errorf("verify backup audit chain: %w", err)
	}
	if !verified.Valid {
		return verified, 0, fmt.Errorf("FAILED: the audit log is not intact, so there is no backup. The first problem is at event %d: %s", verified.BrokenAtSeq, verified.Error)
	}

	if err := os.Chmod(tmpPath, 0o600); err != nil {
		return verified, 0, fmt.Errorf("restrict backup file permissions: %w", err)
	}
	if !overwrite {
		if err := os.Link(tmpPath, absDst); errors.Is(err, os.ErrExist) {
			return verified, 0, fmt.Errorf("backup destination already exists (use --overwrite to replace): %s", absDst)
		} else if err != nil {
			return verified, 0, fmt.Errorf("finalise backup file: %w", err)
		}
	} else {
		if err := checkDestination(); err != nil { // again, because the copy can have taken a while
			return verified, 0, err
		}
		if err := os.Rename(tmpPath, absDst); err != nil {
			return verified, 0, fmt.Errorf("finalise backup file: %w", err)
		}
	}
	if info, err := os.Lstat(absDst); err == nil {
		sizeBytes = info.Size()
	}
	return verified, sizeBytes, nil
}

func runPruneRecordings(args []string) int {
	fs := flag.NewFlagSet("prune-recordings", flag.ContinueOnError)
	dbPath := fs.String("db", os.Getenv("SLIPRAIL_DB_PATH"), "Path to Sliprail SQLite database (default: SLIPRAIL_DB_PATH)")
	recordingsDir := fs.String("recordings-dir", os.Getenv("SLIPRAIL_RECORDINGS_DIR"), "Canonical recordings storage directory (defaults to <db-dir>/recordings)")
	hmacEnv := fs.String("hmac-key-env", "SLIPRAIL_AUDIT_HMAC_KEY", "Environment variable holding optional base64 audit HMAC key")
	olderThanDays := fs.Int("older-than-days", 90, "Prune closed session recordings older than this many days (minimum 7 without --force)")
	dryRun := fs.Bool("dry-run", false, "Report eligible recordings and reclaimable bytes without deleting files")
	force := fs.Bool("force", false, "Permit retention windows shorter than 7 days")
	asJSON := fs.Bool("json", false, "Output prune summary as JSON")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if strings.TrimSpace(*dbPath) == "" {
		fmt.Fprintln(os.Stderr, "--db is required")
		return 2
	}

	var hmacKey []byte
	if envName := strings.TrimSpace(*hmacEnv); envName != "" {
		if raw := strings.TrimSpace(os.Getenv(envName)); raw != "" {
			decoded, decErr := decodeBase64Flexible(raw)
			if decErr != nil {
				fmt.Fprintf(os.Stderr, "invalid base64 HMAC key in %s: %v\n", envName, decErr)
				return 2
			}
			hmacKey = decoded
			defer vault.ZeroBytes(hmacKey)
		}
	}

	recDir := strings.TrimSpace(*recordingsDir)
	if recDir == "" {
		recDir = filepath.Join(filepath.Dir(*dbPath), "recordings")
	}

	if err := requireExistingRegularFile(*dbPath, "database"); err != nil {
		fmt.Fprintf(os.Stderr, "%v\n", err)
		return 1
	}
	st, err := store.Open(strings.TrimSpace(*dbPath))
	if err != nil {
		fmt.Fprintf(os.Stderr, "open database: %v\n", err)
		return 1
	}
	defer st.Close()

	auditLog := audit.NewLogger(st, hmacKey)
	if err := auditLog.CheckSigningKey(context.Background()); err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 1
	}
	pamSvc := pam.NewService(st, auditLog, false, nil)
	pamSvc.SetRecordingsDir(recDir)
	res, err := pamSvc.PruneRecordings(context.Background(), *olderThanDays, *dryRun, *force, "cli:prune-recordings")
	code := 0
	if err != nil { // it can have deleted others
		fmt.Fprintf(os.Stderr, "not every old recording could be deleted: %v\n", err)
		if res.CutoffTimestamp == "" {
			return 1
		}
		code = 1
	}

	if *asJSON {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		_ = enc.Encode(res)
	} else if res.DryRun {
		fmt.Printf("Nothing was deleted. Without --dry-run, this would delete %s from before %s (%d bytes).\n",
			count(res.EligibleSessions, "recording"), res.CutoffTimestamp, res.BytesReclaimed)
	} else {
		fmt.Printf("Deleted %s from before %s (%d bytes).\n", count(res.PrunedSessions, "recording"), res.CutoffTimestamp, res.BytesReclaimed)
	}
	if res.SkippedUnsafe > 0 {
		fmt.Fprintf(os.Stderr, "warning: %s left alone, because the database points to something that is not a file in the recordings folder\n", map[bool]string{true: "1 recording was", false: fmt.Sprintf("%d recordings were", res.SkippedUnsafe)}[res.SkippedUnsafe == 1])
	}
	return code
}

func runTranscript(args []string) int {
	fs := flag.NewFlagSet("transcript", flag.ContinueOnError)
	filePath := fs.String("file", "", "Path to Sliprail asciicast v2 recording (.cast)")
	outPath := fs.String("out", "", "Optional output path for plain-text transcript (defaults to stdout)")
	dbPath := fs.String("db", os.Getenv("SLIPRAIL_DB_PATH"), "Database with the key of the recording, if it is encrypted")
	vaultKeyEnv := fs.String("vault-key-env", "SLIPRAIL_VAULT_KEY", "Environment variable with the vault key, if the recording is encrypted")
	vaultKeyFile := fs.String("vault-key-file", "", "File with the vault key, instead of the variable")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if strings.TrimSpace(*filePath) == "" {
		fmt.Fprintln(os.Stderr, "--file is required")
		return 2
	}
	vaultKey, err := readVaultKey(*vaultKeyFile, *vaultKeyEnv)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 2
	}
	defer vault.ZeroBytes(vaultKey)
	f, err := openRecordingFile(*filePath, *dbPath, vaultKey)
	if err != nil {
		fmt.Fprintf(os.Stderr, "%v\n", err)
		return 1
	}
	defer f.Close()

	txt, err := sshproxy.RenderAsciicastTranscript(f, sshproxy.TranscriptMeta{})
	if err != nil {
		fmt.Fprintf(os.Stderr, "render transcript: %v\n", err)
		return 1
	}
	if out := strings.TrimSpace(*outPath); out != "" {
		if err := writePrivateOutputFile(out, []byte(txt)); err != nil {
			fmt.Fprintf(os.Stderr, "write transcript file: %v\n", err)
			return 1
		}
		fmt.Printf("OK: wrote plain-text transcript to %s (%d bytes)\n", out, len(txt))
		return 0
	}
	fmt.Print(txt)
	return 0
}

// sizeText writes a number of bytes the way that people read it.
func sizeText(n int64) string {
	for _, u := range []struct {
		size int64
		name string
	}{{1 << 30, "GB"}, {1 << 20, "MB"}, {1 << 10, "KB"}} {
		if n >= u.size {
			return fmt.Sprintf("%.1f %s", float64(n)/float64(u.size), u.name)
		}
	}
	return fmt.Sprintf("%d bytes", n)
}

func runDBStats(args []string) int {
	fs := flag.NewFlagSet("db-stats", flag.ContinueOnError)
	dbPath := fs.String("db", os.Getenv("SLIPRAIL_DB_PATH"), "Path to Sliprail SQLite database")
	asJSON := fs.Bool("json", false, "Output JSON")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if strings.TrimSpace(*dbPath) == "" {
		*dbPath = "./data/sliprail.db"
	}

	st, err := store.OpenReadOnly(*dbPath)
	if err != nil {
		fmt.Fprintf(os.Stderr, "open database read-only: %v\n", err)
		return 1
	}
	defer st.Close()

	stats, err := st.Stats(context.Background(), *dbPath)
	if err != nil {
		fmt.Fprintf(os.Stderr, "collect database stats: %v\n", err)
		return 1
	}

	if *asJSON {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		_ = enc.Encode(stats)
	} else {
		state := "not damaged"
		if !stats.IntegrityOK {
			state = "DAMAGED. Restore the latest backup that passed its check"
		}
		tw := tabwriter.NewWriter(os.Stdout, 0, 4, 2, ' ', 0)
		fmt.Fprintf(tw, "Database:\t%s (schema %d)\n", stats.DBPath, stats.SchemaVersion)
		fmt.Fprintf(tw, "State:\t%s\n", state)
		fmt.Fprintf(tw, "Size:\t%s, and %s of recent changes beside it\n", sizeText(stats.DBBytes), sizeText(stats.WALBytes))
		for _, x := range [][2]string{
			{"Users", "users"}, {"Targets", "targets"}, {"Credentials", "credentials"}, {"Requests", "access_requests"}, {"Sessions", "pam_sessions"},
			{"Commands", "session_commands"}, {"Audit events", "audit_events"}, {"Command rules", "command_policies"}, {"API tokens", "api_tokens"},
		} {
			fmt.Fprintf(tw, "%s:\t%d\n", x[0], stats.TableCounts[x[1]])
		}
		_ = tw.Flush()
	}
	if !stats.IntegrityOK {
		return 1
	}
	return 0
}
