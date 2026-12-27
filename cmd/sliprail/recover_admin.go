package main

import (
	"context"
	"flag"
	"fmt"
	"os"
	"strings"

	"github.com/jusso-dev/sliprail/internal/audit"
	"github.com/jusso-dev/sliprail/internal/auth"
	"github.com/jusso-dev/sliprail/internal/config"
	"github.com/jusso-dev/sliprail/internal/store"
	"github.com/jusso-dev/sliprail/internal/vault"
)

func runRecoverAdmin(args []string) int {
	fs := flag.NewFlagSet("recover-admin", flag.ContinueOnError)
	dbPath := fs.String("db", os.Getenv("SLIPRAIL_DB_PATH"), "Path to the Sliprail database (default: SLIPRAIL_DB_PATH)")
	email := fs.String("email", "", "Account to restore, or to create if it does not exist")
	passwordEnv := fs.String("password-env", "SLIPRAIL_RECOVERY_PASSWORD", "Environment variable holding the new password for a local account")
	resetMFA := fs.Bool("reset-mfa", false, "Also remove the account's TOTP enrolment")
	hmacEnv := fs.String("hmac-key-env", "SLIPRAIL_AUDIT_HMAC_KEY", "Environment variable holding the audit signing key, if the ledger is signed")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	db := strings.TrimSpace(*dbPath)
	if db == "" || strings.TrimSpace(*email) == "" {
		fmt.Fprintln(os.Stderr, "--db and --email are required")
		return 2
	}
	if err := requireExistingRegularFile(db, "database"); err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 1
	}
	var hmacKey []byte
	if raw := strings.TrimSpace(os.Getenv(strings.TrimSpace(*hmacEnv))); raw != "" {
		decoded, err := decodeBase64Flexible(raw)
		if err != nil {
			fmt.Fprintf(os.Stderr, "%s is not valid base64\n", *hmacEnv)
			return 2
		}
		hmacKey = decoded
		defer vault.ZeroBytes(hmacKey)
	}
	st, err := store.Open(db)
	if err != nil {
		fmt.Fprintf(os.Stderr, "open database: %v\n", err)
		return 1
	}
	defer st.Close()

	ctx := context.Background()
	ledger := audit.NewLogger(st, hmacKey)
	if err := ledger.CheckSigningKey(ctx); err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 1
	}
	svc := auth.NewService(st, &config.Config{AuthMode: config.AuthModeLocal}, ledger)
	user, err := svc.RecoverAdmin(ctx, *email, os.Getenv(strings.TrimSpace(*passwordEnv)), *resetMFA)
	if err != nil {
		fmt.Fprintf(os.Stderr, "recovery failed: %v\n", err)
		if strings.Contains(err.Error(), "password") {
			fmt.Fprintf(os.Stderr, "Set the new password in %s.\n", *passwordEnv)
		}
		return 1
	}
	if user.AuthProvider != "local" {
		fmt.Printf("%s is enabled as an administrator. They sign in through your identity provider, which sets the role again at sign-in, so check their group.\n", user.Email)
		return 0
	}
	if strings.EqualFold(strings.TrimSpace(os.Getenv("SLIPRAIL_AUTH_MODE")), string(config.AuthModeOIDC)) {
		fmt.Printf("%s is an administrator with the new password, but this server accepts only your identity provider. "+
			"Set SLIPRAIL_AUTH_MODE=hybrid and restart Sliprail to sign in with the password.\n", user.Email)
		return 0
	}
	fmt.Printf("%s can now sign in as an administrator with the new password.\n", user.Email)
	return 0
}
