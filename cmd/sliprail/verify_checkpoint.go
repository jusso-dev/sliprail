package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/jusso-dev/sliprail/internal/audit"
	"github.com/jusso-dev/sliprail/internal/store"
	"github.com/jusso-dev/sliprail/internal/vault"
)

func runVerifyCheckpoint(args []string) int {
	fs := flag.NewFlagSet("verify-checkpoint", flag.ContinueOnError)
	cpPath := fs.String("checkpoint", "", "Path to archived Sliprail Audit Checkpoint JSON file")
	dbPath := fs.String("db", "", "Path to Sliprail SQLite database (mutually exclusive with --file)")
	filePath := fs.String("file", "", "Path to exported SliprailAudit_CL JSONL file (mutually exclusive with --db)")
	hmacEnv := fs.String("hmac-key-env", "SLIPRAIL_AUDIT_HMAC_KEY", "Environment variable holding optional base64 HMAC key")
	asJSON := fs.Bool("json", false, "Output checkpoint verification report as JSON")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if strings.TrimSpace(*cpPath) == "" {
		fmt.Fprintln(os.Stderr, "--checkpoint is required")
		return 2
	}
	if (*dbPath == "" && *filePath == "") || (*dbPath != "" && *filePath != "") {
		fmt.Fprintln(os.Stderr, "specify exactly one of --db or --file")
		return 2
	}

	cf, fi, err := openExistingRegularFile(*cpPath, "checkpoint file")
	if err != nil {
		fmt.Fprintf(os.Stderr, "%v\n", err)
		return 1
	}
	const maxCheckpointBytes = 1024 * 1024
	if fi.Size() > maxCheckpointBytes {
		_ = cf.Close()
		fmt.Fprintf(os.Stderr, "checkpoint file exceeds %d byte limit\n", maxCheckpointBytes)
		return 1
	}
	rawCP, err := io.ReadAll(io.LimitReader(cf, maxCheckpointBytes+1))
	_ = cf.Close()
	if err != nil {
		fmt.Fprintf(os.Stderr, "read checkpoint file: %v\n", err)
		return 1
	}
	if len(rawCP) > maxCheckpointBytes {
		fmt.Fprintf(os.Stderr, "checkpoint file exceeds %d byte limit\n", maxCheckpointBytes)
		return 1
	}
	var cp audit.Checkpoint
	if err := json.Unmarshal(rawCP, &cp); err != nil {
		fmt.Fprintf(os.Stderr, "parse checkpoint JSON: %v\n", err)
		return 1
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

	var res audit.CheckpointVerificationResult
	if *dbPath != "" {
		st, openErr := store.OpenReadOnly(strings.TrimSpace(*dbPath))
		if openErr != nil {
			fmt.Fprintf(os.Stderr, "open database read-only: %v\n", openErr)
			return 1
		}
		defer st.Close()
		res, err = audit.NewLogger(st, hmacKey).VerifyCheckpointAgainstDB(context.Background(), cp)
	} else {
		f, _, openErr := openExistingRegularFile(*filePath, "JSONL file")
		if openErr != nil {
			fmt.Fprintf(os.Stderr, "%v\n", openErr)
			return 1
		}
		defer f.Close()
		res, err = audit.VerifyCheckpointAgainstJSONL(cp, f, hmacKey)
	}
	if err != nil {
		fmt.Fprintf(os.Stderr, "checkpoint verification error: %v\n", err)
		return 1
	}

	if *asJSON {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		_ = enc.Encode(res)
	} else if res.Valid {
		fmt.Printf("OK: the audit log still has everything from the time of this checkpoint, up to event %d. It has %s now. %s\n",
			res.CheckpointSeq, count(res.LedgerLastSeq, "event"), signatures(res.HMACChecked))
	} else {
		fmt.Fprintf(os.Stderr, "FAILED: the audit log does not fit this checkpoint, so someone may have changed or replaced it: %s\n", res.Error)
	}

	if !res.Valid {
		return 1
	}
	return 0
}
