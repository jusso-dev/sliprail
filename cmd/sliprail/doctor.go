package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"strings"

	"github.com/jusso-dev/sliprail/internal/compliance"
	"github.com/jusso-dev/sliprail/internal/config"
)

// DoctorCheck aliases compliance.PostureCheck so CLI and Web Console share one source of truth.
type DoctorCheck = compliance.PostureCheck

// DoctorReport aliases compliance.PostureReport so CLI and Web Console share one source of truth.
type DoctorReport = compliance.PostureReport

func runDoctor(args []string) int {
	fs := flag.NewFlagSet("doctor", flag.ContinueOnError)
	dbOverride := fs.String("db", "", "Path to Sliprail SQLite database (defaults to SLIPRAIL_DB_PATH)")
	recOverride := fs.String("recordings-dir", "", "Path to recordings directory (defaults to SLIPRAIL_RECORDINGS_DIR)")
	asJSON := fs.Bool("json", false, "Output diagnostic report as JSON")
	strict := fs.Bool("strict", false, "Exit with code 1 if any warnings or failures are present")
	if err := fs.Parse(args); err != nil {
		return 2
	}

	cfg, cfgErr := config.LoadFromEnv()
	report := evaluateDoctor(context.Background(), cfg, cfgErr, strings.TrimSpace(*dbOverride), strings.TrimSpace(*recOverride))

	if *asJSON {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		_ = enc.Encode(report)
	} else {
		fmt.Printf("Sliprail doctor (version %s)\n", report.Version)
		if report.Organisation != "" {
			fmt.Printf("Organisation: %s\n", report.Organisation)
		}
		fmt.Printf("Database: %s\n\n", report.DBPath)
		for _, chk := range report.Checks {
			tag := "[PASS]"
			switch chk.Status {
			case "warn":
				tag = "[WARN]"
			case "fail":
				tag = "[FAIL]"
			}
			fmt.Printf("%-6s %-28s %s\n", tag, chk.ID, chk.Summary)
			if chk.Recommendation != "" {
				fmt.Printf("       -> %s\n", chk.Recommendation)
			}
		}
		fmt.Printf("\nSummary: %d passed, %d warnings, %d failures (overall: %s)\n",
			report.Passed, report.Warnings, report.Failures, strings.ToUpper(report.OverallStatus))
	}

	if report.Failures > 0 {
		return 1
	}
	if *strict && report.Warnings > 0 {
		return 1
	}
	return 0
}

func evaluateDoctor(ctx context.Context, cfg *config.Config, cfgErr error, dbOverride, recOverride string) DoctorReport {
	return compliance.EvaluatePosture(ctx, cfg, cfgErr, nil, dbOverride, recOverride)
}
