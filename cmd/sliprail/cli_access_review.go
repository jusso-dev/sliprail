package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"net/http"
	"strings"
	"text/tabwriter"

	"github.com/jusso-dev/sliprail/internal/auth"
)

func runCLIAccessReview(args []string, streams cliIO) int {
	fs := flag.NewFlagSet("cli access-review", flag.ContinueOnError)
	fs.SetOutput(streams.Err)
	sessionFile := fs.String("session-file", "", "Session file path")
	dueOnly := fs.Bool("due", false, "Only show accounts that are due soon, overdue, or suspended")
	jsonOut := fs.Bool("json", false, "Emit raw JSON output")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	sess, _, err := loadCLISession(*sessionFile)
	if err != nil {
		fmt.Fprintln(streams.Err, err)
		return 1
	}
	report, err := fetchAccessReviews(sess)
	if err != nil {
		fmt.Fprintf(streams.Err, "access review failed: %v\n", err)
		return 1
	}
	if *dueOnly {
		due := make([]auth.AccessReview, 0, len(report.Reviews))
		for _, r := range report.Reviews {
			switch r.State {
			case auth.AccessDueSoon, auth.AccessOverdue, auth.AccessSuspended:
				due = append(due, r)
			}
		}
		report.Reviews = due
	}
	if *jsonOut {
		_ = json.NewEncoder(streams.Out).Encode(report)
		return 0
	}

	fmt.Fprintf(streams.Out, "Suspend after inactivity: %s | Revalidate every: %s\n",
		dayLimitLabel(report.Policy.InactivityDays), dayLimitLabel(report.Policy.RevalidationDays))
	fmt.Fprintf(streams.Out, "Accounts: %d total, %d due soon, %d overdue, %d suspended\n\n",
		report.Summary.Total, report.Summary.DueSoon, report.Summary.Overdue, report.Summary.Suspended)
	tw := tabwriter.NewWriter(streams.Out, 0, 4, 2, ' ', 0)
	fmt.Fprintln(tw, "EMAIL\tROLE\tSTATE\tIDLE_DAYS\tVALIDATED\tVALIDATED_BY\tREVALIDATE_BY")
	for _, r := range report.Reviews {
		fmt.Fprintf(tw, "%s\t%s\t%s\t%d\t%s\t%s\t%s\n", r.Email, r.Role, r.State, r.InactiveDays,
			dateOnly(r.ValidatedAt), dashIfEmpty(r.ValidatedBy), dateOnly(r.RevalidationDueAt))
	}
	_ = tw.Flush()
	return 0
}

func runCLIRevalidate(args []string, streams cliIO) int {
	fs := flag.NewFlagSet("cli revalidate", flag.ContinueOnError)
	fs.SetOutput(streams.Err)
	sessionFile := fs.String("session-file", "", "Session file path")
	userRefs := fs.String("user", "", "Comma-separated account emails or IDs")
	note := fs.String("note", "", "Why the access is still needed (10 to 500 characters)")
	jsonOut := fs.Bool("json", false, "Emit raw JSON output")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	var refs []string
	for _, ref := range strings.Split(*userRefs, ",") {
		if ref = strings.TrimSpace(ref); ref != "" {
			refs = append(refs, ref)
		}
	}
	if len(refs) == 0 || strings.TrimSpace(*note) == "" {
		fmt.Fprintln(streams.Err, "--user and --note are required")
		return 2
	}
	sess, _, err := loadCLISession(*sessionFile)
	if err != nil {
		fmt.Fprintln(streams.Err, err)
		return 1
	}
	report, err := fetchAccessReviews(sess)
	if err != nil {
		fmt.Fprintf(streams.Err, "revalidate failed: %v\n", err)
		return 1
	}
	ids := make([]string, 0, len(refs))
	for _, ref := range refs {
		id := ""
		for _, r := range report.Reviews {
			if r.UserID == ref || strings.EqualFold(r.Email, ref) {
				id = r.UserID
				break
			}
		}
		if id == "" {
			fmt.Fprintf(streams.Err, "revalidate failed: no account matches %q\n", ref)
			return 1
		}
		ids = append(ids, id)
	}
	var out struct {
		Users []auth.User `json:"users"`
	}
	payload := map[string]any{"user_ids": ids, "note": *note}
	if _, _, err := cliDoJSON(sess.Server, sess.Cookie, http.MethodPost, "/api/v1/access-reviews/revalidate", payload, &out); err != nil {
		fmt.Fprintf(streams.Err, "revalidate failed: %v\n", err)
		return 1
	}
	if *jsonOut {
		_ = json.NewEncoder(streams.Out).Encode(out)
		return 0
	}
	for _, u := range out.Users {
		fmt.Fprintf(streams.Out, "Revalidated %s (%s)\n", u.Email, u.Role)
	}
	return 0
}

func fetchAccessReviews(sess cliSession) (auth.AccessReviewReport, error) {
	var report auth.AccessReviewReport
	_, _, err := cliDoJSON(sess.Server, sess.Cookie, http.MethodGet, "/api/v1/access-reviews", nil, &report)
	return report, err
}

func dayLimitLabel(days int) string {
	if days <= 0 {
		return "off"
	}
	return fmt.Sprintf("%d days", days)
}

func dateOnly(ts string) string {
	if len(ts) < len("2006-01-02") {
		return "-"
	}
	return ts[:len("2006-01-02")]
}

func dashIfEmpty(s string) string {
	if s == "" {
		return "-"
	}
	return s
}
