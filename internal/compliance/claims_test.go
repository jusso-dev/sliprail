package compliance

import (
	"slices"
	"strings"
	"testing"

	"github.com/jusso-dev/sliprail/internal/audit"
)

func metricsWithoutASIEM() Metrics {
	return Metrics{TotalTargets: 3, TargetsRequiringApproval: 3, TargetsWithVaultedCreds: 3, TotalCredentials: 1, LocalVaultCredentials: 1, SelfApprovalBlocked: true,
		AccessInactivityDays: 45, AccessRevalidationDays: 365, AuditHMACEnabled: true, SSHIdleTimeoutMinutes: 15, ConsoleIdleMinutes: 15, SignInHours: 8, SessionBannerEnabled: true}
}

// Without a SIEM, nothing leaves the server. The report says so for ISM-1983, and still says that events are "centrally
// logged" as four other controls ask.
func TestCentrallyLoggedWithoutASIEM(t *testing.T) {
	m := metricsWithoutASIEM()
	e8, related, _ := evaluateControls(m, audit.VerificationResult{Valid: true, TotalEvents: 10})
	level, summary := computeMaturity(e8)
	forwarding := ControlStatus("")
	var claimed []string
	for _, c := range slices.Concat(e8, related) {
		if c.ControlID == "ISM-1983" {
			forwarding = c.Status
		}
		if strings.Contains(c.Title, "centrally logged") && c.Status == StatusMet {
			claimed = append(claimed, c.ControlID+": "+c.Title+" -> "+c.Evidence)
		}
	}
	if len(claimed) > 0 {
		t.Errorf("no SIEM is set up (ISM-1983 is %q), but these are met:\n%s\nand the result is level %d: %s", forwarding, strings.Join(claimed, "\n"), level, summary)
	}
}

// With SLIPRAIL_ALLOW_SELF_APPROVAL=true, people can review their own emergency access.
func TestEmergencyReviewBySomeoneElse(t *testing.T) {
	m := metricsWithoutASIEM()
	m.SelfApprovalBlocked, m.BreakGlassRequests = false, 1
	f := assessBreakGlassUse(m, audit.VerificationResult{Valid: true})
	if f.status == StatusMet && strings.Contains(f.evidence, "must be reviewed by someone else") {
		t.Errorf("self-approval is on, but the report says %q: %s", f.status, f.evidence)
	}
}

// docs/compliance.md: "If a line names a control that is not in the report, Sliprail does not start".
func TestFirstReferenceIsNotDropped(t *testing.T) {
	refs, err := parseReferences([]byte("1507,AE-1\nISM-1648,AE-2\n"))
	if err == nil && len(refs) != 2 {
		t.Errorf("the first line has a wrong control and is dropped without a word: %v", refs)
	}
}
