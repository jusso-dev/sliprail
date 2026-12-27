package compliance

import (
	"encoding/json"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/jusso-dev/sliprail/internal/audit"
)

// healthyMetrics describes a deployment that meets every requirement Sliprail can assess.
func healthyMetrics() Metrics {
	return Metrics{
		TotalTargets: 4, TargetsRequiringApproval: 4, TargetsWithVaultedCreds: 4,
		RecordedSessions: 2, VerifiedRecordings: 2,
		SelfApprovalBlocked: true, SessionBannerEnabled: true, SSHIdleTimeoutMinutes: 15, ConsoleIdleMinutes: 15, SignInHours: 8,
		SIEMSinkConfigured: true, SIEMSinkHealthy: true, AuditHMACEnabled: true,
		AuthMode: "oidc", OIDCEnabled: true, OIDCRequiresMFA: true,
		AccessInactivityDays: 45, AccessRevalidationDays: 365, CredentialMaxAgeDays: 90,
	}
}

var validChain = audit.VerificationResult{Valid: true, TotalEvents: 10}

func assess(t *testing.T, m Metrics, chain audit.VerificationResult) (map[string]ControlAssessment, int, []string) {
	t.Helper()
	e8, related, gaps := evaluateControls(m, chain)
	byID := make(map[string]ControlAssessment)
	for _, c := range append(append([]ControlAssessment{}, e8...), related...) {
		if _, dup := byID[c.ControlID]; dup {
			t.Fatalf("%s is assessed twice", c.ControlID)
		}
		byID[c.ControlID] = c
	}
	level, _ := computeMaturity(e8)
	return byID, level, gaps
}

func TestHealthyDeploymentMeetsEveryAssessableRequirement(t *testing.T) {
	controls, level, gaps := assess(t, healthyMetrics(), validChain)
	if level != 3 {
		t.Fatalf("expected requirements met to Maturity Level 3, got %d (gaps=%v)", level, gaps)
	}
	for id, c := range controls {
		if c.Status != StatusMet && c.Status != StatusExternal {
			t.Errorf("%s: status=%s action=%q", id, c.Status, c.Recommendation)
		}
		if c.Evidence == "" || strings.Contains(c.Evidence, "%!") {
			t.Errorf("%s has missing or malformed evidence: %q", id, c.Evidence)
		}
	}
}

func TestEachWeaknessLowersTheRightControlAndLevel(t *testing.T) {
	brokenChain := audit.VerificationResult{Valid: false, BrokenAtSeq: 7, TotalEvents: 10}
	for _, tc := range []struct {
		name    string
		weaken  func(*Metrics)
		chain   audit.VerificationResult
		control string
		status  ControlStatus
		level   int
	}{
		{"no targets", func(m *Metrics) { m.TotalTargets, m.TargetsRequiringApproval, m.TargetsWithVaultedCreds = 0, 0, 0 }, validChain, "ISM-1507", StatusAttention, 0},
		{"self-approval", func(m *Metrics) { m.SelfApprovalBlocked = false }, validChain, "ISM-1507", StatusAttention, 0},
		{"unapproved target", func(m *Metrics) { m.TargetsRequiringApproval = 3 }, validChain, "ISM-1507", StatusPartial, 0},
		{"revalidation off", func(m *Metrics) { m.AccessRevalidationDays = 0 }, validChain, "ISM-1647", StatusAttention, 1},
		{"revalidation too slow", func(m *Metrics) { m.AccessRevalidationDays = 366 }, validChain, "ISM-1647", StatusPartial, 1},
		{"revalidation overdue", func(m *Metrics) { m.AccountsOverdueRevalidation = 1 }, validChain, "ISM-1647", StatusPartial, 1},
		{"inactivity off", func(m *Metrics) { m.AccessInactivityDays = 0 }, validChain, "ISM-1648", StatusAttention, 1},
		{"inactivity too slow", func(m *Metrics) { m.AccessInactivityDays = 46 }, validChain, "ISM-1648", StatusPartial, 1},
		{"unproxied target", func(m *Metrics) { m.UnproxiedTargets = 1 }, validChain, "ISM-1387", StatusPartial, 1},
		{"unvaulted target", func(m *Metrics) { m.TargetsWithVaultedCreds = 3 }, validChain, "ISM-1685", StatusPartial, 1},
		{"stale credential", func(m *Metrics) { m.StaleCredentials = 1 }, validChain, "ISM-1685", StatusPartial, 1},
		{"SIEM failing", func(m *Metrics) { m.SIEMSinkHealthy = false }, validChain, "ISM-1509", StatusPartial, 1},
		{"events stay on the server", func(m *Metrics) { m.SIEMSinkConfigured, m.SIEMSinkHealthy = false, false }, validChain, "ISM-1650", StatusPartial, 1},
		{"unsigned ledger", func(m *Metrics) { m.AuditHMACEnabled = false }, validChain, "ISM-1815", StatusPartial, 1},
		{"altered recording", func(m *Metrics) { m.VerifiedRecordings = 1 }, validChain, "ISM-1815", StatusAttention, 1},
		{"broken chain", func(*Metrics) {}, brokenChain, "ISM-1815", StatusAttention, 1},
		{"demo mode", func(m *Metrics) { m.DemoModeActive = true }, validChain, "ISM-1508", StatusAttention, 2},
		{"unreviewed break-glass", func(m *Metrics) { m.BreakGlassUnreviewed = 1 }, validChain, "ISM-1649", StatusPartial, 2},
		// These controls sit outside the Essential Eight strategy, so they must not change its level.
		{"no SIEM", func(m *Metrics) { m.SIEMSinkConfigured, m.SIEMSinkHealthy = false, false }, validChain, "ISM-1983", StatusPartial, 1},
		{"MFA not required", func(m *Metrics) { m.OIDCRequiresMFA = false }, validChain, "ISM-1173", StatusPartial, 3},
		{"console idle lock off", func(m *Metrics) { m.ConsoleIdleMinutes = 0 }, validChain, "ISM-0428", StatusPartial, 3},
		{"console idle lock too slow", func(m *Metrics) { m.ConsoleIdleMinutes = 30 }, validChain, "ISM-0428", StatusPartial, 3},
		{"sign-in lasts too long", func(m *Metrics) { m.SignInHours = 13 }, validChain, "ISM-0428", StatusPartial, 3},
		{"RDP hosts need their own banner", func(m *Metrics) { m.RDPTargets = 1 }, validChain, "ISM-0408", StatusPartial, 3},
		{"banner off", func(m *Metrics) { m.SessionBannerEnabled = false }, validChain, "ISM-0408", StatusAttention, 3},
	} {
		t.Run(tc.name, func(t *testing.T) {
			m := healthyMetrics()
			tc.weaken(&m)
			controls, level, gaps := assess(t, m, tc.chain)
			c := controls[tc.control]
			if c.Status != tc.status || level != tc.level {
				t.Fatalf("%s=%s level=%d, want %s level=%d", tc.control, c.Status, level, tc.status, tc.level)
			}
			if c.Recommendation == "" || !strings.Contains(strings.Join(gaps, "\n"), tc.control) {
				t.Fatalf("%s must say how to fix the gap, got action=%q gaps=%v", tc.control, c.Recommendation, gaps)
			}
		})
	}
}

// A recording that is still being made has nothing to check yet, so it is not a failure.
func TestAnOpenSessionIsNotAFailedRecording(t *testing.T) {
	m := healthyMetrics()
	m.RecordedSessions, m.OpenRecordings = m.RecordedSessions+1, 1
	e8, _, _ := evaluateControls(m, validChain)
	for _, c := range e8 {
		if c.ControlID == "ISM-1815" && (c.Status != StatusMet || !strings.Contains(c.Evidence, "2 of 2")) {
			t.Fatalf("got %s: %s", c.Status, c.Evidence)
		}
	}
}

func TestGapsGroupControlsThatShareOneFix(t *testing.T) {
	m := healthyMetrics()
	m.TotalTargets, m.TargetsRequiringApproval, m.TargetsWithVaultedCreds = 0, 0, 0
	_, _, gaps := assess(t, m, validChain)
	if n := strings.Count(strings.Join(gaps, "\n"), "Register your privileged targets."); n != 1 {
		t.Fatalf("expected one combined gap, got %d in %v", n, gaps)
	}
}

func TestIdleTimeoutMustNotExceedTheISMMaximum(t *testing.T) {
	for minutes, want := range map[int]bool{0: true, 15: false, 16: true, 30: true} {
		m := healthyMetrics()
		m.SSHIdleTimeoutMinutes = minutes
		controls, _, _ := assess(t, m, validChain)
		if got := strings.Contains(controls["ISM-0428"].Recommendation, "SLIPRAIL_SSH_IDLE_TIMEOUT"); got != want {
			t.Errorf("idle timeout %d minutes: flagged=%v, want %v", minutes, got, want)
		}
	}
}

func TestMaturitySummaryNeverClaimsFullCoverage(t *testing.T) {
	e8, _, _ := evaluateControls(healthyMetrics(), validChain)
	_, summary := computeMaturity(e8)
	if !strings.Contains(summary, "outside Sliprail") || strings.Contains(strings.ToLower(summary), "achieved") {
		t.Fatalf("summary must disclose what it does not cover, got %q", summary)
	}
}

// TestMaturityLevelsMatchACSC compares every level with the September 2026 ISM, the last release to list them.
func TestMaturityLevelsMatchACSC(t *testing.T) {
	raw, err := os.ReadFile("essential_eight_levels.json")
	if err != nil {
		t.Fatal(err)
	}
	var published struct {
		Levels map[string]int `json:"levels"`
	}
	if err := json.Unmarshal(raw, &published); err != nil {
		t.Fatal(err)
	}
	for _, c := range essentialEightControls {
		if want, ok := published.Levels[c.id]; !ok || c.level != want {
			t.Errorf("%s is listed at Maturity Level %d, but ACSC lists it at %d (found: %t)", c.id, c.level, want, ok)
		}
		delete(published.Levels, c.id)
	}
	if len(published.Levels) != 0 {
		t.Errorf("published levels that no control uses: %v", published.Levels)
	}
}

// TestISMReferencesExistInTheCatalogue keeps every ISM ID in the repository tied to published text,
// and drops catalogue entries that nothing cites any more.
func TestISMReferencesExistInTheCatalogue(t *testing.T) {
	root := filepath.Join("..", "..")
	pattern := regexp.MustCompile(`ISM-\d{4}`)
	cited := map[string]string{}
	for _, dir := range []string{"README.md", ".env.example", "cmd", "deploy", "docs", "internal", "web/src"} {
		err := filepath.WalkDir(filepath.Join(root, dir), func(path string, d fs.DirEntry, err error) error {
			if err != nil {
				return err
			}
			if d.IsDir() {
				if d.Name() == "dist" {
					return filepath.SkipDir
				}
				return nil
			}
			if d.Name() == "ism_controls.json" || d.Name() == "essential_eight_levels.json" {
				return nil
			}
			raw, err := os.ReadFile(path)
			if err != nil {
				return err
			}
			for _, id := range pattern.FindAllString(string(raw), -1) {
				cited[id] = path
			}
			return nil
		})
		if err != nil {
			t.Fatalf("scan %s: %v", dir, err)
		}
	}
	for id, path := range cited {
		if _, ok := ISMControlText(id); !ok {
			t.Errorf("%s cites %s, which is not in ism_controls.json. Check the ID against the ISM, then run scripts/update-ism-controls.py.", path, id)
		}
	}
	for id := range ism.Controls {
		if _, ok := cited[id]; !ok {
			t.Errorf("ism_controls.json contains %s, which nothing cites", id)
		}
	}
}
