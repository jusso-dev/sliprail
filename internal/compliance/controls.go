package compliance

import (
	_ "embed"
	"encoding/json"
	"fmt"
	"strings"

	"github.com/jusso-dev/sliprail/internal/audit"
	"github.com/jusso-dev/sliprail/internal/auth"
	"github.com/jusso-dev/sliprail/internal/config"
)

const (
	frameworkE8        = "Essential Eight (Restrict Administrative Privileges)"
	frameworkISM       = "Australian ISM"
	frameworkAssurance = "APRA CPS 234 and Privacy Act APP 11"

	maxIdleMinutes = 15 // ISM-0428
	maxSignInHours = 12 // ISM-0428
)

// ism_controls.json holds the verbatim text of every ISM control Sliprail cites, extracted from
// ACSC's published catalogue by scripts/update-ism-controls.py.
//
//go:embed ism_controls.json
var ismControlsJSON []byte

var ism = loadISMControls()

type ismControls struct {
	Source   string            `json:"source"`
	Version  string            `json:"version"`
	Controls map[string]string `json:"controls"`
}

func loadISMControls() ismControls {
	var c ismControls
	if err := json.Unmarshal(ismControlsJSON, &c); err != nil {
		panic(fmt.Sprintf("embedded ism_controls.json is invalid: %v", err))
	}
	return c
}

// ISMVersion returns the ISM release the cited control text comes from.
func ISMVersion() string { return ism.Version }

// ISMControlText returns the published text of a cited ISM control.
func ISMControlText(id string) (string, bool) {
	text, ok := ism.Controls[id]
	return text, ok
}

// finding is the outcome of assessing one control.
type finding struct {
	status   ControlStatus
	evidence string
	action   string
}

func met(evidence string, args ...any) finding {
	return finding{status: StatusMet, evidence: fmt.Sprintf(evidence, args...)}
}

func (f finding) partial(action string, args ...any) finding {
	if f.status != StatusAttention {
		f.status = StatusPartial
	}
	return f.needs(action, args...)
}

func (f finding) attention(action string, args ...any) finding {
	f.status = StatusAttention
	return f.needs(action, args...)
}

func (f finding) needs(action string, args ...any) finding {
	f.action = strings.TrimSpace(f.action + " " + fmt.Sprintf(action, args...))
	return f
}

// external marks a requirement Sliprail has no way to observe.
func external(guidance string, args ...any) finding {
	return finding{status: StatusExternal, evidence: fmt.Sprintf(guidance, args...)}
}

type assessor func(m Metrics, chain audit.VerificationResult) finding

func outside(guidance string) assessor {
	return func(Metrics, audit.VerificationResult) finding { return external("%s", guidance) }
}

type controlSpec struct {
	id     string
	level  int // Essential Eight maturity level that introduces the requirement; 0 for ISM-only controls
	assess assessor
}

// essentialEightControls lists every "Restrict administrative privileges" requirement in the
// maturity model, including those Sliprail cannot evidence, so a pack never implies full coverage.
// A test compares the levels with ACSC's published ones in essential_eight_levels.json.
var essentialEightControls = []controlSpec{
	{"ISM-1507", 1, assessRequestValidation},
	{"ISM-0445", 1, outside("Show that each administrator has a separate privileged account, for example from your Entra ID user list.")},
	{"ISM-1175", 1, outside("Show the proxy, firewall, or Conditional Access rules that block privileged accounts from the internet and email.")},
	{"ISM-1883", 1, outside("List the privileged accounts allowed to use online services, and why each needs it.")},
	{"ISM-1380", 1, outside("Show the separate privileged and unprivileged environments that administrators use.")},
	{"ISM-1688", 1, outside("Show the sign-in restrictions on privileged operating environments.")},
	{"ISM-1689", 1, outside("Show the sign-in restrictions that keep privileged accounts off standard workstations.")},

	{"ISM-1647", 2, assessRevalidation},
	{"ISM-1648", 2, assessInactivity},
	{"ISM-1387", 2, assessJumpServer},
	{"ISM-1685", 2, assessManagedCredentials},
	{"ISM-1509", 2, assessAccessLogging},
	{"ISM-1650", 2, assessAccountLogging},
	{"ISM-1815", 2, assessLogProtection},
	{"ISM-1687", 2, outside("Show that privileged environments do not run as virtual machines inside standard workstations.")},
	{"ISM-1906", 2, outside("Show how your SIEM or SOC reviews logs from internet-facing servers.")},
	{"ISM-1228", 2, outside("Show how security events are triaged into incidents.")},
	{"ISM-0123", 2, outside("Show the internal incident reporting process.")},
	{"ISM-0140", 2, outside("Show the process for reporting incidents to ASD.")},
	{"ISM-1819", 2, outside("Provide the incident response plan and records of its use.")},

	{"ISM-1508", 3, assessLeastPrivilege},
	{"ISM-1649", 3, assessJustInTime},
	{"ISM-1898", 3, outside("Show that administrators use Secure Admin Workstations.")},
	{"ISM-1896", 3, outside("Show the memory integrity setting from your endpoint management tool.")},
	{"ISM-1861", 3, outside("Show the LSA protection setting from your endpoint management tool.")},
	{"ISM-1686", 3, outside("Show the Credential Guard setting from your endpoint management tool.")},
	{"ISM-1897", 3, outside("Show the Remote Credential Guard setting from your endpoint management tool.")},
	{"ISM-1907", 3, outside("Show how your SIEM or SOC reviews logs from internal servers.")},
	{"ISM-0109", 3, outside("Show how your SIEM or SOC reviews logs from workstations.")},
}

// relatedISMControls are further ISM controls that Sliprail supports beyond the Essential Eight strategy.
var relatedISMControls = []controlSpec{
	{id: "ISM-1173", assess: assessMFA},
	{id: "ISM-1682", assess: outside("Show the phishing-resistant methods, such as passkeys, enforced in your identity provider. Sliprail's own TOTP codes are not phishing-resistant.")},
	{id: "ISM-1683", assess: assessMFALogging},
	{id: "ISM-0421", assess: assessPasswordLength},
	{id: "ISM-1403", assess: assessLockout},
	{id: "ISM-0428", assess: assessSessionLock},
	{id: "ISM-0408", assess: assessBanner},
	{id: "ISM-1402", assess: assessCredentialProtection},
	{id: "ISM-1612", assess: assessBreakGlassUse},
	{id: "ISM-1613", assess: assessBreakGlassLogging},
	{id: "ISM-1983", assess: assessLogForwarding},
	{id: "ISM-1988", assess: assessLogRetention},
}

func evaluateControls(m Metrics, chain audit.VerificationResult) (e8, related []ControlAssessment, gaps []string) {
	gapControls := make(map[string][]string) // action -> controls it would fix
	var actions []string
	evaluate := func(spec controlSpec, framework string) ControlAssessment {
		text, ok := ISMControlText(spec.id)
		if !ok {
			panic("uncatalogued ISM control " + spec.id)
		}
		f := spec.assess(m, chain)
		c := ControlAssessment{
			ControlID:      spec.id,
			Framework:      framework,
			Title:          text,
			Status:         f.status,
			Evidence:       f.evidence,
			Recommendation: f.action,
		}
		if spec.level > 0 {
			c.MaturityLevel = fmt.Sprintf("Maturity Level %d", spec.level)
			c.level = spec.level
		}
		if f.action != "" {
			if _, seen := gapControls[f.action]; !seen {
				actions = append(actions, f.action)
			}
			gapControls[f.action] = append(gapControls[f.action], spec.id)
		}
		return c
	}
	for _, spec := range essentialEightControls {
		e8 = append(e8, evaluate(spec, frameworkE8))
	}
	for _, spec := range relatedISMControls {
		related = append(related, evaluate(spec, frameworkISM))
	}
	related = append(related, ControlAssessment{
		ControlID: "CPS-234 / APP-11",
		Framework: frameworkAssurance,
		Title:     "Information security capability and reasonable steps to protect personal information.",
		Status:    StatusExternal,
		Evidence: "Sliprail runs entirely on infrastructure you choose and has no telemetry. " +
			"Confirm where the server, its database, recordings, and backups are hosted. The declared location is not verified.",
	})
	for _, action := range actions {
		gaps = append(gaps, fmt.Sprintf("%s (%s)", action, strings.Join(gapControls[action], ", ")))
	}
	return e8, related, gaps
}

// computeMaturity returns the highest level at which every requirement Sliprail can assess is met.
// It never claims the organisation has reached that level, because other requirements sit elsewhere.
func computeMaturity(e8 []ControlAssessment) (level int, summary string) {
	externalCount := 0
	firstUnmet := 4
	for _, c := range e8 {
		switch {
		case c.Status == StatusExternal:
			externalCount++
		case c.Status != StatusMet && c.level < firstUnmet:
			firstUnmet = c.level
		}
	}
	level = firstUnmet - 1
	elsewhere := fmt.Sprintf("A further %d requirements sit outside Sliprail and need their own evidence.", externalCount)
	if level == 0 {
		return level, "Some Maturity Level 1 requirements that Sliprail can assess are not met. " + elsewhere
	}
	return level, fmt.Sprintf("Every requirement Sliprail can assess is met up to Maturity Level %d. %s", level, elsewhere)
}

func assessRequestValidation(m Metrics, _ audit.VerificationResult) finding {
	f := met("%d of %d targets require approval, and %d of those need two approvers. Every request records a reason. In this period: %d requests, %d approved, %d denied.",
		m.TargetsRequiringApproval, m.TotalTargets, m.DualApprovalTargets, m.RequestsInWindow, m.RequestsApproved, m.RequestsDenied)
	if m.TotalTargets == 0 {
		return f.attention("Register your privileged targets.")
	}
	if !m.SelfApprovalBlocked {
		f = f.attention("Set SLIPRAIL_ALLOW_SELF_APPROVAL=false so nobody can approve their own request.")
	}
	if n := m.TotalTargets - m.TargetsRequiringApproval; n > 0 {
		f = f.partial("Require approval on %s that can be used without it.", count(n, "target"))
	}
	return f
}

func assessRevalidation(m Metrics, _ audit.VerificationResult) finding {
	if m.AccessRevalidationDays <= 0 {
		return met("Sliprail is not enforcing revalidation.").
			attention("Set SLIPRAIL_ACCESS_REVALIDATION_DAYS to %d or less.", config.DefaultAccessRevalidationDays)
	}
	f := met("Sliprail suspends an account when an administrator has not revalidated it for %d days. %s overdue.",
		m.AccessRevalidationDays, count(m.AccountsOverdueRevalidation, "enabled account is", "enabled accounts are"))
	if m.AccessRevalidationDays > config.DefaultAccessRevalidationDays {
		f = f.partial("Lower SLIPRAIL_ACCESS_REVALIDATION_DAYS to %d or less.", config.DefaultAccessRevalidationDays)
	}
	if m.AccountsOverdueRevalidation > 0 {
		f = f.partial("Have another administrator review %s.", count(m.AccountsOverdueRevalidation, "overdue account"))
	}
	return f
}

func assessInactivity(m Metrics, _ audit.VerificationResult) finding {
	if m.AccessInactivityDays <= 0 {
		return met("Sliprail is not suspending inactive accounts.").
			attention("Set SLIPRAIL_ACCESS_INACTIVITY_DAYS to %d or less.", config.DefaultAccessInactivityDays)
	}
	f := met("Sliprail suspends an account after %d days without a sign-in. A review restarts the count. %s past the limit, and %s suspended now.",
		m.AccessInactivityDays, count(m.AccountsOverdueInactive, "enabled account is", "enabled accounts are"), count(m.AccountsSuspended, "account is", "accounts are"))
	if m.AccessInactivityDays > config.DefaultAccessInactivityDays {
		f = f.partial("Lower SLIPRAIL_ACCESS_INACTIVITY_DAYS to %d or less.", config.DefaultAccessInactivityDays)
	}
	if m.AccountsOverdueInactive > 0 {
		f = f.partial("Review %s still enabled.", count(m.AccountsOverdueInactive, "inactive account that is", "inactive accounts that are"))
	}
	return f
}

func assessJumpServer(m Metrics, _ audit.VerificationResult) finding {
	proxied := m.TotalTargets - m.UnproxiedTargets
	f := met("Sliprail is the jump server for %s, with %s in this period. Sliprail cannot see direct connections, so also show the network rules that block them.",
		count(proxied, "SSH, RDP, or Kubernetes target"), count(m.SessionsInWindow, "session"))
	if m.TotalTargets == 0 {
		return f.attention("Register your privileged targets.")
	}
	if m.UnproxiedTargets > 0 {
		f = f.partial("Sessions on %s do not run through Sliprail. Set SLIPRAIL_GUACD_ADDR for remote desktop, add a token to Kubernetes targets, and use another jump server for cloud CLI access.", count(m.UnproxiedTargets, "target"))
	}
	return f
}

func assessManagedCredentials(m Metrics, _ audit.VerificationResult) finding {
	f := met("%d of %d targets use a stored credential or short-lived SSH certificates. Sliprail manages %s: %d of its own, %d in Keyring, and %d in Azure Key Vault. Sliprail generates its own SSH keys, but cannot check the strength of imported passwords.",
		m.TargetsWithVaultedCreds, m.TotalTargets, count(m.TotalCredentials, "credential"), m.LocalVaultCredentials, m.KeyringCredentials, m.AzureKeyVaultCredentials)
	return withCredentialGaps(f, m)
}

func assessCredentialProtection(m Metrics, _ audit.VerificationResult) finding {
	f := met("Sliprail stores secrets encrypted with AES-256-GCM, or reads them from Keyring or Azure Key Vault when needed. It never returns a stored secret, and it kept %s out of the command log in this period.",
		count(m.RedactedPromptInputs, "hidden entry", "hidden entries"))
	return withCredentialGaps(f, m)
}

func withCredentialGaps(f finding, m Metrics) finding {
	if m.TotalTargets == 0 {
		return f.attention("Register your privileged targets.")
	}
	if n := m.TotalTargets - m.TargetsWithVaultedCreds; n > 0 {
		f = f.partial("Add a credential or turn on SSH certificates for %s without either.", count(n, "target"))
	}
	if m.StaleCredentials > 0 {
		f = f.partial("Replace %s older than %d days.", count(m.StaleCredentials, "credential"), m.CredentialMaxAgeDays)
	}
	return f
}

func assessAccessLogging(m Metrics, chain audit.VerificationResult) finding {
	f := met("Requests, approvals, sessions, and %s in this period are in one audit log of %d events. %s",
		count(m.TotalAuditedCommands, "command"), chain.TotalEvents, sinkEvidence(m))
	return withLedgerGaps(f, m, chain)
}

func assessAccountLogging(m Metrics, chain audit.VerificationResult) finding {
	f := met("Sliprail logs each account it creates, suspends, or disables, and each role change, including roles that change through identity provider groups. Your identity provider logs the group changes themselves.")
	return withLedgerGaps(f, m, chain)
}

// withLedgerGaps adds what is missing for events that have to be centrally logged. An audit log that stays on this
// server is not that.
func withLedgerGaps(f finding, m Metrics, chain audit.VerificationResult) finding {
	if !chain.Valid {
		f = f.attention("Investigate the broken audit hash chain immediately.")
	}
	switch {
	case m.AuditLogCollected:
	case m.SIEMSinkConfigured && !m.SIEMSinkHealthy:
		f = f.partial("Restore the connection to your SIEM.")
	case !m.SIEMSinkConfigured:
		f = f.partial("Send the audit log to your SIEM with SLIPRAIL_AUDIT_SINK_URL, or let your SIEM collect it with an API token that has the audit:read scope.")
	}
	return f
}

func sinkEvidence(m Metrics) string {
	switch {
	case m.SIEMSinkConfigured && m.SIEMSinkHealthy:
		return "Events also go to your SIEM within a few seconds. If it cannot be reached, it gets them later."
	case m.SIEMSinkConfigured:
		return "Forwarding to your SIEM is currently failing."
	case m.AuditLogCollected:
		return "Another system has collected the audit log with an API token in the last 24 hours. Confirm that it is your SIEM."
	default:
		return "Live SIEM forwarding is off."
	}
}

func assessLogProtection(m Metrics, chain audit.VerificationResult) finding {
	signing := "Events are not signed."
	if m.AuditHMACEnabled {
		signing = fmt.Sprintf("Events are signed with a separate key from event %d, which also protects the events before it.", max(chain.SignedFromSeq, 1))
	}
	f := met("Each event is chained to the last with SHA-256, and the chain verified across %d events. %s %d of %d session recordings matched their stored hash.",
		chain.TotalEvents, signing, m.VerifiedRecordings, m.RecordedSessions-m.OpenRecordings)
	if !chain.Valid {
		f.evidence = fmt.Sprintf("The audit hash chain failed verification at event %d. %d of %d session recordings matched their stored hash.",
			chain.BrokenAtSeq, m.VerifiedRecordings, m.RecordedSessions-m.OpenRecordings)
		f = f.attention("Investigate the broken audit hash chain immediately.")
	}
	if n := m.RecordedSessions - m.OpenRecordings - m.VerifiedRecordings; n > 0 {
		f = f.attention("Investigate %s changed after the session.", count(n, "recording that was", "recordings that were"))
	}
	if !m.AuditHMACEnabled {
		f = f.partial("Set SLIPRAIL_AUDIT_HMAC_KEY. Without it, someone who can write to the database could rebuild the chain.")
	}
	return f
}

func assessLeastPrivilege(m Metrics, _ audit.VerificationResult) finding {
	f := met("Nobody has standing access to a target. Each grant covers one person and one target. Limited to certain people: %s. With their own approvers: %s. Limited to set network ranges: %s. Targets by tier: %d Tier 0, %d Tier 1, %d Tier 2.",
		count(m.TargetsWithPrincipalScope, "target"), count(m.TargetsWithApprovers, "target"), count(m.TargetsWithCIDRAllowlist, "target"), m.Tier0Targets, m.Tier1Targets, m.Tier2Targets)
	if m.TotalTargets == 0 {
		return f.attention("Register your privileged targets.")
	}
	if m.DemoModeActive {
		f = f.attention("Set SLIPRAIL_DEMO_MODE=false. Demo accounts share a published password, so anyone could sign in as an administrator.")
	}
	if n := m.TotalTargets - m.TargetsRequiringApproval; n > 0 {
		f = f.partial("Require approval on %s that can be used without it.", count(n, "target"))
	}
	return f
}

func assessJustInTime(m Metrics, _ audit.VerificationResult) finding {
	f := met("Every grant expires automatically. In this period the average grant was %.1f minutes and the longest was %d minutes. %s expired, %d revoked, and %s ended early.",
		m.MeanGrantDurationMinutes, m.MaxGrantDurationMinutes, count(m.GrantsExpired, "grant"), m.RequestsRevoked, count(m.KilledSessions, "session"))
	if m.TotalTargets == 0 {
		return f.attention("Register your privileged targets.")
	}
	return withBreakGlassGaps(f, m)
}

func withBreakGlassGaps(f finding, m Metrics) finding {
	if !m.SelfApprovalBlocked {
		f = f.partial("Set SLIPRAIL_ALLOW_SELF_APPROVAL=false so nobody can review their own emergency access.")
	}
	if m.BreakGlassUnreviewed > 0 {
		f = f.partial("Review %s that nobody has reviewed yet.", count(m.BreakGlassUnreviewed, "emergency use", "emergency uses"))
	}
	return f
}

func assessBreakGlassUse(m Metrics, _ audit.VerificationResult) finding {
	reviewer := "someone else"
	if !m.SelfApprovalBlocked {
		reviewer = "an approver, administrator, or auditor, who can be the person who used it because self-approval is on"
	}
	f := met("Emergency access needs a reason and an incident number, lasts up to 15 minutes, and must be reviewed afterwards by %s. It was used %s in this period. %s still not reviewed, from any period.",
		reviewer, count(m.BreakGlassRequests, "time"), count(m.BreakGlassUnreviewed, "use is", "uses are"))
	return withBreakGlassGaps(f, m)
}

func assessBreakGlassLogging(m Metrics, chain audit.VerificationResult) finding {
	return withLedgerGaps(met("Each use of emergency access is a critical event in the audit log. %s", sinkEvidence(m)), m, chain)
}

func assessMFA(m Metrics, _ audit.VerificationResult) finding {
	f := met("Sign-in mode is %s. %s no MFA. Sliprail requires proof of MFA from the identity provider: %s.",
		m.AuthMode, count(m.LocalAccountsWithoutMFA, "enabled local account has", "enabled local accounts have"), yesNo(m.OIDCEnabled && m.OIDCRequiresMFA))
	if m.DemoModeActive {
		f = f.attention("Set SLIPRAIL_DEMO_MODE=false. Demo accounts sign in without MFA.")
	}
	if m.LocalSignInEnabled && m.LocalAccountsWithoutMFA > 0 {
		f = f.partial("Turn on MFA for %s without it, or use your identity provider instead.", count(m.LocalAccountsWithoutMFA, "local account"))
	}
	if m.OIDCEnabled && !m.OIDCRequiresMFA {
		f = f.partial("Set SLIPRAIL_OIDC_REQUIRE_MFA=true so Sliprail refuses sign-ins without MFA.")
	}
	return f
}

func assessMFALogging(m Metrics, chain audit.VerificationResult) finding {
	return withLedgerGaps(met("Sliprail logs successful and failed TOTP sign-ins and refused identity provider sign-ins. Your identity provider logs its own MFA prompts."), m, chain)
}

func assessPasswordLength(m Metrics, _ audit.VerificationResult) finding {
	if !m.LocalSignInEnabled {
		return external("Local sign-in is off. Show the password policy in your identity provider.")
	}
	f := met("New local passwords need at least %d characters, and common words with padding are refused. Passwords set before this rule are not checked until they change.", auth.MinPasswordLength)
	if m.DemoModeActive {
		f = f.attention("Set SLIPRAIL_DEMO_MODE=false. Demo accounts share a short, published password.")
	}
	return f
}

func assessLockout(m Metrics, _ audit.VerificationResult) finding {
	if !m.LocalSignInEnabled {
		return external("Local sign-in is off. Show the lockout policy in your identity provider.")
	}
	return met("Local accounts lock for 15 minutes after 5 failed sign-ins. %s locked now.", count(m.LockedAccounts, "account is", "accounts are"))
}

func assessSessionLock(m Metrics, _ audit.VerificationResult) finding {
	limit := func(minutes float64) string {
		if minutes <= 0 {
			return "have no idle limit"
		}
		return fmt.Sprintf("end after %s without activity", amount(minutes, "minute"))
	}
	f := met("Privileged sessions %s. Console and CLI sign-ins %s, last at most %s, and then need a full sign-in. If you use an identity provider, also show that its sign-in frequency policy asks for every factor again.",
		limit(float64(m.SSHIdleTimeoutMinutes)), limit(m.ConsoleIdleMinutes), amount(m.SignInHours, "hour"))
	if m.SSHIdleTimeoutMinutes <= 0 || m.SSHIdleTimeoutMinutes > maxIdleMinutes {
		f = f.partial("Set SLIPRAIL_SSH_IDLE_TIMEOUT to %dm or less.", maxIdleMinutes)
	}
	if m.SignInHours > maxSignInHours {
		f = f.partial("Set SLIPRAIL_SESSION_TTL to %dh or less.", maxSignInHours)
	}
	if m.ConsoleIdleMinutes <= 0 || m.ConsoleIdleMinutes > maxIdleMinutes {
		f = f.partial("Set SLIPRAIL_CONSOLE_IDLE_TIMEOUT to %dm or less.", maxIdleMinutes)
	}
	return f
}

func assessBanner(m Metrics, _ audit.VerificationResult) finding {
	if m.SessionBannerEnabled {
		f := met("An authorised-use and recording notice appears at the start of every SSH session, and is kept in the recording.")
		if m.RDPTargets > 0 {
			f = f.partial("RDP sessions do not show the notice. Set a logon message on the %s through Group Policy.", count(m.RDPTargets, "RDP target"))
		}
		return f
	}
	return met("The session notice is turned off.").attention("Remove SLIPRAIL_SESSION_BANNER=off to restore the default notice, or set your own wording.")
}

func assessLogForwarding(m Metrics, _ audit.VerificationResult) finding {
	f := met("%s", sinkEvidence(m))
	if !m.SIEMSinkConfigured {
		return f.partial("Set SLIPRAIL_AUDIT_SINK_URL to forward events to Microsoft Sentinel, Wedgetail, or another SIEM as they occur.")
	}
	if !m.SIEMSinkHealthy {
		return f.attention("Restore the connection to your SIEM.")
	}
	return f
}

func assessLogRetention(m Metrics, chain audit.VerificationResult) finding {
	oldest := australianDate(m.OldestAuditEventAt)
	if oldest == "" {
		oldest = "none yet"
	}
	return met("Sliprail never deletes ledger events, and they stay searchable in the console. The ledger holds %d events. Oldest: %s.", chain.TotalEvents, oldest)
}

func yesNo(v bool) string {
	if v {
		return "yes"
	}
	return "no"
}

// count writes a number with its noun, such as "1 target" or "3 targets". Give the plural if it does not just add an s.
func count(n int, one string, many ...string) string {
	switch {
	case n == 1:
		return "1 " + one
	case len(many) > 0:
		return fmt.Sprintf("%d %s", n, many[0])
	default:
		return fmt.Sprintf("%d %ss", n, one)
	}
}

// amount is count for a number that may have a fraction, such as "7.5 minutes".
func amount(n float64, one string) string {
	if n == 1 {
		return "1 " + one
	}
	return fmt.Sprintf("%.4g %ss", n, one)
}
