package sshproxy

import (
	"errors"
	"fmt"
	"path"
	"regexp"
	"strings"
	"sync"

	"github.com/jusso-dev/sliprail/internal/pam"
)

const maxCachedPolicyRegexes = 256

var (
	policyRegexCacheMu sync.RWMutex
	policyRegexCache   = make(map[string]*regexp.Regexp)
)

func compilePolicyRegex(pattern string) (*regexp.Regexp, error) {
	policyRegexCacheMu.RLock()
	re, ok := policyRegexCache[pattern]
	policyRegexCacheMu.RUnlock()
	if ok {
		return re, nil
	}
	compiled, err := regexp.Compile(pattern)
	if err != nil {
		return nil, err
	}
	policyRegexCacheMu.Lock()
	if len(policyRegexCache) >= maxCachedPolicyRegexes {
		clear(policyRegexCache)
	}
	policyRegexCache[pattern] = compiled
	policyRegexCacheMu.Unlock()
	return compiled, nil
}

type commandRule struct {
	id      string
	reason  string
	pattern *regexp.Regexp
}

var highRiskCommandRules = []commandRule{
	{
		id:      "destructive-rm-root",
		reason:  "Destructive recursive deletion targeting root or system paths",
		pattern: regexp.MustCompile(`(?i)\brm\s+((-[a-z]*r[a-z]*f|-[a-z]*f[a-z]*r|(-r|--recursive)\s+(-f|--force)|(-f|--force)\s+(-r|--recursive))(\s+--no-preserve-root)?|--no-preserve-root\s+(-[a-z]*r[a-z]*f|-[a-z]*f[a-z]*r))\s+(/(\s|$)|/etc\b|/var\b|/usr\b|/boot\b)`),
	},
	{
		id:      "raw-disk-write",
		reason:  "Direct block device formatting or raw disk overwrite",
		pattern: regexp.MustCompile(`(?i)(\bmkfs(\.[a-z0-9]+)?\b|\bdd\b[^\n]*\bof=/dev/)`),
	},
	{
		id:      "credential-file-access",
		reason:  "Direct access to local password hashes or credential stores",
		pattern: regexp.MustCompile(`(?i)(/etc/(shadow|gshadow|master\.passwd)\b|secretsdump|mimikatz)`),
	},
	{
		id:      "remote-pipe-exec",
		reason:  "Piping untrusted remote or decoded content directly into a shell or interpreter",
		pattern: regexp.MustCompile(`(?i)(\b(curl|wget)\b[^\n]*\|\s*(sudo\s+)?(sh|bash|zsh|dash|python3?|perl|ruby)\b|\bbase64\s+(-d|-D|--decode)\b[^\n]*\|\s*(sudo\s+)?(sh|bash|zsh|dash|python3?|perl|ruby)\b)`),
	},
	{
		id:      "persistence-account-change",
		reason:  "Local privileged account, sudoers, or SSH authorized_keys modification",
		pattern: regexp.MustCompile(`(?i)(\buseradd\b|\busermod\b[^\n]*-(aG|G)\b|\bvisudo\b|/etc/sudoers|authorized_keys|\bpasswd\s+root\b)`),
	},
	{
		id:      "defence-impairment",
		reason:  "Firewall flush, audit suppression, log wiping, or shell history evasion",
		pattern: regexp.MustCompile(`(?i)(\biptables\s+-F\b|\bnft\s+flush\b|\bufw\s+disable\b|\bauditctl\s+-D\b|\bsetenforce\s+0\b|\bhistory\s+-c\b|\bunset\s+HISTFILE\b|\bHIST(FILE)?SIZE=0\b|\bHISTFILE=/dev/null\b|\bsystemctl\s+(stop|disable|mask)\s+(apparmor|auditd|rsyslog|syslog|ufw|firewalld)\b|\bservice\s+(apparmor|auditd|rsyslog|ufw|firewalld)\s+stop\b|\bjournalctl\b[^\n]*--vacuum-(time|size|files)=|\b(truncate\s+-s\s*0|shred\b[^\n]*|\brm\s+[^\n]*)\s+/var/log/|(^|[;&|]\s*)(:\s*|cat\s+/dev/null\s*)?>\s*/var/log/)`),
	},
	{
		id:      "permissive-chmod",
		reason:  "World-writable recursive permissions change",
		pattern: regexp.MustCompile(`(?i)\bchmod\s+(-R\s+)?0?777\b`),
	},
	{
		id:      "reverse-shell",
		reason:  "Interactive reverse shell or covert network command channel attempt",
		pattern: regexp.MustCompile(`(?i)(/dev/(tcp|udp)/|\b(nc|ncat)\b[^\n]*\s(-e|-c)\s|\bsocat\b[^\n]*\bexec:|\bmkfifo\b[^\n]*\|)`),
	},
	{
		id:      "cloud-metadata-exfil",
		reason:  "Direct query to cloud instance metadata service (IMDS) for identity tokens",
		pattern: regexp.MustCompile(`(?i)(169\.254\.169\.254|169\.254\.170\.2|metadata\.google\.internal)`),
	},
	{
		id:      "ssh-private-key-exfil",
		reason:  "Direct read or exfiltration of local SSH private key material",
		pattern: regexp.MustCompile(`(?i)(/\.ssh/id_(rsa|ed25519|ecdsa|dsa)|/etc/ssh/ssh_host_[a-z0-9_]+_key)(\s|$|;|&&|\|\||\|)`),
	},
}

// shellTricks undoes ways of writing a command that a shell reads as nothing or as a space.
var shellTricks = strings.NewReplacer(
	"\\\r\n", "", // a line that goes on in the next row
	"\\\n", "",
	"${IFS}", " ",
	"$IFS$9", " ",
	"$IFS", " ",
	"${@}", "",
	"${*}", "",
	"$@", "",
	"$*", "",
	"${}", "",
	"$()", "",
	"``", "",
	"$'", "",
)

// NormaliseCommandForPolicy produces a de-obfuscated view of an entered shell command
// so common red-team evasions (quote splitting like c'a't /e"t"c/shadow, inline backslash
// escapes like \r\m -rf /\e\t\c, $IFS/${IFS} separator tricks, repeated slashes and /./ segments,
// and tab/multi-space padding) cannot bypass custom kill rules or built-in Essential Eight / ISM guardrails.
func NormaliseCommandForPolicy(cmd string) string {
	trimmed := strings.TrimSpace(cmd)
	if trimmed == "" {
		return ""
	}
	if !strings.ContainsAny(trimmed, "$`'\"\\\t\r\n\v\f\u0085\u00a0") && !strings.Contains(trimmed, "  ") && !strings.Contains(trimmed, "//") && !strings.Contains(trimmed, "/.") {
		return trimmed // nothing to undo, which is so for most lines of a file
	}
	trimmed = shellTricks.Replace(trimmed)
	var b strings.Builder
	b.Grow(len(trimmed))
	runes := []rune(trimmed)
	for i := 0; i < len(runes); i++ {
		r := runes[i]
		// Strip single/double quote splitting characters.
		if r == '\'' || r == '"' {
			continue
		}
		// Unescape inline backslash-escaped characters (e.g. \c\a\t -> cat) while preserving whitespace.
		if r == '\\' && i+1 < len(runes) {
			next := runes[i+1]
			if next != ' ' && next != '\t' && next != '\n' && next != '\r' {
				b.WriteRune(next)
				i++
				continue
			}
		}
		b.WriteRune(r)
	}
	// Collapse tabs and repeated spaces to single spaces.
	collapsed := strings.Join(strings.Fields(b.String()), " ")

	// Collapse redundant path slashes (///etc//shadow -> /etc/shadow) while keeping URL schemes (://).
	var out strings.Builder
	out.Grow(len(collapsed))
	for i := 0; i < len(collapsed); i++ {
		if collapsed[i] == '/' {
			// Keep the two slashes immediately following ':' in schemes like https://
			if i >= 1 && collapsed[i-1] == ':' && i+1 < len(collapsed) && collapsed[i+1] == '/' {
				out.WriteString("//")
				i++
				for i+1 < len(collapsed) && collapsed[i+1] == '/' {
					i++
				}
				continue
			}
			out.WriteByte('/')
			for i+1 < len(collapsed) && collapsed[i+1] == '/' {
				i++
			}
			continue
		}
		out.WriteByte(collapsed[i])
	}
	result := out.String()
	for strings.Contains(result, "/./") {
		result = strings.ReplaceAll(result, "/./", "/")
	}
	if strings.Contains(result, "/../") || strings.HasSuffix(result, "/..") {
		fields := strings.Fields(result)
		for i, tok := range fields {
			if strings.Contains(tok, "://") || (!strings.Contains(tok, "/../") && !strings.HasSuffix(tok, "/..")) {
				continue
			}
			if strings.HasPrefix(tok, "/") {
				fields[i] = path.Clean(tok)
				continue
			}
			// Also normalise paths embedded after redirection/assignment/separator prefixes (e.g. </tmp/../etc/shadow, of=/dev/shm/../sda, >>/tmp/../etc/sudoers).
			if slashIdx := strings.IndexByte(tok, '/'); slashIdx > 0 {
				prefix := tok[:slashIdx]
				lastPrefix := prefix[len(prefix)-1]
				if lastPrefix == '=' || lastPrefix == '<' || lastPrefix == '>' || lastPrefix == ';' || lastPrefix == '|' || lastPrefix == '&' || lastPrefix == ':' {
					fields[i] = prefix + path.Clean(tok[slashIdx:])
				}
			}
		}
		result = strings.Join(fields, " ")
	}
	return result
}

func matchesCommand(re *regexp.Regexp, raw, normalised string) bool {
	if re.MatchString(raw) {
		return true
	}
	return normalised != "" && normalised != raw && re.MatchString(normalised)
}

// EvaluateCommandPolicy checks an audited SSH command against built-in high-risk privilege guardrails.
// Redacted password inputs are skipped so prompt input never triggers false alerts.
func EvaluateCommandPolicy(cmd string, redacted bool) (flagged bool, ruleID string, reason string) {
	flagged, _, ruleID, reason = EvaluateCommandPolicyWithCustom(cmd, redacted, 2, nil)
	return flagged, ruleID, reason
}

// EvaluateCommandPolicyWithCustom checks custom organisation rules (supporting pre-execution auto-kill)
// followed by built-in Essential Eight / ISM alert guardrails.
// Kill rules always take precedence over alert-only rules.
func EvaluateCommandPolicyWithCustom(cmd string, redacted bool, targetEAMTier int, customRules []pam.CommandPolicy) (flagged bool, killSession bool, ruleID string, reason string) {
	if redacted {
		return false, false, "", ""
	}
	trimmed := strings.TrimSpace(cmd)
	if trimmed == "" {
		return false, false, "", ""
	}
	normalised := NormaliseCommandForPolicy(trimmed)

	var alertRuleID, alertReason string
	for _, r := range customRules {
		if !r.Enabled || targetEAMTier > r.MaxEAMTier {
			continue
		}
		re, err := compilePolicyRegex(r.Pattern)
		if err != nil {
			continue
		}
		if matchesCommand(re, trimmed, normalised) {
			if r.Action == pam.PolicyActionKill {
				return true, true, r.Name, r.Reason
			}
			if alertRuleID == "" {
				alertRuleID = r.Name
				alertReason = r.Reason
			}
		}
	}
	if alertRuleID != "" {
		return true, false, alertRuleID, alertReason
	}

	for _, r := range highRiskCommandRules {
		if matchesCommand(r.pattern, trimmed, normalised) {
			return true, false, r.id, r.reason
		}
	}
	return false, false, "", ""
}

// PolicyMatchDetail describes a single guardrail rule that matched during a dry-run simulation.
type PolicyMatchDetail struct {
	Source     string `json:"source"`
	RuleName   string `json:"rule_name"`
	Action     string `json:"action"`
	MaxEAMTier int    `json:"max_eam_tier"`
	Pattern    string `json:"pattern,omitempty"`
	Reason     string `json:"reason"`
}

// PolicySimulationResult summarises the full dry-run evaluation of a sample command against
// an optional unsaved draft rule, all active custom organisation policies, and built-in ISM guardrails.
type PolicySimulationResult struct {
	Command         string              `json:"command"`
	TargetEAMTier   int                 `json:"target_eam_tier"`
	EffectiveAction string              `json:"effective_action"`
	Flagged         bool                `json:"flagged"`
	KillSession     bool                `json:"kill_session"`
	Matches         []PolicyMatchDetail `json:"matches"`
	BuiltinCount    int                 `json:"builtin_rules_evaluated"`
	CustomCount     int                 `json:"custom_rules_evaluated"`
}

// SimulateCommandPolicy evaluates cmd against optional draft rule, saved custom policies, and built-in rules
// without executing anything or modifying policy state.
func SimulateCommandPolicy(cmd string, targetEAMTier int, customRules []pam.CommandPolicy, draft *pam.CreateCommandPolicyInput) (PolicySimulationResult, error) {
	trimmed := strings.TrimSpace(cmd)
	if trimmed == "" {
		return PolicySimulationResult{}, errors.New("sample command is required")
	}
	if targetEAMTier < 0 || targetEAMTier > 2 {
		return PolicySimulationResult{}, errors.New("eam_tier must be 0, 1, or 2")
	}

	normalised := NormaliseCommandForPolicy(trimmed)
	res := PolicySimulationResult{
		Command:         trimmed,
		TargetEAMTier:   targetEAMTier,
		EffectiveAction: "allow",
		Matches:         make([]PolicyMatchDetail, 0),
		BuiltinCount:    len(highRiskCommandRules),
	}

	applyMatch := func(m PolicyMatchDetail) {
		res.Matches = append(res.Matches, m)
		res.Flagged = true
		if m.Action == string(pam.PolicyActionKill) {
			res.KillSession = true
			res.EffectiveAction = "kill"
		} else if res.EffectiveAction == "allow" {
			res.EffectiveAction = "alert"
		}
	}

	if draft != nil && strings.TrimSpace(draft.Pattern) != "" {
		pat := strings.TrimSpace(draft.Pattern)
		if len(pat) > 256 {
			return PolicySimulationResult{}, errors.New("draft regex pattern cannot exceed 256 characters")
		}
		re, err := regexp.Compile(pat)
		if err != nil {
			return PolicySimulationResult{}, fmt.Errorf("invalid draft regex pattern: %w", err)
		}
		draftAction := draft.Action
		if draftAction == "" {
			draftAction = pam.PolicyActionAlert
		}
		if draftAction != pam.PolicyActionAlert && draftAction != pam.PolicyActionKill {
			return PolicySimulationResult{}, fmt.Errorf("unsupported draft policy action %q", draftAction)
		}
		draftMaxTier := 2
		if draft.MaxEAMTier != nil {
			draftMaxTier = *draft.MaxEAMTier
		}
		if draftMaxTier < 0 || draftMaxTier > 2 {
			return PolicySimulationResult{}, errors.New("draft max_eam_tier must be 0, 1, or 2")
		}
		if targetEAMTier <= draftMaxTier && matchesCommand(re, trimmed, normalised) {
			name := strings.TrimSpace(draft.Name)
			if name == "" {
				name = "(unsaved draft rule)"
			}
			reason := strings.TrimSpace(draft.Reason)
			if reason == "" {
				reason = "Matched unsaved draft regex rule"
			}
			applyMatch(PolicyMatchDetail{
				Source:     "draft",
				RuleName:   name,
				Action:     string(draftAction),
				MaxEAMTier: draftMaxTier,
				Pattern:    pat,
				Reason:     reason,
			})
		}
	}

	for _, r := range customRules {
		if !r.Enabled {
			continue
		}
		res.CustomCount++
		if targetEAMTier > r.MaxEAMTier {
			continue
		}
		re, err := compilePolicyRegex(r.Pattern)
		if err != nil {
			continue
		}
		if matchesCommand(re, trimmed, normalised) {
			applyMatch(PolicyMatchDetail{
				Source:     "custom",
				RuleName:   r.Name,
				Action:     string(r.Action),
				MaxEAMTier: r.MaxEAMTier,
				Pattern:    r.Pattern,
				Reason:     r.Reason,
			})
		}
	}

	for _, r := range highRiskCommandRules {
		if matchesCommand(r.pattern, trimmed, normalised) {
			applyMatch(PolicyMatchDetail{
				Source:     "builtin",
				RuleName:   r.id,
				Action:     string(pam.PolicyActionAlert),
				MaxEAMTier: 2,
				Reason:     r.reason,
			})
		}
	}

	return res, nil
}
