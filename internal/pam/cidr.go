package pam

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strings"

	"github.com/jusso-dev/sliprail/internal/audit"
	"github.com/jusso-dev/sliprail/internal/auth"
)

// ErrSourceIPNotAllowed is returned when a caller's IP falls outside a target's permitted CIDR allowlist.
var ErrSourceIPNotAllowed = errors.New("this target cannot be used from your network address")

// NormaliseAllowedCIDRs parses, validates, deduplicates, and canonicalises a comma/whitespace-separated
// list of IPv4/IPv6 CIDR blocks or single IP addresses (auto-promoted to /32 or /128).
func NormaliseAllowedCIDRs(raw string) (string, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return "", nil
	}
	parts := strings.FieldsFunc(raw, func(r rune) bool {
		return r == ',' || r == ';' || r == ' ' || r == '\t' || r == '\n' || r == '\r'
	})
	if len(parts) > 128 {
		return "", errors.New("allowed_cidrs cannot exceed 128 CIDR entries")
	}
	seen := make(map[string]bool, len(parts))
	out := make([]string, 0, len(parts))
	for _, p := range parts {
		p = strings.TrimSpace(p)
		if p == "" {
			continue
		}
		var prefix netip.Prefix
		if strings.Contains(p, "/") {
			parsed, err := netip.ParsePrefix(p)
			if err != nil {
				return "", fmt.Errorf("invalid CIDR %q in allowed_cidrs: %w", p, err)
			}
			prefix = normalisePrefix(parsed)
		} else {
			addr, err := netip.ParseAddr(p)
			if err != nil {
				return "", fmt.Errorf("invalid IP or CIDR %q in allowed_cidrs: %w", p, err)
			}
			if addr.Zone() != "" {
				return "", fmt.Errorf("invalid IP %q in allowed_cidrs: IPv6 zone identifiers are not permitted", p)
			}
			addr = addr.Unmap()
			prefix = netip.PrefixFrom(addr, addr.BitLen())
		}
		canon := prefix.String()
		if !seen[canon] {
			seen[canon] = true
			out = append(out, canon)
		}
	}
	if len(out) == 0 {
		return "", errors.New("allowed_cidrs must contain at least one valid IP or CIDR entry (or be empty to allow all)")
	}
	return strings.Join(out, ", "), nil
}

// normalisePrefix unmaps IPv4-mapped IPv6 prefixes (e.g. ::ffff:10.0.0.0/104 -> 10.0.0.0/8)
// so CIDR matching stays consistent with Unmap()-normalised client IP addresses.
func normalisePrefix(p netip.Prefix) netip.Prefix {
	if p.Addr().Is4In6() && p.Bits() >= 96 {
		return netip.PrefixFrom(p.Addr().Unmap(), p.Bits()-96).Masked()
	}
	return p.Masked()
}

// CheckSourceIPAllowed evaluates whether clientIP falls inside any CIDR prefix in target.AllowedCIDRs.
// An empty AllowedCIDRs policy allows all source IPs.
func CheckSourceIPAllowed(t Target, clientIP string) (bool, string) {
	raw := strings.TrimSpace(t.AllowedCIDRs)
	if raw == "" {
		return true, ""
	}
	addr, ok := parseClientAddr(clientIP)
	if !ok {
		return false, fmt.Sprintf("unable to verify source IP %q against target %s CIDR allowlist (%s)", clientIP, t.Name, raw)
	}
	for _, token := range strings.Split(raw, ",") {
		token = strings.TrimSpace(token)
		if token == "" {
			continue
		}
		var prefix netip.Prefix
		if strings.Contains(token, "/") {
			parsed, err := netip.ParsePrefix(token)
			if err != nil {
				continue
			}
			prefix = normalisePrefix(parsed)
		} else {
			a, err := netip.ParseAddr(token)
			if err != nil || a.Zone() != "" {
				continue
			}
			a = a.Unmap()
			prefix = netip.PrefixFrom(a, a.BitLen())
		}
		if prefix.Contains(addr) {
			return true, ""
		}
	}
	return false, fmt.Sprintf("source IP %s is not permitted for target %s (allowed CIDRs: %s)", addr.String(), t.Name, raw)
}

func parseClientAddr(raw string) (netip.Addr, bool) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return netip.Addr{}, false
	}
	if host, _, err := net.SplitHostPort(raw); err == nil {
		raw = host
	}
	raw = strings.Trim(raw, "[]")
	addr, err := netip.ParseAddr(raw)
	if err != nil {
		return netip.Addr{}, false
	}
	return addr.Unmap(), true
}

// ValidateSourceIP enforces target.AllowedCIDRs and writes a high-severity access.ip_denied audit event on refusal.
func (s *Service) ValidateSourceIP(ctx context.Context, target Target, actor *auth.User, grantID, clientIP string) error {
	allowed, reason := CheckSourceIPAllowed(target, clientIP)
	if allowed {
		return nil
	}
	if s.audit != nil {
		_, _ = s.audit.Record(ctx, audit.Entry{
			Action:     "access.ip_denied",
			Outcome:    "denied",
			Severity:   "high",
			ActorID:    actorID(actor),
			ActorEmail: actorEmail(actor),
			ActorRole:  actorRole(actor),
			TargetID:   target.ID,
			TargetName: target.Name,
			GrantID:    grantID,
			ClientIP:   clientIP,
			Reason:     reason,
			Details: map[string]any{
				"allowed_cidrs": target.AllowedCIDRs,
			},
		})
	}
	return fmt.Errorf("%w: %s", ErrSourceIPNotAllowed, reason)
}
