package auth

import (
	"context"
	"encoding/json"
	"errors"
	"log"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/jusso-dev/sliprail/internal/audit"
)

// SessionCookieName is the HttpOnly session cookie issued by Sliprail.
const SessionCookieName = "sliprail_session"

// SetSessionCookie writes the session cookie with secure flags.
func SetSessionCookie(w http.ResponseWriter, token string, expiresAt time.Time, secure bool) {
	http.SetCookie(w, &http.Cookie{
		Name:     SessionCookieName,
		Value:    token,
		Path:     "/",
		Expires:  expiresAt.UTC(),
		HttpOnly: true,
		Secure:   secure,
		SameSite: http.SameSiteLaxMode,
	})
}

// ClearSessionCookie expires the Sliprail session cookie.
func ClearSessionCookie(w http.ResponseWriter, secure bool) {
	http.SetCookie(w, &http.Cookie{
		Name:     SessionCookieName,
		Value:    "",
		Path:     "/",
		MaxAge:   -1,
		HttpOnly: true,
		Secure:   secure,
		SameSite: http.SameSiteLaxMode,
	})
}

// ExtractSessionToken reads the session cookie or Authorization Bearer token from a request.
func ExtractSessionToken(r *http.Request) string {
	if c, err := r.Cookie(SessionCookieName); err == nil && c.Value != "" {
		return c.Value
	}
	authz := strings.TrimSpace(r.Header.Get("Authorization"))
	if len(authz) > 7 && strings.EqualFold(authz[:7], "bearer ") {
		return strings.TrimSpace(authz[7:])
	}
	return ""
}

// RequireAuth ensures the request carries a valid authenticated session or scoped read-only API token.
func (s *Service) RequireAuth(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		rawToken := ExtractSessionToken(r)
		if strings.HasPrefix(rawToken, TokenPrefix) {
			principal, scopes, err := s.AuthenticateAPIToken(r.Context(), rawToken)
			if err != nil {
				writeAuthJSONError(w, http.StatusUnauthorized, "invalid, expired, or revoked API token")
				return
			}
			needed := requiredScopeForAPIRequest(r)
			if !hasScope(scopes, needed) {
				if s.audit != nil {
					_, _ = s.audit.Record(r.Context(), audit.Entry{
						Action:     "auth.token_scope_denied",
						Outcome:    "refused",
						Severity:   "medium",
						ActorID:    principal.ID,
						ActorEmail: principal.Email,
						ActorRole:  string(principal.Role),
						ClientIP:   ClientIP(r),
						Details: map[string]any{
							"method":         r.Method,
							"path":           r.URL.Path,
							"required_scope": needed,
							"granted_scopes": scopes,
						},
					})
				}
				writeAuthJSONError(w, http.StatusForbidden, "API token lacks required read-only scope for this endpoint")
				return
			}
			next.ServeHTTP(w, r.WithContext(WithUser(r.Context(), principal)))
			return
		}

		user, err := s.AuthenticateSession(r.Context(), rawToken)
		if errors.Is(err, ErrSessionIdle) {
			writeAuthJSONError(w, http.StatusUnauthorized, "signed out after a period without activity; sign in again")
			return
		}
		if err != nil {
			writeAuthJSONError(w, http.StatusUnauthorized, "authentication required")
			return
		}
		if r.Header.Get(BackgroundRequestHeader) == "" {
			s.RecordActivity(r.Context(), rawToken)
		}
		next.ServeHTTP(w, r.WithContext(WithUser(r.Context(), user)))
	})
}

// RequireRoles restricts an endpoint to users holding one of the permitted RBAC roles.
func (s *Service) RequireRoles(roles ...Role) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			user := UserFromContext(r.Context())
			if user == nil {
				writeAuthJSONError(w, http.StatusUnauthorized, "authentication required")
				return
			}
			if !user.HasAnyRole(roles...) {
				if s.audit != nil {
					_, _ = s.audit.Record(r.Context(), audit.Entry{
						Action:     "auth.rbac_denied",
						Outcome:    "refused",
						Severity:   "medium",
						ActorID:    user.ID,
						ActorEmail: user.Email,
						ActorRole:  string(user.Role),
						ClientIP:   ClientIP(r),
						Details: map[string]any{
							"method": r.Method,
							"path":   r.URL.Path,
						},
					})
				}
				writeAuthJSONError(w, http.StatusForbidden, "your role ("+string(user.Role)+") does not allow this")
				return
			}
			next.ServeHTTP(w, r)
		})
	}
}

// CSRFOriginCheck rejects cross-origin, cross-site (Fetch Metadata), and HTTPS-downgrade
// state-changing browser requests.
func CSRFOriginCheck(allowedBaseURL string) func(http.Handler) http.Handler {
	var expectedHost, expectedScheme string
	if parsed, err := url.Parse(allowedBaseURL); err == nil {
		expectedHost = strings.ToLower(parsed.Host)
		expectedScheme = strings.ToLower(parsed.Scheme)
	}
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch r.Method {
			case http.MethodGet, http.MethodHead, http.MethodOptions:
				next.ServeHTTP(w, r)
				return
			}
			if strings.EqualFold(strings.TrimSpace(r.Header.Get("Sec-Fetch-Site")), "cross-site") {
				writeAuthJSONError(w, http.StatusForbidden, "cross-site state-changing request rejected")
				return
			}
			origin := strings.TrimSpace(r.Header.Get("Origin"))
			reqHost := strings.ToLower(r.Host)
			if origin != "" {
				parsed, err := url.Parse(origin)
				scheme := ""
				if parsed != nil {
					scheme = strings.ToLower(parsed.Scheme)
				}
				if err != nil || parsed.Host == "" || parsed.User != nil || (scheme != "http" && scheme != "https") {
					writeAuthJSONError(w, http.StatusForbidden, "invalid request origin")
					return
				}
				originHost := strings.ToLower(parsed.Host)
				if originHost != reqHost && (expectedHost == "" || originHost != expectedHost) {
					writeAuthJSONError(w, http.StatusForbidden, "cross-origin state-changing request rejected")
					return
				}
				if expectedScheme == "https" && scheme != "https" {
					writeAuthJSONError(w, http.StatusForbidden, "insecure HTTP origin rejected on HTTPS deployment")
					return
				}
			} else if ref := strings.TrimSpace(r.Header.Get("Referer")); ref != "" {
				parsed, err := url.Parse(ref)
				scheme := ""
				if parsed != nil {
					scheme = strings.ToLower(parsed.Scheme)
				}
				if err != nil || parsed.Host == "" || parsed.User != nil || (scheme != "http" && scheme != "https") {
					writeAuthJSONError(w, http.StatusForbidden, "invalid request referer")
					return
				}
				refHost := strings.ToLower(parsed.Host)
				if refHost != reqHost && (expectedHost == "" || refHost != expectedHost) {
					writeAuthJSONError(w, http.StatusForbidden, "cross-origin referer on state-changing request rejected")
					return
				}
				if expectedScheme == "https" && scheme != "https" {
					writeAuthJSONError(w, http.StatusForbidden, "insecure HTTP referer rejected on HTTPS deployment")
					return
				}
			}
			next.ServeHTTP(w, r)
		})
	}
}

type clientIPCtxKey struct{}

// TrustProxyMiddleware resolves the authenticated client's real IP when Sliprail runs behind a
// trusted loopback or private-network reverse proxy (Caddy, Nginx, Azure App Gateway) with
// SLIPRAIL_TRUST_PROXY=true. External direct connections can never spoof X-Real-IP or X-Forwarded-For.
func TrustProxyMiddleware(trustProxy bool) func(http.Handler) http.Handler {
	return TrustProxyMiddlewareWithCIDRs(trustProxy, nil)
}

// TrustProxyMiddlewareWithCIDRs resolves the authenticated client's real IP when SLIPRAIL_TRUST_PROXY=true.
// If trustedCIDRs is non-empty, only peers within those explicit CIDRs/IPs are trusted to supply
// X-Real-IP or X-Forwarded-For (defending against IP spoofing by untrusted sibling hosts inside a shared VPC).
func TrustProxyMiddlewareWithCIDRs(trustProxy bool, trustedCIDRs []string) func(http.Handler) http.Handler {
	prefixes := parseTrustedProxyPrefixes(trustedCIDRs)
	return func(next http.Handler) http.Handler {
		if !trustProxy {
			return next
		}
		var warn sync.Once
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if peer, _, err := net.SplitHostPort(r.RemoteAddr); err == nil && !isTrustedProxyPeer(peer, prefixes) &&
				(r.Header.Get("X-Forwarded-For") != "" || r.Header.Get("X-Real-IP") != "") {
				warn.Do(func() {
					log.Printf("warning: ignoring the client address reported by %s, which is not in SLIPRAIL_TRUSTED_PROXY_CIDRS. "+
						"If that is your reverse proxy, add it, or everyone will appear to have its address", peer)
				})
			}
			resolved := resolveClientIP(r, true, prefixes)
			ctx := context.WithValue(r.Context(), clientIPCtxKey{}, resolved)
			next.ServeHTTP(w, r.WithContext(ctx))
		})
	}
}

func parseTrustedProxyPrefixes(entries []string) []netip.Prefix {
	out := make([]netip.Prefix, 0, len(entries))
	for _, entry := range entries {
		raw := strings.TrimSpace(entry)
		if raw == "" {
			continue
		}
		if p, err := netip.ParsePrefix(raw); err == nil {
			if p.Addr().Is4In6() && p.Bits() >= 96 {
				p = netip.PrefixFrom(p.Addr().Unmap(), p.Bits()-96)
			}
			out = append(out, p)
			continue
		}
		if addr, err := netip.ParseAddr(raw); err == nil {
			addr = addr.Unmap()
			out = append(out, netip.PrefixFrom(addr, addr.BitLen()))
		}
	}
	return out
}

// ClientIP returns the client IP address without port, honouring TrustProxyMiddleware when active.
func ClientIP(r *http.Request) string {
	if r == nil {
		return ""
	}
	if v, ok := r.Context().Value(clientIPCtxKey{}).(string); ok && v != "" {
		return v
	}
	return resolveClientIP(r, false, nil)
}

func resolveClientIP(r *http.Request, trustProxy bool, trustedPrefixes []netip.Prefix) string {
	peerHost, _, err := net.SplitHostPort(strings.TrimSpace(r.RemoteAddr))
	if err != nil {
		peerHost = strings.TrimSpace(r.RemoteAddr)
	}
	if cleanPeer := parseCleanIP(peerHost); cleanPeer != "" {
		peerHost = cleanPeer
	} else {
		peerHost = stripAuthControlChars(peerHost)
	}
	if !trustProxy || !isTrustedProxyPeer(peerHost, trustedPrefixes) {
		return peerHost
	}

	// X-Forwarded-For comes first. Most proxies add the real address to it unasked, but pass on an X-Real-IP that the
	// client made up.
	// Join ALL X-Forwarded-For header lines (defeating duplicate-header smuggling where Header.Get
	// would only inspect an attacker-supplied first line) and inspect entries right-to-left.
	if xffVals := r.Header.Values("X-Forwarded-For"); len(xffVals) > 0 {
		parts := strings.Split(strings.Join(xffVals, ","), ",")
		var fallbackTrusted string
		for i := len(parts) - 1; i >= 0; i-- {
			ip := parseCleanIP(parts[i])
			if ip == "" {
				continue
			}
			// When explicit trusted proxy CIDRs are pinned, peel right-to-left past intermediate
			// trusted proxies (e.g. App Gateway -> Caddy -> Sliprail) and stop at the first untrusted client IP.
			if len(trustedPrefixes) > 0 && isTrustedProxyPeer(ip, trustedPrefixes) {
				fallbackTrusted = ip
				continue
			}
			// With two proxies, such as a gateway in front of nginx, X-Real-IP is the address of the first one.
			if real := r.Header.Get("X-Real-IP"); real != "" && parseCleanIP(real) != ip && !isTrustedProxyPeer(parseCleanIP(real), trustedPrefixes) {
				warnOfAddresses(ip, real)
			}
			return ip
		}
		if fallbackTrusted != "" {
			return fallbackTrusted
		}
	}
	// Use the last X-Real-IP, because a proxy adds its own after one from the client.
	realIPVals := r.Header.Values("X-Real-IP")
	for i := len(realIPVals) - 1; i >= 0; i-- {
		if realIP := parseCleanIP(realIPVals[i]); realIP != "" {
			return realIP
		}
	}
	return peerHost
}

var addressWarning atomic.Int64 // when it was last logged

// warnOfAddresses tells the administrator, once an hour, that the reverse proxy passes on an address that the client
// may have made up. Sliprail cannot know which of the two headers the proxy sets itself.
func warnOfAddresses(used, other string) {
	last, now := addressWarning.Load(), time.Now().Unix()
	if now-last < 3600 || !addressWarning.CompareAndSwap(last, now) {
		return
	}
	log.Printf("the reverse proxy sent two client addresses: X-Forwarded-For says %s, which Sliprail uses, and X-Real-IP says %q. "+
		"Set up the proxy to add the client address to X-Forwarded-For itself, or people can make one up and get past network limits. See docs/deployment.md, section 3.", used, other)
}

func isTrustedProxyPeer(host string, trustedPrefixes []netip.Prefix) bool {
	addr, err := netip.ParseAddr(strings.TrimSpace(host))
	if err != nil {
		return false
	}
	addr = addr.Unmap()
	if len(trustedPrefixes) > 0 {
		for _, p := range trustedPrefixes {
			if p.Contains(addr) {
				return true
			}
		}
		return false
	}
	return addr.IsLoopback() || addr.IsPrivate() || addr.IsLinkLocalUnicast()
}

func parseCleanIP(raw string) string {
	s := strings.TrimSpace(raw)
	if s == "" {
		return ""
	}
	if h, _, err := net.SplitHostPort(s); err == nil {
		s = h
	}
	addr, err := netip.ParseAddr(s)
	if err != nil || addr.Zone() != "" {
		return ""
	}
	return addr.Unmap().String()
}

func writeAuthJSONError(w http.ResponseWriter, status int, msg string) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(map[string]string{"error": msg})
}
