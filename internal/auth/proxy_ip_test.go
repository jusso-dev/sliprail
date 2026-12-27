package auth

import (
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestTrustProxyClientIPAndSpoofingDefence(t *testing.T) {
	cases := []struct {
		name       string
		trustProxy bool
		remoteAddr string
		xRealIP    string
		xff        string
		wantIP     string
	}{
		{
			name:       "untrusted_ignores_proxy_headers",
			trustProxy: false,
			remoteAddr: "127.0.0.1:51234",
			xRealIP:    "203.0.113.10",
			xff:        "198.51.100.7",
			wantIP:     "127.0.0.1",
		},
		{
			name:       "trusted_public_peer_cannot_spoof_headers",
			trustProxy: true,
			remoteAddr: "198.51.100.99:44321",
			xRealIP:    "10.0.0.5",
			xff:        "10.0.0.5",
			wantIP:     "198.51.100.99",
		},
		{
			name:       "trusted_loopback_proxy_uses_x_real_ip",
			trustProxy: true,
			remoteAddr: "127.0.0.1:41000",
			xRealIP:    "203.0.113.42",
			xff:        "1.1.1.1, 203.0.113.42",
			wantIP:     "203.0.113.42",
		},
		{
			name:       "trusted_private_proxy_takes_rightmost_xff_defeating_spoof",
			trustProxy: true,
			remoteAddr: "10.0.0.2:41000",
			xff:        "10.20.30.40, 203.0.113.88",
			wantIP:     "203.0.113.88",
		},
		{
			name:       "trusted_ipv6_loopback_uses_ipv6_client",
			trustProxy: true,
			remoteAddr: "[::1]:52000",
			xff:        "2001:db8::15",
			wantIP:     "2001:db8::15",
		},
		{
			name:       "malformed_proxy_headers_fall_back_to_peer",
			trustProxy: true,
			remoteAddr: "127.0.0.1:51000",
			xRealIP:    "not-an-ip",
			xff:        "also-invalid",
			wantIP:     "127.0.0.1",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var got string
			h := TrustProxyMiddleware(tc.trustProxy)(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				got = ClientIP(r)
				w.WriteHeader(http.StatusOK)
			}))
			req := httptest.NewRequest(http.MethodGet, "/healthz", nil)
			req.RemoteAddr = tc.remoteAddr
			if tc.xRealIP != "" {
				req.Header.Set("X-Real-IP", tc.xRealIP)
			}
			if tc.xff != "" {
				req.Header.Set("X-Forwarded-For", tc.xff)
			}
			h.ServeHTTP(httptest.NewRecorder(), req)
			if got != tc.wantIP {
				t.Fatalf("got client IP %q, want %q", got, tc.wantIP)
			}
		})
	}
}

func TestCSRFOriginSchemeDowngradeFetchMetadataAndScopePathClean(t *testing.T) {
	okHandler := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	})
	mw := CSRFOriginCheck("https://pam.acme.au")(okHandler)

	// 1. Fetch Metadata cross-site POST must be rejected (403) even without Origin header.
	reqCrossSite := httptest.NewRequest(http.MethodPost, "https://pam.acme.au/api/v1/requests", nil)
	reqCrossSite.Header.Set("Sec-Fetch-Site", "cross-site")
	rec := httptest.NewRecorder()
	mw.ServeHTTP(rec, reqCrossSite)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for Sec-Fetch-Site: cross-site, got %d", rec.Code)
	}

	// 2. HTTPS scheme downgrade (Origin: http://pam.acme.au against https://pam.acme.au) must be rejected (403).
	reqDowngrade := httptest.NewRequest(http.MethodPost, "https://pam.acme.au/api/v1/requests", nil)
	reqDowngrade.Header.Set("Origin", "http://pam.acme.au")
	rec = httptest.NewRecorder()
	mw.ServeHTTP(rec, reqDowngrade)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for HTTP downgrade origin on HTTPS deployment, got %d", rec.Code)
	}

	// 2b. HTTPS scheme downgrade on alternate host/port matching r.Host must ALSO be rejected (403).
	reqPortDowngrade := httptest.NewRequest(http.MethodPost, "http://pam.acme.au:8443/api/v1/requests", nil)
	reqPortDowngrade.Header.Set("Origin", "http://pam.acme.au:8443")
	rec = httptest.NewRecorder()
	mw.ServeHTTP(rec, reqPortDowngrade)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for HTTP downgrade origin on alternate port against HTTPS deployment, got %d", rec.Code)
	}

	// 3. Matching HTTPS Origin + Sec-Fetch-Site: same-origin passes cleanly (200).
	reqOK := httptest.NewRequest(http.MethodPost, "https://pam.acme.au/api/v1/requests", nil)
	reqOK.Header.Set("Origin", "https://pam.acme.au")
	reqOK.Header.Set("Sec-Fetch-Site", "same-origin")
	rec = httptest.NewRecorder()
	mw.ServeHTTP(rec, reqOK)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 for matching HTTPS same-origin POST, got %d", rec.Code)
	}

	// 4. Case-insensitive RFC 7235 Bearer extraction.
	bearerReq := httptest.NewRequest(http.MethodGet, "/api/v1/audit", nil)
	bearerReq.Header.Set("Authorization", "bearer slp_lowercase_scheme_test")
	if tok := ExtractSessionToken(bearerReq); tok != "slp_lowercase_scheme_test" {
		t.Fatalf("expected lowercase bearer scheme extracted, got %q", tok)
	}

	// 5. Dot-segment path normalisation prevents bypassing interactive connect/watch exclusions.
	for _, p := range []string{
		"/api/v1/sessions/foo/../connect/ssh",
		"/api/v1/sessions/ses-123/sub/../watch",
	} {
		r := httptest.NewRequest(http.MethodGet, p, nil)
		if sc := requiredScopeForAPIRequest(r); sc != "" {
			t.Fatalf("expected empty (refused) scope for dot-segment path %q, got %q", p, sc)
		}
	}
}

func TestTrustProxyExplicitCIDRPinningBlocksSiblingVPCSpoofing(t *testing.T) {
	var resolved string
	h := TrustProxyMiddlewareWithCIDRs(true, []string{"127.0.0.1/32", "::1/128", "10.20.0.5"})(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		resolved = ClientIP(r)
		w.WriteHeader(http.StatusOK)
	}))

	// 1. Pinned loopback Nginx proxy IS trusted to forward X-Real-IP.
	rTrusted := httptest.NewRequest(http.MethodGet, "/api/v1/targets", nil)
	rTrusted.RemoteAddr = "127.0.0.1:44122"
	rTrusted.Header.Set("X-Real-IP", "203.0.113.55")
	h.ServeHTTP(httptest.NewRecorder(), rTrusted)
	if resolved != "203.0.113.55" {
		t.Fatalf("expected pinned loopback proxy to resolve X-Real-IP, got %q", resolved)
	}

	// 2. Pinned single-IP proxy (10.20.0.5) IS trusted to forward X-Forwarded-For.
	rPinnedIP := httptest.NewRequest(http.MethodGet, "/api/v1/targets", nil)
	rPinnedIP.RemoteAddr = "10.20.0.5:51000"
	rPinnedIP.Header.Set("X-Forwarded-For", "198.51.100.1, 203.0.113.77")
	h.ServeHTTP(httptest.NewRecorder(), rPinnedIP)
	if resolved != "203.0.113.77" {
		t.Fatalf("expected pinned proxy 10.20.0.5 to resolve rightmost XFF, got %q", resolved)
	}

	// 3. Unpinned sibling RFC 1918 host (10.0.0.99) MUST NOT be allowed to spoof X-Real-IP!
	rSpoof := httptest.NewRequest(http.MethodGet, "/api/v1/targets", nil)
	rSpoof.RemoteAddr = "10.0.0.99:55100"
	rSpoof.Header.Set("X-Real-IP", "203.0.113.55")
	rSpoof.Header.Set("X-Forwarded-For", "203.0.113.55")
	h.ServeHTTP(httptest.NewRecorder(), rSpoof)
	if resolved != "10.0.0.99" {
		t.Fatalf("expected unpinned sibling RFC 1918 peer to resolve to socket IP 10.0.0.99, got %q", resolved)
	}

	// 4. Duplicate X-Forwarded-For header lines (attacker first line, proxy second line) must pick proxy's rightmost untrusted IP!
	rDupXFF := httptest.NewRequest(http.MethodGet, "/api/v1/targets", nil)
	rDupXFF.RemoteAddr = "127.0.0.1:44123"
	rDupXFF.Header.Add("X-Forwarded-For", "192.0.2.1")
	rDupXFF.Header.Add("X-Forwarded-For", "203.0.113.88")
	h.ServeHTTP(httptest.NewRecorder(), rDupXFF)
	if resolved != "203.0.113.88" {
		t.Fatalf("expected duplicate X-Forwarded-For lines to pick rightmost proxy entry 203.0.113.88, got %q", resolved)
	}

	// 5. Duplicate X-Real-IP header lines must pick rightmost proxy entry!
	rDupReal := httptest.NewRequest(http.MethodGet, "/api/v1/targets", nil)
	rDupReal.RemoteAddr = "127.0.0.1:44124"
	rDupReal.Header.Add("X-Real-IP", "192.0.2.2")
	rDupReal.Header.Add("X-Real-IP", "203.0.113.99")
	h.ServeHTTP(httptest.NewRecorder(), rDupReal)
	if resolved != "203.0.113.99" {
		t.Fatalf("expected duplicate X-Real-IP lines to pick rightmost entry 203.0.113.99, got %q", resolved)
	}

	// 6. Multi-hop pinned proxy chain (Client 203.0.113.66 -> Pinned AppGW 10.20.0.5 -> Pinned Caddy 127.0.0.1) peels trusted hops right-to-left!
	rMultiHop := httptest.NewRequest(http.MethodGet, "/api/v1/targets", nil)
	rMultiHop.RemoteAddr = "127.0.0.1:44125"
	rMultiHop.Header.Add("X-Forwarded-For", "198.51.100.9, 203.0.113.66, 10.20.0.5")
	h.ServeHTTP(httptest.NewRecorder(), rMultiHop)
	if resolved != "203.0.113.66" {
		t.Fatalf("expected multi-hop pinned proxy XFF peeling to return real client 203.0.113.66, got %q", resolved)
	}

	// 7. IPv4-mapped IPv6 trusted proxy prefix (::ffff:10.30.0.0/120) must match unmapped dual-stack peer!
	var resolved4In6 string
	h4In6 := TrustProxyMiddlewareWithCIDRs(true, []string{"::ffff:10.30.0.0/120"})(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		resolved4In6 = ClientIP(r)
	}))
	rDual := httptest.NewRequest(http.MethodGet, "/api/v1/targets", nil)
	rDual.RemoteAddr = "[::ffff:10.30.0.9]:44300"
	rDual.Header.Set("X-Real-IP", "203.0.113.42")
	h4In6.ServeHTTP(httptest.NewRecorder(), rDual)
	if resolved4In6 != "203.0.113.42" {
		t.Fatalf("expected IPv4-mapped IPv6 CIDR ::ffff:10.30.0.0/120 to trust dual-stack proxy, got %q", resolved4In6)
	}

	// 8. CSRFOriginCheck rejects embedded userinfo in Origin or Referer headers.
	csrfH := CSRFOriginCheck("https://pam.acme.au")(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	rUserinfo := httptest.NewRequest(http.MethodPost, "https://pam.acme.au/api/v1/targets", nil)
	rUserinfo.Host = "pam.acme.au"
	rUserinfo.Header.Set("Origin", "https://attacker@pam.acme.au")
	recUI := httptest.NewRecorder()
	csrfH.ServeHTTP(recUI, rUserinfo)
	if recUI.Code != http.StatusForbidden {
		t.Fatalf("expected CSRFOriginCheck to reject Origin with embedded userinfo, got %d", recUI.Code)
	}
}
