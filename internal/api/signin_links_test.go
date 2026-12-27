package api_test

import (
	"encoding/base64"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/jusso-dev/sliprail/internal/api"
	"github.com/jusso-dev/sliprail/internal/audit"
	"github.com/jusso-dev/sliprail/internal/auth"
	"github.com/jusso-dev/sliprail/internal/broker"
	"github.com/jusso-dev/sliprail/internal/config"
	"github.com/jusso-dev/sliprail/internal/pam"
	"github.com/jusso-dev/sliprail/internal/store"
	"github.com/jusso-dev/sliprail/internal/vault"
)

// A link must not send someone to another site after signing in, or decide what the sign-in page says.
func TestSignInLinks(t *testing.T) {
	idp := startMockOIDCProvider(t)
	defer idp.server.Close()
	st, err := store.Open(filepath.Join(t.TempDir(), "links.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	key := make([]byte, 32)
	cipher, err := vault.NewCipher(key)
	if err != nil {
		t.Fatal(err)
	}
	log := audit.NewLogger(st, nil)
	cfg := &config.Config{BaseURL: "http://localhost:8080", AuthMode: config.AuthModeOIDC, SessionTTL: time.Hour, VaultKey: key, OIDC: config.OIDCConfig{
		Issuer: idp.server.URL, ClientID: "sliprail-client-id", ClientSecret: "s", RedirectURL: "http://localhost:8080/api/v1/auth/oidc/callback",
		AdminGroup: "admins", AllowedTenantID: "tenant-1", RequireMFA: true, Scopes: []string{"openid"},
	}}
	srv := api.NewServer(cfg, st, log, auth.NewService(st, cfg, log), broker.NewBroker(st, cipher, log), pam.NewService(st, log, false, key))
	get := func(address string, cookies ...*http.Cookie) *httptest.ResponseRecorder {
		r := httptest.NewRequest(http.MethodGet, address, nil)
		r.Header.Set("Accept", "text/html")
		for _, c := range cookies {
			r.AddCookie(c)
		}
		w := httptest.NewRecorder()
		srv.ServeHTTP(w, r)
		return w
	}
	good := mockOIDCClaims{Subject: "sub-1", Email: "sam@acme.au", TenantID: "tenant-1", AMR: []string{"mfa"}}
	noMFA := good
	noMFA.AMR = []string{"pwd"}
	signIn := func(page string, claims mockOIDCClaims, replace string) string {
		t.Helper()
		login := get("/api/v1/auth/oidc/login?page=" + url.QueryEscape(page))
		cookies := login.Result().Cookies()
		if replace != "" { // as if someone had put their own cookie there
			cookies = append([]*http.Cookie{{Name: "sliprail_oidc_return", Value: base64.RawURLEncoding.EncodeToString([]byte(replace))}}, cookies...)
		}
		state := idp.simulateAuthorize(login.Header().Get("Location"), "code", claims)
		return get("/api/v1/auth/oidc/callback?code=code&state="+state, cookies...).Header().Get("Location")
	}
	local := func(address string) bool {
		u, err := url.Parse(address)
		return err == nil && u.Host == "" && u.Scheme == "" && u.Path == "/" && !strings.ContainsAny(address, "\\\r\n\t")
	}
	for _, page := range []string{"//example.com", "/\\example.com", "\\\\example.com", "/\t/example.com", "https:example.com", "javascript:alert(1)", "/?a=1\n//example.com",
		"/?a=1#//example.com", "/?a=//example.com", "/%2f%2fexample.com", "/?", "/?%0d%0aLocation:%20https://example.com", "/?a=1\\", " /?a=1", "/?a=1 ", "/?a=1\n", "/?@example.com", "/?tab=requests&next=https%3A%2F%2Fexample.com"} {
		for _, claims := range []mockOIDCClaims{good, noMFA} {
			if got := signIn(page, claims, ""); !local(got) {
				t.Errorf("page %q sent to %q", page, got)
			}
			if got := signIn("", claims, page); !local(got) {
				t.Errorf("cookie %q sent to %q", page, got)
			}
		}
	}
	// The console shows the first reason in the address.
	got := signIn("/?signin=suspended", noMFA, "")
	if u, _ := url.Parse(got); u.Query().Get("signin") != "mfa" {
		t.Errorf("sent to %q, so the page gives the reason %q, want mfa", got, u.Query().Get("signin"))
	}
	// A page from an earlier try that was not finished.
	first := get("/api/v1/auth/oidc/login?page=" + url.QueryEscape("/?tab=audit"))
	second := get("/api/v1/auth/oidc/login", first.Result().Cookies()...)
	jar := map[string]*http.Cookie{}
	for _, c := range append(first.Result().Cookies(), second.Result().Cookies()...) {
		if jar[c.Name] = c; c.MaxAge < 0 {
			delete(jar, c.Name)
		}
	}
	var cookies []*http.Cookie
	for _, c := range jar {
		cookies = append(cookies, c)
	}
	state := idp.simulateAuthorize(second.Header().Get("Location"), "code", good)
	if got := get("/api/v1/auth/oidc/callback?code=code&state="+state, cookies...).Header().Get("Location"); got != "/" {
		t.Errorf("a sign-in without a page went to %q, from an earlier try", got)
	}
}
