package k8sproxy_test

import (
	"context"
	"encoding/base64"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"testing"

	"github.com/jusso-dev/sliprail/internal/broker"
	"github.com/jusso-dev/sliprail/internal/k8sproxy"
	"github.com/jusso-dev/sliprail/internal/pam"
	"github.com/jusso-dev/sliprail/internal/sshproxy"
	"github.com/jusso-dev/sliprail/internal/vault"
)

// The answers are those of a real API server, version 1.37.
func TestConnectionToACluster(t *testing.T) {
	const denied = `{"kind":"Status","status":"Failure","reason":"Forbidden","code":403,"message":"%s is forbidden: User \"system:serviceaccount:kube-system:sliprail\" cannot impersonate resource \"%s\" in API group \"\" at the cluster scope"}`
	forbidden := func(name, resource string) string {
		return strings.Replace(strings.Replace(denied, "%s", name, 1), "%s", resource, 1)
	}
	about := `{"apiGroups":["authorization.k8s.io"],"resources":["selfsubjectaccessreviews"],"verbs":["create"]}`
	pods := `{"apiGroups":[""],"resources":["pods"],"verbs":["get"]}`
	rules := func(list string, incomplete string) string {
		return `{"kind":"SelfSubjectRulesReview","status":{"resourceRules":[` + list + `],"nonResourceRules":[],"incomplete":` + incomplete + `}}`
	}
	for name, c := range map[string]struct {
		status     int
		body       string
		tooMuch    bool
		change     func(*pam.Target)
		ok         bool
		wantInText string
		others     string // what somebody else in the group gets, if that differs
	}{
		"right":                             {201, rules(about+","+pods, "false"), false, nil, true, "Sliprail can sign in to the cluster", ""},
		"the group has no role":             {201, rules(about, "false"), false, nil, true, "the group platform-operators may do nothing in the namespace web yet", ""},
		"the cluster does not say all":      {201, rules(about, "true"), false, nil, true, "Sliprail can sign in to the cluster", ""},
		"another token":                     {401, `{"kind":"Status","message":"Unauthorized"}`, false, nil, false, "does not accept the token", ""},
		"no impersonation":                  {403, forbidden(`users \"admin@acme.au\"`, "users"), false, nil, false, "may not act for admin@acme.au", ""},
		"another group":                     {403, forbidden(`groups \"platform-operators\"`, "groups"), false, nil, false, "may not use the group platform-operators", ""},
		"any group":                         {201, rules(about+","+pods, "false"), true, nil, false, "too powerful", ""},
		"something else":                    {404, "404 page not found", false, nil, false, "does not look like the API server", ""},
		"no CA certificate":                 {201, "{}", false, func(t *pam.Target) { delete(t.Metadata, pam.MetadataCACertificate) }, false, "Add the cluster's CA certificate", ""},
		"another name":                      {201, "{}", false, func(t *pam.Target) { t.Hostname = "localhost" }, false, "is not for localhost", ""},
		"no credential":                     {201, "{}", false, func(t *pam.Target) { t.CredentialID = "" }, false, "has no token", ""},
		"only the one who tests has rights": {201, rules(about+","+pods, "false"), false, nil, true, "the group platform-operators may do nothing in the namespace web yet", rules(about, "false")},
		"the token is for certain people":   {201, rules(about+","+pods, "false"), false, nil, true, "Sliprail can sign in to the cluster", forbidden(`users \"sliprail-connection-test\"`, "users")},
	} {
		t.Run(name, func(t *testing.T) {
			e := newEnv(t, nil, nil)
			cluster := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.Header.Get("Authorization") != "Bearer "+clusterToken {
					t.Errorf("%s without the token", r.URL.Path)
				}
				w.Header().Set("Content-Type", "application/json")
				body, _ := io.ReadAll(r.Body)
				switch r.URL.Path {
				case "/apis/authorization.k8s.io/v1/selfsubjectrulesreviews":
					user := r.Header.Get("Impersonate-User")
					if user != "admin@acme.au" && user != "sliprail-connection-test" || r.Header.Get("Impersonate-Group") != "platform-operators" || !strings.Contains(string(body), `"namespace":"web"`) {
						t.Errorf("asked as %q in %q: %s", user, r.Header.Get("Impersonate-Group"), body)
					}
					if user != "admin@acme.au" && c.others != "" {
						w.WriteHeader(map[bool]int{true: 201, false: 403}[strings.Contains(c.others, "SelfSubjectRulesReview")])
						_, _ = io.WriteString(w, c.others)
						return
					}
					w.WriteHeader(c.status)
					_, _ = io.WriteString(w, c.body)
				case "/apis/authorization.k8s.io/v1/selfsubjectaccessreviews":
					if r.Header.Get("Impersonate-User") != "" || !strings.Contains(string(body), `"system:masters"`) {
						t.Errorf("asked what the token may do as %q: %s", r.Header.Get("Impersonate-User"), body)
					}
					w.WriteHeader(201)
					_, _ = io.WriteString(w, map[bool]string{true: `{"status":{"allowed":true}}`, false: `{"status":{"allowed":false}}`}[c.tooMuch])
				default:
					t.Errorf("asked for %s", r.URL.Path)
				}
			}))
			defer cluster.Close()
			target := e.target
			target.Metadata = map[string]string{"namespace": "web", "impersonate_group": "platform-operators", pam.MetadataCACertificate: base64.StdEncoding.EncodeToString(certPEM(cluster))}
			target.Port = portOf(t, cluster)
			if c.change != nil {
				c.change(&target)
			}
			cipher, err := vault.NewCipher(e.cfg.VaultKey)
			if err != nil {
				t.Fatal(err)
			}
			proxy := k8sproxy.NewService(e.cfg, e.audit, broker.NewBroker(e.st, cipher, e.audit), e.pam, sshproxy.NewSessionRegistry())
			summary, err := proxy.TestConnection(context.Background(), e.admin, target, "127.0.0.1")
			if (err == nil) != c.ok || !strings.Contains(summary, c.wantInText) || strings.Contains(summary, clusterToken) || err != nil && strings.Contains(err.Error(), clusterToken) {
				t.Errorf("%q, %v", summary, err)
			}
		})
	}
}

func portOf(t *testing.T, s *httptest.Server) int {
	t.Helper()
	u, err := url.Parse(s.URL)
	if err != nil {
		t.Fatal(err)
	}
	port, err := strconv.Atoi(u.Port())
	if err != nil {
		t.Fatal(err)
	}
	return port
}
