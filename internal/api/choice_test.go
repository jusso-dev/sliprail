package api_test

import (
	"net/http"
	"strings"
	"testing"
)

// A filter with a value that does not exist must not look like an empty list, least of all in evidence.
func TestAFilterThatDoesNotExistIsRefused(t *testing.T) {
	srv, st := setupTestServer(t)
	defer st.Close()
	auditor := loginDemo(t, srv, "dave.auditor@acme.demo")
	for path, says := range map[string]string{
		"requests?status=open":                      "status must be one of: pending, approved, denied, expired, revoked",
		"requests/export?status=open":               "status must be one of: pending",
		"sessions?status=open":                      "status must be one of: active, ended, killed, expired, failed",
		"sessions?protocol=k8s":                     "protocol must be one of: ssh, rdp, kubernetes, cloud_cli",
		"sessions/export?status=open":               "status must be one of: active",
		"sessions/export?protocol=telnet":           "protocol must be one of: ssh",
		"audit?severity=hihg":                       "severity must be one of: info, low, medium, high, critical",
		"audit?outcome=error":                       "outcome must be one of: success, denied, refused, failed",
		"audit/export?format=csv&severity=hihg":     "severity must be one of",
		"requests?status=Approved":                  "",
		"sessions?status=ended&protocol=SSH":        "",
		"audit?severity=high&outcome=refused":       "",
		"audit/export?format=csv&severity=critical": "",
	} {
		res := doJSON(t, srv, http.MethodGet, "/api/v1/"+path, auditor, nil)
		if says == "" && res.Code != http.StatusOK || says != "" && (res.Code != http.StatusBadRequest || !strings.Contains(res.Body.String(), says)) {
			t.Errorf("%s: %d %s", path, res.Code, res.Body.String())
		}
	}
}
