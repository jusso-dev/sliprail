package k8sproxy

import (
	"net/url"
	"strings"
	"testing"
)

func TestParseRequest(t *testing.T) {
	for _, tc := range []struct{ method, path, want string }{
		{"GET", "/api/v1/namespaces/web/pods", "list pods -n web"},
		{"GET", "/api/v1/pods?watch=true", "watch pods"},
		{"GET", "/api/v1/namespaces/web/pods/api-0", "get pods/api-0 -n web"},
		{"GET", "/api/v1/namespaces/web/pods/api-0/log", "get pods/api-0 (log) -n web"},
		{"GET", "/api/v1/namespaces", "list namespaces"},
		{"GET", "/api/v1/namespaces/web", "get namespaces/web"},
		{"PUT", "/api/v1/namespaces/web/finalize", "update namespaces/web (finalize)"},
		{"DELETE", "/api/v1/namespaces/web", "delete namespaces/web"},
		{"DELETE", "/api/v1/namespaces/web/pods", "deletecollection pods -n web"},
		{"PATCH", "/apis/apps/v1/namespaces/web/deployments/api/scale", "patch deployments.apps/api (scale) -n web"},
		{"POST", "/apis/rbac.authorization.k8s.io/v1/clusterrolebindings", "create clusterrolebindings.rbac.authorization.k8s.io"},
		{"POST", "/api/v1/namespaces/web/pods/api-0/exec?command=sh&command=-c&command=id", "exec pods/api-0 -n web -- sh -c id"},
		{"GET", "/api/v1/watch/namespaces/web/secrets", "watch secrets -n web"},
	} {
		u, err := url.Parse(tc.path)
		if err != nil {
			t.Fatal(err)
		}
		info := parseRequest(tc.method, u.Path, u.Query())
		if info.String() != tc.want || info.discovery {
			t.Errorf("%s %s = %q (discovery=%v), want %q", tc.method, tc.path, info, info.discovery, tc.want)
		}
	}
	for _, path := range []string{"/api", "/apis", "/api/v1", "/apis/apps/v1", "/version", "/openapi/v3", "/healthz"} {
		if !parseRequest("GET", path, nil).discovery {
			t.Errorf("GET %s should be treated as discovery", path)
		}
		if parseRequest("POST", path, nil).discovery {
			t.Errorf("POST %s must be recorded, not treated as discovery", path)
		}
	}
}

func TestSensitivePathsOutsideTheResourceAPIAreRecorded(t *testing.T) {
	for _, path := range []string{"/logs/kube-apiserver.log", "/debug/pprof/heap", "/metrics"} {
		if info := parseRequest("GET", path, nil); info.discovery || info.alertReason() == "" {
			t.Errorf("GET %s must be recorded and flagged, got %+v", path, info)
		}
	}
}

func TestBlockAndAlertRules(t *testing.T) {
	parse := func(method, path string) requestInfo { return parseRequest(method, path, nil) }
	pod := "/api/v1/namespaces/web/pods/api-0/"
	for _, sub := range []string{"portforward", "proxy", "proxy/admin"} {
		for _, method := range []string{"GET", "POST"} { // kubectl uses either, depending on its version
			info := parse(method, pod+sub)
			if info.blockReason(false) == "" {
				t.Errorf("%s %s must be blocked by default", method, sub)
			}
			if info.blockReason(true) != "" || info.alertReason() == "" {
				t.Errorf("%s %s must be allowed but flagged when the target permits it", method, sub)
			}
		}
	}
	if parse("GET", "/api/v1/nodes/n1/proxy/run/web/api-0/api").blockReason(false) == "" {
		t.Errorf("the node proxy reaches the kubelet's exec endpoint and must be blocked")
	}
	if parse("POST", "/api/v1/namespaces/web/serviceaccounts/ci/token").blockReason(true) == "" {
		t.Errorf("minting service account tokens must be blocked even when exec is allowed")
	}
	for path, flagged := range map[string]bool{
		"GET /api/v1/namespaces/web/secrets/db":                                    true,
		"GET /api/v1/secrets":                                                      true,
		"PATCH /apis/rbac.authorization.k8s.io/v1/clusterroles/admin":              true,
		"GET /apis/rbac.authorization.k8s.io/v1/clusterroles":                      false,
		"DELETE /api/v1/namespaces/web":                                            true,
		"DELETE /api/v1/namespaces/web/pods/api-0":                                 false,
		"DELETE /api/v1/namespaces/web/pods":                                       true,
		"GET /api/v1/namespaces/web/pods":                                          false,
		"PATCH /apis/apps/v1/namespaces/web/deployments/api":                       false,
		"POST /apis/admissionregistration.k8s.io/v1/mutatingwebhookconfigurations": true,
	} {
		method, p, _ := strings.Cut(path, " ")
		if got := parse(method, p).alertReason() != ""; got != flagged {
			t.Errorf("%s: flagged=%v, want %v", path, got, flagged)
		}
	}
}
