package api_test

import (
	"bytes"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

func TestOpenAPISpecEndpointAndFullRouteCoverage(t *testing.T) {
	srv, st := setupTestServer(t)
	defer st.Close()

	// 1. Unauthenticated access must return 401; authenticated returns YAML spec.
	unauthRec := httptest.NewRecorder()
	srv.ServeHTTP(unauthRec, httptest.NewRequest(http.MethodGet, "/api/v1/openapi.yaml", nil))
	if unauthRec.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 for unauthenticated /api/v1/openapi.yaml, got %d", unauthRec.Code)
	}

	audCk := loginDemo(t, srv, "dave.auditor@acme.demo")
	req := httptest.NewRequest(http.MethodGet, "/api/v1/openapi.yaml", nil)
	req.AddCookie(audCk)
	rec := httptest.NewRecorder()
	srv.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 for /api/v1/openapi.yaml, got %d", rec.Code)
	}
	if ct := rec.Header().Get("Content-Type"); !strings.Contains(ct, "application/yaml") {
		t.Fatalf("unexpected Content-Type: %q", ct)
	}
	spec := rec.Body.String()
	if !strings.HasPrefix(spec, "openapi: 3.1.0\n") {
		t.Fatalf("expected openapi: 3.1.0 header")
	}

	// 2. Verify docs/openapi.yaml matches embedded internal/api/openapi.yaml byte-for-byte.
	docsBytes, err := os.ReadFile(filepath.Join("..", "..", "docs", "openapi.yaml"))
	if err != nil {
		t.Fatalf("read docs/openapi.yaml: %v", err)
	}
	if !bytes.Equal(docsBytes, rec.Body.Bytes()) {
		t.Fatalf("docs/openapi.yaml is out of sync with internal/api/openapi.yaml")
	}

	// 3. Parse every registered route across the entire backend and prove zero undocumented endpoints!
	routeRe := regexp.MustCompile(`Handle(?:Func)?\("(GET|POST|PUT|PATCH|DELETE)\s+(/[^"]+)"`)
	routeFiles := []string{
		filepath.Join("server.go"),
		filepath.Join("..", "sshproxy", "gateway.go"),
		filepath.Join("..", "rdp", "gateway.go"),
		filepath.Join("..", "compliance", "report.go"),
		filepath.Join("..", "notify", "webhook.go"),
		filepath.Join("..", "k8sproxy", "proxy.go"),
	}
	documented := parseOpenAPIPathMethods(spec)
	totalRoutes := 0
	for _, rf := range routeFiles {
		src, rErr := os.ReadFile(rf)
		if rErr != nil {
			t.Fatalf("read route source %s: %v", rf, rErr)
		}
		matches := routeRe.FindAllStringSubmatch(string(src), -1)
		for _, m := range matches {
			method := strings.ToLower(m[1])
			path := m[2]
			totalRoutes++
			if !documented[path+" "+method] {
				t.Errorf("registered route %s %s (from %s) is missing from openapi.yaml", strings.ToUpper(method), path, rf)
			}
		}
	}
	if totalRoutes < 75 {
		t.Fatalf("expected >=75 registered backend routes, parsed only %d", totalRoutes)
	}
}

func parseOpenAPIPathMethods(yamlText string) map[string]bool {
	out := make(map[string]bool)
	inPaths := false
	currentPath := ""
	for _, line := range strings.Split(yamlText, "\n") {
		if line == "paths:" {
			inPaths = true
			continue
		}
		if !inPaths {
			continue
		}
		if strings.HasPrefix(line, "  /") && strings.HasSuffix(strings.TrimSpace(line), ":") {
			currentPath = strings.TrimSuffix(strings.TrimSpace(line), ":")
			continue
		}
		if currentPath != "" && strings.HasPrefix(line, "    ") && !strings.HasPrefix(line, "      ") {
			method := strings.TrimSuffix(strings.TrimSpace(line), ":")
			switch method {
			case "get", "post", "put", "patch", "delete":
				out[currentPath+" "+method] = true
			}
		}
	}
	return out
}

func TestLicencesNeedASignIn(t *testing.T) {
	srv, st := setupTestServer(t)
	defer st.Close()
	operator := loginDemo(t, srv, "alice.operator@acme.demo")
	for _, c := range []struct {
		cookie *http.Cookie
		want   int
	}{{nil, http.StatusUnauthorized}, {operator, http.StatusOK}} {
		req, rec := httptest.NewRequest(http.MethodGet, "/api/v1/licences", nil), httptest.NewRecorder()
		if c.cookie != nil {
			req.AddCookie(c.cookie)
		}
		srv.ServeHTTP(rec, req)
		if rec.Code != c.want || (c.want == http.StatusOK) != strings.Contains(rec.Body.String(), "SIL OPEN FONT LICENSE") {
			t.Errorf("got %d, want %d", rec.Code, c.want)
		}
	}
}
