package webui

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestWebUIRouteGuardsMethodEnforcementAndCacheHeaders(t *testing.T) {
	mux := http.NewServeMux()
	RegisterRoutes(mux, nil)

	// 1. Root, /index.html, and SPA client routes serve HTML with Cache-Control: no-cache.
	for _, p := range []string{"/", "/index.html", "/sessions/abc123"} {
		rec := httptest.NewRecorder()
		mux.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, p, nil))
		if rec.Code != http.StatusOK {
			t.Fatalf("GET %s: expected 200, got %d", p, rec.Code)
		}
		if cc := rec.Header().Get("Cache-Control"); cc != "no-cache" {
			t.Fatalf("GET %s: expected Cache-Control=no-cache, got %q", p, cc)
		}
		if ct := rec.Header().Get("Content-Type"); !strings.Contains(ct, "text/html") {
			t.Fatalf("GET %s: expected text/html content-type, got %q", p, ct)
		}
		if nosniff := rec.Header().Get("X-Content-Type-Options"); nosniff != "nosniff" {
			t.Fatalf("GET %s: expected X-Content-Type-Options=nosniff, got %q", p, nosniff)
		}
	}

	// 2. HEAD / returns 200 with empty body.
	headRec := httptest.NewRecorder()
	mux.ServeHTTP(headRec, httptest.NewRequest(http.MethodHead, "/", nil))
	if headRec.Code != http.StatusOK || headRec.Body.Len() != 0 {
		t.Fatalf("HEAD /: expected 200 with empty body, got %d len=%d", headRec.Code, headRec.Body.Len())
	}

	// 3. Non-GET/HEAD requests on UI routes return 405 Method Not Allowed with Allow header.
	postRec := httptest.NewRecorder()
	mux.ServeHTTP(postRec, httptest.NewRequest(http.MethodPost, "/targets", nil))
	if postRec.Code != http.StatusMethodNotAllowed || postRec.Header().Get("Allow") != "GET, HEAD" {
		t.Fatalf("POST /targets: expected 405 with Allow=GET, HEAD, got %d allow=%q", postRec.Code, postRec.Header().Get("Allow"))
	}

	// 4. Unmatched API, health, metrics, and missing /assets/* paths must never fall through to SPA HTML.
	for _, p := range []string{"/api", "/api/v1/nonexistent", "/healthz", "/healthz/audit", "/readyz", "/metrics", "/assets/nonexistent-chunk.js"} {
		rec := httptest.NewRecorder()
		mux.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, p, nil))
		if rec.Code != http.StatusNotFound {
			t.Fatalf("GET %s: expected 404 (no SPA fallback), got %d", p, rec.Code)
		}
	}
}
