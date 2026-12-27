package webui

import (
	"embed"
	"io/fs"
	"net/http"
	"path"
	"strings"

	"github.com/jusso-dev/sliprail/internal/api"
)

//go:embed all:dist
var distFS embed.FS

// RegisterRoutes attaches the embedded Sliprail single-page web application to the HTTP server.
func RegisterRoutes(mux *http.ServeMux, _ *api.Server) {
	sub, err := fs.Sub(distFS, "dist")
	if err != nil {
		return
	}
	fileServer := http.FileServer(http.FS(sub))

	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/api" ||
			strings.HasPrefix(r.URL.Path, "/api/") ||
			r.URL.Path == "/healthz" ||
			strings.HasPrefix(r.URL.Path, "/healthz/") ||
			r.URL.Path == "/readyz" ||
			r.URL.Path == "/metrics" {
			http.NotFound(w, r)
			return
		}
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			w.Header().Set("Allow", "GET, HEAD")
			http.Error(w, http.StatusText(http.StatusMethodNotAllowed), http.StatusMethodNotAllowed)
			return
		}

		cleanPath := strings.TrimPrefix(path.Clean("/"+r.URL.Path), "/")
		if cleanPath == "" {
			cleanPath = "index.html"
		}

		if cleanPath != "index.html" {
			if f, openErr := sub.Open(cleanPath); openErr == nil {
				info, statErr := f.Stat()
				_ = f.Close()
				if statErr == nil && !info.IsDir() {
					w.Header().Set("X-Content-Type-Options", "nosniff")
					if strings.HasPrefix(cleanPath, "assets/") {
						w.Header().Set("Cache-Control", "public, max-age=31536000, immutable")
					}
					fileServer.ServeHTTP(w, r)
					return
				}
			}
			// Missing static bundle assets under /assets/ must return 404 rather than 200 HTML index.html.
			if strings.HasPrefix(cleanPath, "assets/") {
				http.NotFound(w, r)
				return
			}
		}

		// SPA client-side route fallback and root index.html serving (always no-cache so upgrades take effect immediately).
		indexBytes, readErr := fs.ReadFile(sub, "index.html")
		if readErr != nil {
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			w.Header().Set("Cache-Control", "no-cache")
			w.Header().Set("X-Content-Type-Options", "nosniff")
			w.WriteHeader(http.StatusOK)
			if r.Method != http.MethodHead {
				_, _ = w.Write([]byte(`<!doctype html><html lang="en-AU"><head><meta charset="utf-8"><title>Sliprail API</title></head><body><h1>Sliprail Backend Running</h1><p>Web console assets are not embedded yet. Run <code>make build-web</code> or connect Vite dev server.</p></body></html>`))
			}
			return
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Header().Set("Cache-Control", "no-cache")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.WriteHeader(http.StatusOK)
		if r.Method != http.MethodHead {
			_, _ = w.Write(indexBytes)
		}
	})
}
