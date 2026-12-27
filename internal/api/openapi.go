package api

import (
	_ "embed"
	"io"
	"net/http"

	"github.com/jusso-dev/sliprail/internal/notices"
)

//go:embed openapi.yaml
var openAPISpecYAML []byte

func (s *Server) handleOpenAPISpec(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Content-Type", "application/yaml; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(openAPISpecYAML)
}

// handleLicences shows the licences of the software and fonts that are built into Sliprail.
func handleLicences(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	_, _ = io.WriteString(w, notices.Text)
}
