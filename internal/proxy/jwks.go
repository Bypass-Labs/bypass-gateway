package proxy

import (
	"net/http"
	"strings"

	"github.com/aifw/aifw/internal/tools/scopetoken"
)

// handleJWKS serves /.well-known/aifw-jwks/{tenant}.
func (s *Server) handleJWKS(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	const prefix = "/.well-known/aifw-jwks/"
	tenantID := strings.TrimPrefix(r.URL.Path, prefix)
	if tenantID == "" || strings.Contains(tenantID, "/") {
		writeError(w, errInvalidRequest(nil))
		return
	}
	kr, ok := s.cfg.Keyrings[tenantID]
	if !ok {
		w.WriteHeader(http.StatusNotFound)
		return
	}
	body, etag, err := scopetoken.PublishJWKS(kr)
	if err != nil {
		writeError(w, errInternal(err))
		return
	}
	if r.Header.Get("If-None-Match") == etag {
		w.WriteHeader(http.StatusNotModified)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("ETag", etag)
	w.Header().Set("Cache-Control", "public, max-age=300")
	_, _ = w.Write(body)
}
