package proxy

import (
	"context"
	"encoding/json"
	"net/http"
	"time"
)

func (s *Server) handleHealthz(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_, _ = w.Write([]byte(`{"status":"ok"}`))
}

func (s *Server) handleReadyz(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	// tenants/policy/detector are in-process and always ready once constructed;
	// the shared store is the dependency with a real liveness concern (every
	// rate-limit call hits it), so probe it rather than asserting "ready".
	status := map[string]string{
		"tenants":  "ready",
		"policy":   "ready",
		"detector": "ready",
	}
	if !s.ready.Load() {
		status["store"] = "unknown"
		status["server"] = "draining"
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusServiceUnavailable)
		_ = json.NewEncoder(w).Encode(status)
		return
	}
	// Probe the shared store with a cheap read. A store that is down makes every
	// rate-limit call fail, so reporting ready when it is unreachable would let an
	// orchestrator keep routing traffic to a broken instance.
	if s.cfg.Store != nil {
		ctx, cancel := context.WithTimeout(r.Context(), 1*time.Second)
		if _, err := s.cfg.Store.GetCounter(ctx, "readyz:probe"); err != nil {
			cancel()
			status["store"] = "stale"
			status["server"] = "degraded"
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusServiceUnavailable)
			_ = json.NewEncoder(w).Encode(status)
			return
		}
		cancel()
	}
	status["store"] = "ready"
	// Extend in place with a Postgres probe when configured.
	if s.cfg.PostgresProbe != nil {
		ctx, cancel := context.WithTimeout(r.Context(), 1*time.Second)
		defer cancel()
		if err := s.cfg.PostgresProbe(ctx); err != nil {
			status["postgres"] = "stale"
			status["server"] = "degraded"
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusServiceUnavailable)
			_ = json.NewEncoder(w).Encode(status)
			return
		}
		status["postgres"] = "ready"
	}
	status["server"] = "ready"
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(status)
}
