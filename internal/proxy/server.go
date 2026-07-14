package proxy

import (
	"context"
	"errors"
	"net"
	"net/http"
	"sync"
	"sync/atomic"
	"time"

	"github.com/aifw/aifw/internal/identity"
	"github.com/aifw/aifw/internal/policy"
)

// Server is the AI Firewall HTTP frontend.
type Server struct {
	cfg         ServerConfig
	publicSrv   *http.Server
	lisMu       sync.Mutex
	publicLis   net.Listener
	inflight    sync.WaitGroup
	shutdownCtx context.Context
	cancelShut  context.CancelFunc
	ready       atomic.Bool
	mintReqID   func() string
}

func (s *Server) policySnapshot(tenantID string) *policy.Engine {
	if s.cfg.PolicyProvider != nil {
		return s.cfg.PolicyProvider(tenantID)
	}
	return s.cfg.Policy
}

// NewServer wires the routing tree and HTTP listeners.
func NewServer(cfg ServerConfig) (*Server, error) {
	if err := cfg.defaultsAndValidate(); err != nil {
		return nil, err
	}
	s := &Server{cfg: cfg, mintReqID: newRequestID}
	s.shutdownCtx, s.cancelShut = context.WithCancel(context.Background())
	s.publicSrv = &http.Server{
		Addr:              cfg.ListenAddr,
		Handler:           s.publicHandler(),
		ReadHeaderTimeout: 3 * time.Second,
		ReadTimeout:       30 * time.Second,
		IdleTimeout:       60 * time.Second,
		WriteTimeout:      0, // chat streaming requires zero
		MaxHeaderBytes:    32 * 1024,
		BaseContext:       func(net.Listener) context.Context { return s.shutdownCtx },
	}
	return s, nil
}

// Addr returns the actual public listener address (after Start has bound).
func (s *Server) Addr() string {
	s.lisMu.Lock()
	defer s.lisMu.Unlock()
	if s.publicLis == nil {
		return ""
	}
	return s.publicLis.Addr().String()
}

// publicHandler builds the public listener's middleware chain.
func (s *Server) publicHandler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/v1/chat/completions", s.handleChat)
	mux.HandleFunc("/healthz", s.handleHealthz)
	mux.HandleFunc("/readyz", s.handleReadyz)
	mux.HandleFunc("/.well-known/aifw-jwks/", s.handleJWKS)
	if s.cfg.ExtraRoutes != nil {
		s.cfg.ExtraRoutes(mux)
	}
	return chainMiddleware(mux,
		securityHeadersMiddleware,
		identity.StripUntrustedHeaders,
		recoveryMiddleware,
		smugglingGuardMiddleware,
		func(next http.Handler) http.Handler { return requestIDMiddleware(next, s.mintReqID) },
	)
}

// Start binds the public listener and serves until Shutdown is called. Blocks.
func (s *Server) Start() error {
	lis, err := net.Listen("tcp", s.cfg.ListenAddr)
	if err != nil {
		return err
	}
	s.lisMu.Lock()
	s.publicLis = lis
	s.lisMu.Unlock()
	s.ready.Store(true)
	err = s.publicSrv.Serve(lis)
	if errors.Is(err, http.ErrServerClosed) {
		return nil
	}
	return err
}

// Shutdown stops accepting and waits up to ShutdownGrace for inflight to drain.
func (s *Server) Shutdown(ctx context.Context) error {
	s.ready.Store(false)
	s.cancelShut()
	firstErr := s.publicSrv.Shutdown(ctx)
	doneCh := make(chan struct{})
	go func() { s.inflight.Wait(); close(doneCh) }()
	select {
	case <-doneCh:
	case <-ctx.Done():
		if firstErr == nil {
			firstErr = ctx.Err()
		}
	}
	return firstErr
}
