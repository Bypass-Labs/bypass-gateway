// wiring.go — builds the in-process firewall and the per-request engines
// the demo server uses to reconstruct the pipeline trace for the UI.
package main

import (
	"context"
	"crypto/rand"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"

	"github.com/aifw/aifw/internal/catalog"
	"github.com/aifw/aifw/internal/detection"
	"github.com/aifw/aifw/internal/identity"
	"github.com/aifw/aifw/internal/llmclient"
	"github.com/aifw/aifw/internal/policy"
	"github.com/aifw/aifw/internal/proxy"
	"github.com/aifw/aifw/internal/sharedstore"
	"github.com/aifw/aifw/internal/tenant"
	"github.com/aifw/aifw/internal/tools/scopetoken"
)

// demoRuntime aggregates every piece the demo server needs at request time.
type demoRuntime struct {
	cat       *catalog.Catalog
	pe        *policy.Engine
	det       *detection.Detector
	tStore    *tenant.MemoryStore
	llmc      *llmclient.Client
	employees []demoEmployee
	proxySrv  *proxy.Server
	ssStore   sharedstore.Store
	logger    *slog.Logger
	fakeAddr  string
}

// buildDemoRuntime loads all demo configs, constructs the in-memory tenant
// store, wires the policy engine + detector, builds an llmclient that points
// at the fake LLM, and constructs the proxy.Server (not yet started).
func buildDemoRuntime(ctx context.Context, configsDir, fakeLLMAddr, firewallAddr string, logger *slog.Logger) (*demoRuntime, error) {
	// Tenant directory: we keep tenant.yaml in configs/demo, but tenant.LoadDir
	// expects a directory. We create a tiny shim by loading the single file
	// manually via a scratch dir.
	tenantPath := filepath.Join(configsDir, "tenant.yaml")
	ts, err := loadSingleTenant(ctx, tenantPath)
	if err != nil {
		return nil, fmt.Errorf("tenant load: %w", err)
	}
	tStore, err := tenant.NewMemoryStore(ts)
	if err != nil {
		return nil, fmt.Errorf("tenant memstore: %w", err)
	}

	// Catalog.
	catFile, err := os.Open(filepath.Join(configsDir, "catalog.yaml"))
	if err != nil {
		return nil, fmt.Errorf("catalog open: %w", err)
	}
	cat, err := catalog.Load(ctx, catFile)
	catFile.Close()
	if err != nil {
		return nil, fmt.Errorf("catalog load: %w", err)
	}

	// Roles + policy.
	rs, err := policy.LoadRoleSetFile(ctx, filepath.Join(configsDir, "roles.yaml"))
	if err != nil {
		return nil, fmt.Errorf("roles load: %w", err)
	}
	pe, err := policy.New(ctx, cat, rs)
	if err != nil {
		return nil, fmt.Errorf("policy new: %w", err)
	}

	// Detection.
	ssStore := sharedstore.NewMemoryStore(sharedstore.MemoryOptions{Logger: logger.With("component", "sharedstore")})
	escSalt := make([]byte, 32)
	if _, err := rand.Read(escSalt); err != nil {
		return nil, err
	}
	det, err := detection.New(detection.DetectorConfig{
		Store:          ssStore,
		EscalationSalt: escSalt,
		Logger:         logger.With("component", "detection"),
	})
	if err != nil {
		return nil, fmt.Errorf("detection: %w", err)
	}
	san := detection.NewSanitizer(det)

	// LLM client → fake LLM.
	fakeHost := hostnameOnly(fakeLLMAddr)
	llmc, err := llmclient.New(llmclient.Options{
		BaseURL:         "http://" + fakeLLMAddr,
		AllowedHosts:    []string{fakeHost},
		AllowPrivateIPs: true,
		Logger:          logger.With("component", "llmclient"),
	})
	if err != nil {
		return nil, fmt.Errorf("llmclient: %w", err)
	}

	// Scope tokens.
	kr, err := scopetoken.NewKeyringFromEntropy()
	if err != nil {
		return nil, fmt.Errorf("scopetoken keyring: %w", err)
	}
	iss, err := scopetoken.NewIssuer("acme", kr, ssStore)
	if err != nil {
		return nil, fmt.Errorf("scopetoken issuer: %w", err)
	}

	// Identity + proxy.
	apiKeyRes := identity.NewAPIKeyResolver(tStore)
	resolver := identity.NewMultiResolver(apiKeyRes)

	rlSalt := make([]byte, 32)
	if _, err := rand.Read(rlSalt); err != nil {
		return nil, err
	}
	srv, err := proxy.NewServer(proxy.ServerConfig{
		ListenAddr: firewallAddr,
		Catalog:    cat,
		Tenants:    tStore,
		Resolver:   resolver,
		Policy:     pe,
		Detector:   det,
		Sanitizer:  san,
		Upstreams:  map[string]*llmclient.Client{"acme": llmc},
		Issuers:    map[string]*scopetoken.Issuer{"acme": iss},
		Keyrings:   map[string]*scopetoken.Keyring{"acme": kr},
		Store:      ssStore,
		Logger:     logger.With("component", "proxy"),
		RateLimit: proxy.RateLimitConfig{
			HMACSalt:         rlSalt,
			PerIPRPS:         10000,
			PerTenantRPS:     10000,
			PerUserRPS:       10000,
			PerUserPerMinute: 60000,
		},
	})
	if err != nil {
		return nil, fmt.Errorf("proxy new: %w", err)
	}

	// Employees.
	emps, err := loadEmployees(filepath.Join(configsDir, "employees.yaml"))
	if err != nil {
		return nil, fmt.Errorf("employees: %w", err)
	}

	return &demoRuntime{
		cat:       cat,
		pe:        pe,
		det:       det,
		tStore:    tStore,
		llmc:      llmc,
		employees: emps,
		proxySrv:  srv,
		ssStore:   ssStore,
		logger:    logger,
		fakeAddr:  fakeLLMAddr,
	}, nil
}

// hostnameOnly strips a :port suffix, returning just the host for the
// llmclient AllowedHosts list.
func hostnameOnly(addr string) string {
	for i := len(addr) - 1; i >= 0; i-- {
		if addr[i] == ':' {
			return addr[:i]
		}
	}
	return addr
}
