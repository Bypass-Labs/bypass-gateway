package main

import (
	"context"
	"crypto/rand"
	"fmt"
	"log/slog"
	"os"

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

// buildServer wires every dependency. The cleanup func tears down resources
// in reverse construction order.
func buildServer(ctx context.Context, cfg *daemonConfig, logger *slog.Logger) (*proxy.Server, func(), error) {
	tenants, err := tenant.LoadDir(ctx, cfg.TenantsDir)
	if err != nil {
		return nil, nil, fmt.Errorf("tenants: %w", err)
	}
	tenantStore, err := tenant.NewMemoryStore(tenants)
	if err != nil {
		return nil, nil, fmt.Errorf("tenant store: %w", err)
	}

	catFile, err := os.Open(cfg.CatalogPath)
	if err != nil {
		return nil, nil, fmt.Errorf("catalog open: %w", err)
	}
	cat, err := catalog.Load(ctx, catFile)
	catFile.Close()
	if err != nil {
		return nil, nil, fmt.Errorf("catalog load: %w", err)
	}

	roleSet, err := policy.LoadRoleSetFile(ctx, cfg.RolesPath)
	if err != nil {
		return nil, nil, fmt.Errorf("roles: %w", err)
	}
	pe, err := policy.New(ctx, cat, roleSet)
	if err != nil {
		return nil, nil, fmt.Errorf("policy: %w", err)
	}

	store := sharedstore.NewMemoryStore(sharedstore.MemoryOptions{
		Logger: logger.With("component", "sharedstore"),
	})

	salt := make([]byte, 32)
	if _, err := rand.Read(salt); err != nil {
		return nil, nil, err
	}
	det, err := detection.New(detection.DetectorConfig{
		Store: store, EscalationSalt: salt, Logger: logger.With("component", "detection"),
	})
	if err != nil {
		return nil, nil, fmt.Errorf("detection: %w", err)
	}
	san := detection.NewSanitizer(det)

	jwks := identity.NewJWKSCache(identity.JWKSCacheOptions{Logger: logger})
	jti := identity.NewJTICache(store)
	jwtRes, err := identity.NewJWTResolver(identity.JWTResolverConfig{
		Tenants: tenantStore, JWKS: jwks, JTI: jti, Logger: logger,
	})
	if err != nil {
		return nil, nil, fmt.Errorf("jwt resolver: %w", err)
	}
	apiKeyRes := identity.NewAPIKeyResolver(tenantStore)
	headerRes := identity.NewHeaderResolver(tenantStore)
	resolver := identity.NewMultiResolver(jwtRes, apiKeyRes, headerRes)

	upstreams := map[string]*llmclient.Client{}
	for tid, u := range cfg.Upstreams {
		if u.URL == "" {
			continue
		}
		c, err := llmclient.New(llmclient.Options{
			BaseURL:         u.URL,
			APIKey:          u.APIKey,
			AllowedHosts:    cfg.UpstreamAllowedHosts,
			AllowPrivateIPs: cfg.AllowPrivateUpstream,
			Logger:          logger.With("component", "llmclient", "tenant", tid),
		})
		if err != nil {
			return nil, nil, fmt.Errorf("llmclient %s: %w", tid, err)
		}
		upstreams[tid] = c
	}

	issuers := map[string]*scopetoken.Issuer{}
	keyrings := map[string]*scopetoken.Keyring{}
	for _, t := range tenants {
		kr, err := scopetoken.NewKeyringFromEntropy()
		if err != nil {
			return nil, nil, err
		}
		iss, err := scopetoken.NewIssuer(t.ID, kr, store)
		if err != nil {
			return nil, nil, err
		}
		issuers[t.ID] = iss
		keyrings[t.ID] = kr
	}

	rlSalt := make([]byte, 32)
	if _, err := rand.Read(rlSalt); err != nil {
		return nil, nil, err
	}

	srv, err := proxy.NewServer(proxy.ServerConfig{
		ListenAddr:    cfg.ListenAddr,
		Catalog:       cat,
		Tenants:       tenantStore,
		Resolver:      resolver,
		Policy:        pe,
		Detector:      det,
		Sanitizer:     san,
		Upstreams:     upstreams,
		Issuers:       issuers,
		Keyrings:      keyrings,
		Store:         store,
		ShutdownGrace: cfg.ShutdownGrace,
		Logger:        logger.With("component", "proxy"),
		RateLimit:     proxy.RateLimitConfig{HMACSalt: rlSalt},
	})
	if err != nil {
		return nil, nil, err
	}

	cleanup := func() {
		for _, c := range upstreams {
			_ = c.Close()
		}
		_ = store.Close()
	}
	return srv, cleanup, nil
}
