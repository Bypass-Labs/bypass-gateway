package main

import (
	"context"
	"crypto/rand"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"sync"
	"time"

	"github.com/aifw/aifw/internal/audit"
	"github.com/aifw/aifw/internal/catalog"
	"github.com/aifw/aifw/internal/compliance"
	"github.com/aifw/aifw/internal/dashboard"
	"github.com/aifw/aifw/internal/detection"
	"github.com/aifw/aifw/internal/detection/judge"
	"github.com/aifw/aifw/internal/identity"
	"github.com/aifw/aifw/internal/llmclient"
	"github.com/aifw/aifw/internal/policy"
	"github.com/aifw/aifw/internal/proxy"
	"github.com/aifw/aifw/internal/setup"
	"github.com/aifw/aifw/internal/sharedstore"
	"github.com/aifw/aifw/internal/store/migrate"
	"github.com/aifw/aifw/internal/store/pgstore"
	"github.com/aifw/aifw/internal/store/seed"
	"github.com/aifw/aifw/internal/tenant"
	"github.com/aifw/aifw/internal/tools/scopetoken"
)

// buildServer wires every dependency. The cleanup func tears down resources
// in reverse construction order.
func buildServer(ctx context.Context, cfg *daemonConfig, logger *slog.Logger) (*proxy.Server, func(), error) {
	devMode := os.Getenv("AIFW_DEV") == "1"
	var cleanupOnce sync.Once
	var cleanups []func()
	cleanup := func() {
		cleanupOnce.Do(func() {
			for i := len(cleanups) - 1; i >= 0; i-- {
				cleanups[i]()
			}
		})
	}
	constructed := false
	defer func() {
		if !constructed {
			cleanup()
		}
	}()

	var (
		tenantStore tenant.Store
		tenants     []*tenant.Tenant
		pgProbe     func(context.Context) error
		auditWriter *audit.Writer
		auditSalt   proxy.AuditSaltProvider
		auditFeed   *dashboard.Feed
		dashHandler *dashboard.Handler
		gdprHandler *dashboard.GDPRHandler
	)
	if cfg.Database.URL != "" {
		logger.Info("postgres_tls", "dsn", maskDSN(cfg.Database.URL))
		pgOpts := pgstore.Options{
			DSN:                 cfg.Database.URL,
			MigratorDSN:         cfg.Database.MigratorURL,
			MaxConns:            cfg.Database.MaxConns,
			MinConns:            cfg.Database.MinConns,
			ConnMaxLifetime:     cfg.Database.ConnMaxLifetime,
			AuthQueryTimeout:    cfg.Database.AuthQueryTimeout,
			ReadQueryTimeout:    cfg.Database.ReadQueryTimeout,
			MigrateQueryTimeout: cfg.Database.MigrateQueryTimeout,
			CAFile:              cfg.Database.PostgresCAFile,
			ClientCert:          cfg.Database.PostgresClientCert,
			ClientKey:           cfg.Database.PostgresClientKey,
			Logger:              logger.With("component", "pgstore"),
			DevMode:             devMode,
		}
		pg, err := pgstore.Open(ctx, pgOpts)
		if err != nil {
			return nil, nil, fmt.Errorf("pgstore: %w", err)
		}
		cleanups = append(cleanups, func() { _ = pg.Close() })
		if cfg.Database.AutoMigrate {
			if err := migrate.Up(ctx, pg.DB(), logger); err != nil {
				return nil, nil, fmt.Errorf("migrate: %w", err)
			}
		}
		if err := migrate.AssertNotNewerThanBinary(ctx, pg.DB()); err != nil {
			return nil, nil, err
		}
		state, err := pg.SeedState(ctx)
		if err != nil {
			return nil, nil, err
		}
		if !state.Seeded {
			if err := seed.FromDir(ctx, pg, cfg.TenantsDir, cfg.RolesPath, cfg.CatalogPath); err != nil {
				return nil, nil, fmt.Errorf("seed: %w", err)
			}
		}
		cache, err := pgstore.NewCache(ctx, pg, cfg.Database.SnapshotRefresh, logger.With("component", "pgcache"))
		if err != nil {
			return nil, nil, fmt.Errorf("cache: %w", err)
		}
		cleanups = append(cleanups, cache.Stop)
		cache.Start()
		tenantStore = cache.AsTenantStore()
		ts, err := tenantStore.List(ctx)
		if err != nil {
			return nil, nil, err
		}
		tenants = ts
		pgProbe = cache.Probe

		// Audit writer + dashboard (only when database is available).
		if cfg.Audit.Enabled != nil && *cfg.Audit.Enabled {
			auditSalt = pg
			auditStore := audit.NewPGAuditStore(pg.Pool())
			auditFeed = dashboard.NewFeed()
			auditWriter = audit.NewWriter(auditStore, audit.WriterConfig{
				FlushInterval: cfg.Audit.FlushInterval,
				FlushSize:     cfg.Audit.FlushSize,
				BufferSize:    cfg.Audit.BufferSize,
				Logger:        logger.With("component", "audit"),
				OnPersist:     auditFeed.Notify,
			})
			for _, t := range ts {
				if err := auditWriter.RecoverChainHead(ctx, t.ID); err != nil {
					return nil, nil, fmt.Errorf("audit: recover chain head for tenant %s: %w", t.ID, err)
				}
			}
			auditWriter.Start()
			cleanups = append(cleanups, func() {
				if err := auditWriter.Stop(); err != nil {
					logger.Error("audit writer shutdown", "err", err)
				}
			})

			mappings, err := compliance.LoadEmbeddedMappings()
			if err != nil {
				return nil, nil, fmt.Errorf("compliance mappings: %w", err)
			}
			reporter := compliance.NewReporter(auditStore, mappings)
			dashHandler = dashboard.NewHandler(auditStore, reporter, auditFeed, logger.With("component", "dashboard"))
			gdprHandler = dashboard.NewGDPRHandler(pg.Pool(), logger.With("component", "gdpr"))
		}
	} else {
		ts, err := tenant.LoadDir(ctx, cfg.TenantsDir)
		if err != nil {
			return nil, nil, fmt.Errorf("tenants: %w", err)
		}
		ms, err := tenant.NewMemoryStore(ts)
		if err != nil {
			return nil, nil, fmt.Errorf("tenant store: %w", err)
		}
		tenantStore = ms
		tenants = ts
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
	cleanups = append(cleanups, func() { _ = store.Close() })
	logger.Warn("role_budget_store_ephemeral",
		"backend", "memory",
		"limitation", "role budget counters reset on process restart; use the database-backed demo gateway for durable enforcement")

	salt := make([]byte, 32)
	if _, err := rand.Read(salt); err != nil {
		return nil, nil, err
	}

	// Slice 7: optional Tier-2 LLM judge. Built only when judge.enabled
	// and an API key resolves; otherwise the detector's nil-safe
	// fallback path runs (Slice-3 byte-compat).
	var detJudge detection.Judge
	if cfg.Judge.Enabled && cfg.Judge.APIKey != "" {
		jlc, err := llmclient.New(llmclient.Options{
			BaseURL:               cfg.Judge.BaseURL,
			APIKey:                cfg.Judge.APIKey,
			AllowedHosts:          cfg.Judge.AllowedHosts,
			AllowPrivateIPs:       devMode,
			AllowInsecureHTTP:     devMode,
			TLSHandshakeTimeout:   200 * time.Millisecond,
			ResponseHeaderTimeout: 200 * time.Millisecond,
			Logger:                logger.With("component", "llmclient", "role", "judge"),
		})
		if err != nil {
			return nil, nil, fmt.Errorf("judge llmclient: %w", err)
		}
		cleanups = append(cleanups, func() { _ = jlc.Close() })
		jj, err := judge.New(judge.Config{
			Client:           jlc,
			Model:            cfg.Judge.Model,
			Temperature:      cfg.Judge.Temperature,
			Seed:             cfg.Judge.Seed,
			MaxRPS:           cfg.Judge.MaxRPS,
			MaxDailyRequests: cfg.Judge.MaxDailyRequests,
			MaxDailySpendUSD: cfg.Judge.MaxDailySpendUSD,
			PricePerCallUSD:  cfg.Judge.PricePerCallUSD,
			RequestTimeout:   cfg.Judge.RequestTimeout,
			Logger:           logger.With("component", "judge"),
		})
		if err != nil {
			return nil, nil, fmt.Errorf("judge new: %w", err)
		}
		cleanups = append(cleanups, func() { _ = jj.Close() })
		detJudge = judgeAdapter{j: jj}
	}

	det, err := detection.New(detection.DetectorConfig{
		Store:          store,
		EscalationSalt: salt,
		Judge:          detJudge,
		Logger:         logger.With("component", "detection"),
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

	if cfg.AllowPrivateUpstream && !devMode {
		return nil, nil, fmt.Errorf("allow_private_upstream requires AIFW_DEV=1")
	}
	if cfg.AllowPrivateUpstream {
		logger.Warn("development mode: private upstream connections enabled")
	}
	upstreams := map[string]*llmclient.Client{}
	for tid, u := range cfg.Upstreams {
		if u.URL == "" {
			continue
		}
		c, err := llmclient.New(llmclient.Options{
			BaseURL:           u.URL,
			APIKey:            u.APIKey,
			AllowedHosts:      cfg.UpstreamAllowedHosts,
			AllowPrivateIPs:   cfg.AllowPrivateUpstream,
			AllowInsecureHTTP: devMode,
			Logger:            logger.With("component", "llmclient", "tenant", tid),
		})
		if err != nil {
			return nil, nil, fmt.Errorf("llmclient %s: %w", tid, err)
		}
		upstreams[tid] = c
		cleanups = append(cleanups, func() { _ = c.Close() })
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

	// AI-guided setup — optional, gated on AIFW_SETUP_ANTHROPIC_KEY.
	var setupH *setup.Handler
	if key := os.Getenv("AIFW_SETUP_ANTHROPIC_KEY"); key != "" {
		adapter := newProdSetupLLM(key, logger.With("component", "setup-llm"))
		mgr := setup.NewConversationManager(adapter, logger.With("component", "setup"))
		// Apply function: stub that logs. Full hot-reload of the production
		// daemon requires config file writes + reload signaling, which is
		// out of scope for v1.
		applyFn := func(_ context.Context, _, _, _ []byte) error {
			logger.Warn("setup apply: not yet implemented in production daemon; export YAML and apply manually")
			return fmt.Errorf("apply not supported in production daemon v1 — export YAML and load via config files")
		}
		setupH = setup.NewHandler(mgr, applyFn, logger.With("component", "setup"))
		logger.Info("setup_handler_ready", "note", "AI-guided setup available at /api/setup/*")
	}

	// Build extra routes callback for dashboard/GDPR/setup when available. These
	// are operator-only, security-sensitive endpoints (audit export, GDPR
	// crypto-erase, LLM setup) mounted on the SAME public listener as
	// /v1/chat/completions, so they MUST be wrapped by the operator-auth guard.
	// protectedExtraRoutes fails closed: if these routes exist but no operator
	// credential is configured, newOperatorAuthenticator errors and the daemon
	// refuses to start rather than exposing them unauthenticated.
	var extraRoutes func(mux *http.ServeMux)
	if dashHandler != nil || gdprHandler != nil || setupH != nil {
		register := func(mux *http.ServeMux) {
			if dashHandler != nil {
				dashHandler.RegisterRoutes(mux)
			}
			if gdprHandler != nil {
				gdprHandler.RegisterRoutes(mux)
			}
			if setupH != nil {
				setupH.RegisterRoutes(mux)
			}
		}
		extraRoutes, err = protectedExtraRoutes(cfg.OperatorAuth, logger, register,
			"/api/dashboard/", "/api/setup/")
		if err != nil {
			return nil, nil, fmt.Errorf("operator auth for dashboard/GDPR/setup routes: %w", err)
		}
	}

	srv, err := proxy.NewServer(proxy.ServerConfig{
		ListenAddr:        cfg.ListenAddr,
		Catalog:           cat,
		Tenants:           tenantStore,
		Resolver:          resolver,
		Policy:            pe,
		Detector:          det,
		Sanitizer:         san,
		Upstreams:         upstreams,
		Issuers:           issuers,
		Keyrings:          keyrings,
		Store:             store,
		BudgetStore:       store,
		ShutdownGrace:     cfg.ShutdownGrace,
		Logger:            logger.With("component", "proxy"),
		RateLimit:         proxy.RateLimitConfig{HMACSalt: rlSalt},
		AuditWriter:       auditWriter,
		AuditSaltProvider: auditSalt,
		ExtraRoutes:       extraRoutes,
		PostgresProbe:     pgProbe,
	})
	if err != nil {
		return nil, nil, err
	}

	constructed = true
	return srv, cleanup, nil
}
