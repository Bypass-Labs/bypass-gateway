// wiring.go — builds the in-process firewall and the per-request engines
// the demo server uses to reconstruct the pipeline trace for the UI.
package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"database/sql"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"strconv"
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
	"github.com/aifw/aifw/internal/tenant"
	"github.com/aifw/aifw/internal/tools/scopetoken"
	"github.com/jackc/pgx/v5/pgxpool"
)

// demoRuntime aggregates every piece the demo server needs at request time.
type demoRuntime struct {
	cat       *catalog.Catalog
	pe        *policy.Engine
	det       *detection.Detector
	san       *detection.Sanitizer
	tStore    *tenant.MemoryStore
	llmc      *llmclient.Client
	employees []demoEmployee
	proxySrv  *proxy.Server
	ssStore   sharedstore.Store
	logger    *slog.Logger
	fakeAddr  string

	// enrollLimiter rate-limits per-IP client-enroll attempts with an invalid
	// App ID, to blunt App-ID guessing. Nil disables enroll rate limiting.
	enrollLimiter *ipRateLimiter
	// Login and reset limits protect the two unauthenticated identity endpoints.
	loginLimiter *ipRateLimiter
	resetLimiter *ipRateLimiter
	// Pending-onboarding policy drafting is authenticated but intentionally
	// bounded so one browser session cannot drive unreviewed generation at an
	// unbounded rate.
	onboardingPolicySuggestLimiter *ipRateLimiter

	// Slice 7 Phase 3 — optional real upstream (Anthropic Sonnet).
	// If nil, live mode is unavailable and the UI toggle is disabled.
	// The mode field is a global runtime toggle between scripted and
	// live; it is written only via /api/upstream-mode and read on
	// every /api/run call.
	realUp   *realUpstream
	openaiUp *openAIUpstream // set dynamically via POST /api/upstream-mode
	mode     upstreamMode
	modeMu   sync.RWMutex
	// scriptedOnly is a boot-time security invariant, not merely the initial
	// mode. When true, request handlers cannot install a remote upstream.
	scriptedOnly bool

	// Slice 8 — optional Postgres demo database. If nil, tools fall
	// back to the Phase 2 fixture-only path (canned YAML summaries).
	demoDB *demoDB

	// Slice 8.4 — role manager with OPA evaluator for the admin UI.
	roleMgr *roleManager

	// Compliance — optional audit + dashboard (requires Postgres).
	auditPool    *pgxpool.Pool
	auditStore   *audit.PGAuditStore
	auditWriter  *audit.Writer
	auditFeed    *dashboard.Feed
	dashHandler  *dashboard.Handler
	gdprHandler  *dashboard.GDPRHandler
	auditHMACKey []byte

	// AI-guided setup — optional, requires Anthropic key.
	setupMgr     *setup.ConversationManager
	setupHandler *setup.Handler

	// Org provisioning — dynamic tenant creation + client enrollment.
	orgRegistry  *OrgRegistry
	orgSigner    *OrgTokenSigner
	refreshStore *RefreshStore

	// Native (non-Firebase) accounts remain available for login whenever the
	// store exists. New self-signup is a separate, explicit opt-in because this
	// demo flow does not verify email ownership.
	accounts     *AccountStore
	nativeSignup bool
	// Tests use this to force a post-account/pre-organization failure and prove
	// signup never leaves a durable account without a tenant.
	nativeSignupAfterAccountCreate func(context.Context) error

	// Fleet visibility — device registry + usage events.
	fleetStore *FleetStore

	// Device fail-safe behavior per tenant for incompletely inspected requests.
	// Absent key => fail open (default). In-memory for the demo.
	deviceFailOpen sync.Map
	// Per-OS traffic routing (tenant => map[os]mode) uses these maps only when
	// Postgres is unavailable. Production reads/writes demo.device_routing_configs
	// so dashboard and client-sync requests agree across gateway instances.
	deviceTrafficModes sync.Map
	// Update rollout preference remains an in-process, non-enforced demo setting.
	deviceAutoUpdate sync.Map
	// Per-OS exclusions use the same durable production record as routing modes;
	// this map is the no-Postgres fallback.
	deviceTrafficExclusions sync.Map
	// Directory groups per tenant (tenant => []adminGroup). SSO groups seed from
	// the org registry; manual groups are admin-created. In-memory for the demo.
	orgGroups   sync.Map
	orgGroupsMu sync.Mutex

	// Monitored AI tools per tenant.
	toolsStore *ToolsStore

	// Versioned application and rule policy lifecycle. This is separate from
	// role policy so application intent and per-rule actions publish atomically.
	policyStore *PolicyLifecycleStore
	metrics     *operationalMetrics
	metricsOnce sync.Once

	// Durable optional-organization onboarding and least-privilege membership.
	individualProfiles *IndividualProfileStore
	userPreferences    *UserPreferencesStore

	closeOnce sync.Once
	closeErr  error

	// Enforcement — roles ARE policies; no separate store needed.
	// Role enforcement is served via roleMgr (see policy_store.go).
}

// policyEngine returns the current immutable policy snapshot. roleMgr owns
// hot-reloaded snapshots; pe is retained as a boot-time fallback for narrow
// tests and runtimes that do not wire the admin manager.
func (r *demoRuntime) policyEngine() *policy.Engine {
	if r == nil {
		return nil
	}
	if r.roleMgr != nil {
		if pe := r.roleMgr.policyEngine(); pe != nil {
			return pe
		}
	}
	return r.pe
}

// dashboardAvailable reports whether the browser may use the durable dashboard
// routes. Scripted-only rehearsal mode deliberately keeps the UI on fixture
// data, even when CI wires Postgres for authenticated control-plane tests.
func (r *demoRuntime) dashboardAvailable() bool {
	return r != nil && !r.scriptedOnly && r.dashHandler != nil
}

// Close drains security audit records before releasing the stores and clients
// they depend on. It is safe to call more than once.
func (r *demoRuntime) Close(ctx context.Context) error {
	r.closeOnce.Do(func() {
		var errs []error
		if r.auditWriter != nil {
			if err := r.auditWriter.StopContext(ctx); err != nil {
				errs = append(errs, fmt.Errorf("audit writer: %w", err))
			}
		}

		r.modeMu.Lock()
		openAI := r.openaiUp
		r.openaiUp = nil
		r.modeMu.Unlock()
		if openAI != nil && openAI.client != nil {
			errs = append(errs, openAI.client.Close())
		}
		if r.llmc != nil {
			errs = append(errs, r.llmc.Close())
		}
		if r.ssStore != nil {
			errs = append(errs, r.ssStore.Close())
		}
		if r.demoDB != nil {
			errs = append(errs, r.demoDB.Close())
		}
		if r.auditPool != nil {
			r.auditPool.Close()
		}
		r.closeErr = errors.Join(errs...)
	})
	return r.closeErr
}

// Mode returns the current upstream mode (scripted | live). Safe for
// concurrent read.
func (r *demoRuntime) Mode() upstreamMode {
	r.modeMu.RLock()
	defer r.modeMu.RUnlock()
	if r.mode == "" {
		return modeScripted
	}
	return r.mode
}

// OpenAIUpstream returns the current OpenAI-compatible upstream under the lock.
// Callers must snapshot it once rather than re-reading r.openaiUp, which is
// mutated concurrently by SetOpenAIUpstream.
func (r *demoRuntime) OpenAIUpstream() *openAIUpstream {
	r.modeMu.RLock()
	defer r.modeMu.RUnlock()
	return r.openaiUp
}

// SetMode switches the runtime mode. Returns false if the caller asked
// for live mode but no real upstream is configured.
func (r *demoRuntime) SetMode(m upstreamMode) bool {
	if r.scriptedOnly && m != modeScripted {
		return false
	}
	if m == modeLive && r.realUp == nil {
		return false
	}
	r.modeMu.Lock()
	defer r.modeMu.Unlock()
	// openai/custom modes are set dynamically via SetOpenAIUpstream first.
	if (m == modeOpenAI || m == modeCustom) && r.openaiUp == nil {
		return false
	}
	r.mode = m
	return true
}

// SetOpenAIUpstream installs a new OpenAI-compatible upstream and sets
// the mode atomically. Called by POST /api/upstream-mode for openai/custom.
func (r *demoRuntime) SetOpenAIUpstream(up *openAIUpstream, m upstreamMode) bool {
	if r.scriptedOnly || up == nil || up.initErr != nil || up.client == nil || (m != modeOpenAI && m != modeCustom) {
		return false
	}
	r.modeMu.Lock()
	previous := r.openaiUp
	r.openaiUp = up
	r.mode = m
	r.modeMu.Unlock()
	// llmclient.Close only closes idle transport connections. It is safe to do
	// this after publishing the replacement: requests that already snapped the
	// previous upstream can finish, while its idle pool and credentials are not
	// retained until process shutdown.
	if previous != nil && previous != up && previous.client != nil {
		_ = previous.client.Close()
	}
	return true
}

// buildDemoRuntime loads all demo configs, constructs the in-memory tenant
// store, wires the policy engine + detector, builds an llmclient that points
// at the fake LLM, and constructs the proxy.Server (not yet started).
func buildDemoRuntime(ctx context.Context, configsDir, fakeLLMAddr, firewallAddr string, logger *slog.Logger) (*demoRuntime, error) {
	scriptedOnly := os.Getenv("AIFW_DEMO_SCRIPTED_ONLY") == "1"
	allowUnverifiedNativeSignup, err := strictDemoOptIn(demoAllowUnverifiedNativeSignupEnv)
	if err != nil {
		return nil, err
	}
	mappings, err := compliance.LoadEmbeddedMappings()
	if err != nil {
		return nil, fmt.Errorf("compliance mappings: %w", err)
	}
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
	// Tier-2 LLM judge. The interactive live presentation requires the full
	// detection stack. Scripted-only mode intentionally omits the remote judge
	// so CI and offline rehearsals remain deterministic; uncertain detections
	// still fail closed in the local detector.
	var detJudge detection.Judge
	k := os.Getenv("AIFW_JUDGE_GROQ_KEY")
	if k == "" && !scriptedOnly {
		return nil, fmt.Errorf("AIFW_JUDGE_GROQ_KEY is required in live mode; set it in .env or the server environment, or use AIFW_DEMO_SCRIPTED_ONLY=1")
	}
	if !scriptedOnly {
		jlc, err := llmclient.New(llmclient.Options{
			BaseURL:               "https://api.groq.com/openai",
			APIKey:                k,
			AllowedHosts:          []string{"api.groq.com"},
			TLSHandshakeTimeout:   200 * time.Millisecond,
			ResponseHeaderTimeout: 200 * time.Millisecond,
			Logger:                logger.With("component", "llmclient", "role", "judge"),
		})
		if err != nil {
			return nil, fmt.Errorf("judge llmclient: %w", err)
		}
		jj, err := judge.New(judge.Config{
			Client:         jlc,
			Model:          "llama-3.1-8b-instant",
			MaxRPS:         50,
			RequestTimeout: 800 * time.Millisecond,
			Logger:         logger.With("component", "judge"),
		})
		if err != nil {
			_ = jlc.Close()
			return nil, fmt.Errorf("judge new: %w", err)
		}
		detJudge = demoJudgeAdapter{j: jj}
	}

	det, err := detection.New(detection.DetectorConfig{
		Store:          ssStore,
		EscalationSalt: escSalt,
		Judge:          detJudge,
		Logger:         logger.With("component", "detection"),
	})
	if err != nil {
		return nil, fmt.Errorf("detection: %w", err)
	}
	san := detection.NewSanitizer(det)

	// LLM client → fake LLM.
	fakeHost := hostnameOnly(fakeLLMAddr)
	llmc, err := llmclient.New(llmclient.Options{
		BaseURL:           "http://" + fakeLLMAddr,
		AllowedHosts:      []string{fakeHost},
		AllowPrivateIPs:   true,
		AllowInsecureHTTP: true,
		Logger:            logger.With("component", "llmclient"),
	})
	if err != nil {
		return nil, fmt.Errorf("llmclient: %w", err)
	}

	// Scope tokens.
	kr, err := scopetoken.NewKeyringFromEntropy()
	if err != nil {
		return nil, fmt.Errorf("scopetoken keyring: %w", err)
	}
	iss, err := scopetoken.NewIssuer("meridian", kr, ssStore)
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
	auditHMACKey, err := loadDemoAuditHMACKey(os.Getenv("AIFW_DEMO_DATABASE_URL") != "")
	if err != nil {
		return nil, fmt.Errorf("audit pseudonym key: %w", err)
	}

	// Slice 8.4 — role manager with OPA. Read the raw YAML for reset
	// capability, build the initial OPA evaluator alongside the Go engine.
	rolesPath := filepath.Join(configsDir, "roles.yaml")
	seedYAML, err := os.ReadFile(rolesPath)
	if err != nil {
		return nil, fmt.Errorf("roles read: %w", err)
	}
	opaData, err := policy.GenerateOPADataFromRoleSet(rs, cat)
	if err != nil {
		return nil, fmt.Errorf("opa gen: %w", err)
	}
	opaEval, err := policy.CompileOPA(ctx, opaData)
	if err != nil {
		return nil, fmt.Errorf("opa compile: %w", err)
	}
	roleMgr := &roleManager{
		roles:    rs.RolesSlice(),
		pe:       pe,
		opa:      opaEval,
		cat:      cat,
		seedYAML: seedYAML,
	}

	// Employees.
	emps, err := loadEmployees(filepath.Join(configsDir, "employees.yaml"))
	if err != nil {
		return nil, fmt.Errorf("employees: %w", err)
	}

	// Real upstream (Anthropic Claude). Live presentation mode requires it;
	// scripted-only CI/rehearsal mode uses the in-process deterministic model.
	var realUp *realUpstream
	if !scriptedOnly {
		anthKey := os.Getenv("AIFW_DEMO_ANTHROPIC_KEY")
		if anthKey == "" {
			return nil, fmt.Errorf("AIFW_DEMO_ANTHROPIC_KEY is required in live mode; set it in .env or the server environment, or use AIFW_DEMO_SCRIPTED_ONLY=1")
		}
		budget := envFloat("AIFW_DEMO_DAILY_SPEND_USD", 1.00)
		rpm := envInt("AIFW_DEMO_PER_IP_RPM", 6)
		realUp, err = newRealUpstream(realUpstreamConfig{
			APIKey:         anthKey,
			DailyBudgetUSD: budget,
			PerIPPerMinute: rpm,
		})
		if err != nil {
			return nil, fmt.Errorf("real upstream: %w", err)
		}
		logger.Info("real_upstream_ready",
			"model", anthropicModel,
			"daily_budget_usd", budget,
			"per_ip_rpm", rpm)
	} else {
		logger.Info("scripted_only_mode", "remote_judge", false, "remote_model", false)
	}

	// Slice 8 — optional Postgres demo database for real tool execution.
	// If AIFW_DEMO_DATABASE_URL is set, the demo connects, runs
	// migrations, seeds hundreds of synthetic rows, and hands the pool
	// to the tool executor. When unset, the demo falls back to the
	// Phase 2 fixture-only path (tools return canned summaries).
	var ddb *demoDB
	if dbURL := os.Getenv("AIFW_DEMO_DATABASE_URL"); dbURL != "" {
		var err2 error
		ddb, err2 = openDemoDB(dbURL)
		if err2 != nil {
			return nil, fmt.Errorf("demodb: %w", err2)
		}
		if err2 = migrateDemoSchema(ctx, ddb.db, logger); err2 != nil {
			_ = ddb.Close()
			return nil, fmt.Errorf("demodb schema: %w", err2)
		}
		if err2 = seedDemoDB(ctx, ddb.db, configsDir, logger); err2 != nil {
			_ = ddb.Close()
			return nil, fmt.Errorf("demodb seed: %w", err2)
		}
	}
	ddbOwned := ddb != nil
	defer func() {
		if ddbOwned {
			_ = ddb.Close()
		}
	}()

	var budgetStore proxy.BudgetStore = ssStore
	budgetHMACSalt := rlSalt
	if ddb != nil {
		budgetHMACSalt, err = deriveDemoBudgetHMACKey(auditHMACKey)
		if err != nil {
			return nil, fmt.Errorf("budget identity key: %w", err)
		}
		budgetStore, err = newPostgresBudgetStore(ddb.db, logger.With("component", "role_budget_store"))
		if err != nil {
			return nil, err
		}
		logger.Info("role_budget_store_ready", "backend", "postgres", "persistence", "durable")
	} else {
		logger.Warn("role_budget_store_ephemeral", "backend", "memory", "limitation", "counters reset on restart")
	}

	srv, err := proxy.NewServer(proxy.ServerConfig{
		ListenAddr:     firewallAddr,
		Catalog:        cat,
		Tenants:        tStore,
		Resolver:       resolver,
		Policy:         pe,
		PolicyProvider: roleMgr.policyEngineForTenant,
		Detector:       det,
		Sanitizer:      san,
		Upstreams:      map[string]*llmclient.Client{"meridian": llmc},
		Issuers:        map[string]*scopetoken.Issuer{"meridian": iss},
		Keyrings:       map[string]*scopetoken.Keyring{"meridian": kr},
		Store:          ssStore,
		BudgetStore:    budgetStore,
		Logger:         logger.With("component", "proxy"),
		RateLimit: proxy.RateLimitConfig{
			HMACSalt:         rlSalt,
			BudgetHMACSalt:   budgetHMACSalt,
			PerIPRPS:         10000,
			PerTenantRPS:     10000,
			PerUserRPS:       10000,
			PerUserPerMinute: 60000,
		},
	})
	if err != nil {
		return nil, fmt.Errorf("proxy new: %w", err)
	}

	// Compliance — audit writer + dashboard, gated on database availability.
	// Uses a separate pgxpool for the audit store (pgx native protocol) while
	// the demo's own queries use database/sql via the demoDB handle.
	var (
		auditPool   *pgxpool.Pool
		auditStore  *audit.PGAuditStore
		auditWriter *audit.Writer
		auditFeed   *dashboard.Feed
		dashHandler *dashboard.Handler
		gdprH       *dashboard.GDPRHandler
	)
	if dbURL := os.Getenv("AIFW_DEMO_DATABASE_URL"); dbURL != "" {
		var poolErr error
		auditPool, poolErr = pgxpool.New(ctx, dbURL)
		if poolErr != nil {
			return nil, fmt.Errorf("audit pool: %w", poolErr)
		}

		auditStore = audit.NewPGAuditStore(auditPool)
		auditFeed = dashboard.NewFeed()
		auditWriter = audit.NewWriter(auditStore, audit.WriterConfig{
			Logger:    logger.With("component", "audit"),
			OnPersist: auditFeed.Notify,
		})

		// Seed 30 days of synthetic audit data (idempotent).
		if seedErr := seedAuditData(ctx, auditPool, emps); seedErr != nil {
			auditPool.Close()
			return nil, fmt.Errorf("audit seed: %w", seedErr)
		} else {
			logger.Info("audit_seed_complete", "records", seedRecordCount())
		}

		// Recover chain head AFTER seeding so the writer's in-memory head
		// reflects the seeded tail — live records will chain correctly.
		if err := auditWriter.RecoverChainHead(ctx, "meridian"); err != nil {
			auditPool.Close()
			return nil, fmt.Errorf("audit: recover chain head: %w", err)
		}
		auditWriter.Start()

		// Dashboard + compliance reporter.
		reporter := compliance.NewReporter(auditStore, mappings)
		dashHandler = dashboard.NewHandler(auditStore, reporter, auditFeed, logger.With("component", "dashboard"))
		gdprH = dashboard.NewGDPRHandler(auditPool, logger.With("component", "gdpr"))
	}

	// AI-guided setup — optional, requires Anthropic key (same one used
	// for live upstream). The apply function hot-reloads catalog + roles
	// into the running demo.
	var (
		setupMgr     *setup.ConversationManager
		setupHandler *setup.Handler
	)
	if realUp != nil {
		adapter := &setupLLMAdapter{up: realUp, remoteIP: "demo"}
		setupMgr = setup.NewConversationManager(adapter, logger.With("component", "setup"))
		applyFn := func(ctx2 context.Context, catalogYAML, rolesYAML, _ []byte) error {
			newCat, err := catalog.Load(ctx2, bytes.NewReader(catalogYAML))
			if err != nil {
				return fmt.Errorf("apply catalog: %w", err)
			}
			newRS, err := policy.LoadRoleSet(ctx2, bytes.NewReader(rolesYAML))
			if err != nil {
				return fmt.Errorf("apply roles: %w", err)
			}
			state, err := compileRoleState(ctx2, newRS.Tenant, newRS.RolesSlice(), newCat)
			if err != nil {
				return fmt.Errorf("apply policy: %w", err)
			}
			publish := func(ctx context.Context, tenantID string, tx *sql.Tx) error {
				roleMgr.mu.Lock()
				defer roleMgr.mu.Unlock()
				if err := ensureRoleIdentityTransition(ctx, roleMgr.lifecycle, tenantID, roleMgr.roles, state.roles, tx); err != nil {
					return err
				}
				// Publish all policy representations together after both compilers pass.
				roleMgr.roles = state.roles
				roleMgr.pe = state.pe
				roleMgr.opa = state.opa
				roleMgr.cat = newCat
				return nil
			}
			if roleMgr.lifecycle != nil {
				return roleMgr.lifecycle.withSemanticMutation(ctx2, newRS.Tenant, publish)
			}
			return publish(ctx2, newRS.Tenant, nil)
		}
		setupHandler = setup.NewHandler(setupMgr, applyFn, logger.With("component", "setup"))
	}

	// Org provisioning — token signer + registries.
	// When DB is available, use PG-backed stores that survive restarts.
	// Otherwise fall back to in-memory stores.
	var (
		orgRegistry        *OrgRegistry
		orgSigner          *OrgTokenSigner
		refreshStore       *RefreshStore
		fleetStore         *FleetStore
		toolsStore         *ToolsStore
		policyStore        *PolicyLifecycleStore
		individualProfiles *IndividualProfileStore
		userPreferences    *UserPreferencesStore
		accounts           *AccountStore
	)
	if ddb != nil {
		accounts = NewPGAccountStore(ddb.db)
		orgRegistry = NewPGOrgRegistry(ddb.db)
		roleMgr.stateStore = &orgRegistryRoleStateStore{registry: orgRegistry}
		orgSigner, err = LoadOrCreateOrgTokenSigner(ddb.db)
		if err != nil {
			return nil, fmt.Errorf("org token signer: %w", err)
		}
		refreshStore = NewPGRefreshStore(ddb.db)
		fleetStore = NewPGFleetStore(ddb.db)
		toolsStore = NewPGToolsStore(ddb.db)
		policyStore = NewPGPolicyLifecycleStore(ddb.db)
		individualProfiles = NewPGIndividualProfileStore(ddb.db)
		userPreferences = NewPGUserPreferencesStore(ddb.db)

		// Reload provisioned orgs into the tenant store so they are
		// available immediately after restart (identity resolution, etc.).
		orgs, listErr := orgRegistry.ListAll()
		if listErr != nil {
			return nil, fmt.Errorf("org reload: %w", listErr)
		}
		for _, rec := range orgs {
			if rec.AdminAuthSource == authSourceLegacy {
				logger.Warn("legacy_org_auth_source_requires_review",
					"tenant", rec.TenantID,
					"recovery", "aifw-admin org bind-auth-source")
			}
			t := buildTenantFromOrgRecord(rec)
			if uErr := tStore.Upsert(t); uErr != nil {
				return nil, fmt.Errorf("org reload tenant %q: %w", rec.TenantID, uErr)
			}
		}
		if err := hydrateRoleManagerFromOrgs(ctx, roleMgr, orgs); err != nil {
			return nil, err
		}
		if len(orgs) > 0 {
			logger.Info("org_registry_reloaded", "count", len(orgs))
		}
	} else {
		orgSigner, err = NewOrgTokenSigner()
		if err != nil {
			return nil, fmt.Errorf("org token signer: %w", err)
		}
		orgRegistry = NewOrgRegistry()
		roleMgr.stateStore = &orgRegistryRoleStateStore{registry: orgRegistry}
		refreshStore = NewRefreshStore()
		fleetStore = NewFleetStore()
		toolsStore = NewToolsStore()
		policyStore = NewPolicyLifecycleStore()
		individualProfiles = NewIndividualProfileStore()
		userPreferences = NewUserPreferencesStore()
		accounts = NewAccountStore()
	}
	roleMgr.lifecycle = policyStore
	// Seed representative device usage so the Activity/Devices screens are not
	// empty in the demo.
	if err := seedFleetActivity(fleetStore, emps); err != nil {
		return nil, fmt.Errorf("seed fleet activity: %w", err)
	}

	initialMode := modeLive
	if scriptedOnly {
		initialMode = modeScripted
	}
	rt := &demoRuntime{
		cat:                            cat,
		pe:                             pe,
		det:                            det,
		san:                            san,
		tStore:                         tStore,
		llmc:                           llmc,
		employees:                      emps,
		proxySrv:                       srv,
		ssStore:                        ssStore,
		logger:                         logger,
		fakeAddr:                       fakeLLMAddr,
		enrollLimiter:                  newIPRateLimiter(10, time.Now),
		loginLimiter:                   newIPRateLimiter(10, time.Now),
		resetLimiter:                   newIPRateLimiter(5, time.Now),
		onboardingPolicySuggestLimiter: newIPRateLimiter(onboardingPolicySuggestRequestsPerMinute, time.Now),
		realUp:                         realUp,
		mode:                           initialMode,
		scriptedOnly:                   scriptedOnly,
		demoDB:                         ddb,
		roleMgr:                        roleMgr,
		auditPool:                      auditPool,
		auditStore:                     auditStore,
		auditWriter:                    auditWriter,
		auditFeed:                      auditFeed,
		auditHMACKey:                   auditHMACKey,
		dashHandler:                    dashHandler,
		gdprHandler:                    gdprH,
		setupMgr:                       setupMgr,
		setupHandler:                   setupHandler,
		orgRegistry:                    orgRegistry,
		orgSigner:                      orgSigner,
		refreshStore:                   refreshStore,
		accounts:                       accounts,
		nativeSignup:                   allowUnverifiedNativeSignup,
		fleetStore:                     fleetStore,
		toolsStore:                     toolsStore,
		policyStore:                    policyStore,
		individualProfiles:             individualProfiles,
		userPreferences:                userPreferences,
	}
	ddbOwned = false
	return rt, nil
}

const demoAllowUnverifiedNativeSignupEnv = "AIFW_DEMO_ALLOW_UNVERIFIED_NATIVE_SIGNUP"

// strictDemoOptIn recognizes only an explicit 1 as enabled. Rejecting loose
// boolean spellings and malformed values prevents an operator typo from
// changing an authentication capability without notice.
func strictDemoOptIn(name string) (bool, error) {
	switch os.Getenv(name) {
	case "", "0":
		return false, nil
	case "1":
		return true, nil
	default:
		return false, fmt.Errorf("%s must be exactly 0 or 1", name)
	}
}

func envFloat(name string, def float64) float64 {
	if v := os.Getenv(name); v != "" {
		if f, err := strconv.ParseFloat(v, 64); err == nil && f > 0 {
			return f
		}
	}
	return def
}

func envInt(name string, def int) int {
	if v := os.Getenv(name); v != "" {
		if i, err := strconv.Atoi(v); err == nil && i > 0 {
			return i
		}
	}
	return def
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
