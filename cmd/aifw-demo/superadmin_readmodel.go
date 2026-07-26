package main

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"net/http"
	"sort"
	"strings"
	"time"
)

const (
	superAdminRecentWindow           = 30 * 24 * time.Hour
	superAdminActivityRetentionLimit = maxFleetEvents
)

type superAdminFunnelStep struct {
	Key               string `json:"key"`
	Label             string `json:"label"`
	Count             int    `json:"count"`
	Dropoff           int    `json:"dropoff"`
	CohortDenominator int    `json:"cohort_denominator"`
	PriorStageCount   int    `json:"prior_stage_count"`
}

type superAdminTenantFeatures struct {
	HistoricalPlatforms map[string]int `json:"historical_platforms"`
	ActivePlatforms     map[string]int `json:"active_platforms"`
	ActivitySources     map[string]int `json:"activity_sources"`
	CustomTools         int            `json:"custom_tools"`
	RoutingConfigs      int            `json:"routing_configs"`
	PolicyManaged       bool           `json:"policy_managed"`
	Members             int            `json:"members"`
}

type superAdminCostBreakdownLine struct {
	Provider                   string  `json:"provider"`
	Model                      string  `json:"model"`
	InputTokens                int64   `json:"input_tokens"`
	OutputTokens               int64   `json:"output_tokens"`
	PricedInputTokens          int64   `json:"priced_input_tokens"`
	PricedOutputTokens         int64   `json:"priced_output_tokens"`
	UnpricedInputTokens        int64   `json:"unpriced_input_tokens"`
	UnpricedOutputTokens       int64   `json:"unpriced_output_tokens"`
	Estimated                  bool    `json:"estimated"`
	EstimatedUSD               float64 `json:"estimated_usd"`
	CoverageStatus             string  `json:"coverage_status"`
	PricedTokenCoveragePercent float64 `json:"priced_token_coverage_percent"`
}

type superAdminTenantFunnelEvidence struct {
	Cohort                string     `json:"cohort"`
	CohortDenominator     int        `json:"cohort_denominator"`
	CreatedAt             time.Time  `json:"created_at"`
	FirstEnrolledAt       *time.Time `json:"first_enrolled_at,omitempty"`
	PolicyConfiguredAt    *time.Time `json:"policy_configured_at,omitempty"`
	PolicyTimestampStatus string     `json:"policy_timestamp_status"`
	FirstActivityAt       *time.Time `json:"first_activity_at,omitempty"`
	LastActivityAt        *time.Time `json:"last_activity_at,omitempty"`
	RecentWindowDays      int        `json:"recent_window_days"`
}

type superAdminReadModelMetadata struct {
	SummaryScope          string `json:"summary_scope"`
	FunnelCohort          string `json:"funnel_cohort"`
	ActivityHistoryScope  string `json:"activity_history_scope"`
	ActivityRetentionCap  int    `json:"activity_retention_cap_per_tenant"`
	HistoricalDeviceScope string `json:"historical_device_scope"`
	ActiveDeviceScope     string `json:"active_device_scope"`
	CostScope             string `json:"cost_scope"`
}

type superAdminTenantSummary struct {
	TenantID          string                         `json:"tenant_id"`
	AdminEmail        string                         `json:"admin_email"`
	AdminAuthSource   string                         `json:"admin_auth_source"`
	SSOProvider       string                         `json:"sso_provider"`
	CreatedAt         time.Time                      `json:"created_at"`
	LifecycleState    string                         `json:"lifecycle_state"`
	LifecycleRevision int64                          `json:"lifecycle_revision"`
	DeletedAt         *time.Time                     `json:"deleted_at,omitempty"`
	DeleteReason      string                         `json:"delete_reason,omitempty"`
	RecoveryExpiresAt *time.Time                     `json:"recovery_expires_at,omitempty"`
	DeviceCount       int                            `json:"device_count"`
	ActiveDeviceCount int                            `json:"active_device_count"`
	DeviceLastSeenAt  *time.Time                     `json:"device_last_seen_at,omitempty"`
	LastActivityAt    *time.Time                     `json:"last_activity_at,omitempty"`
	Versions          []string                       `json:"versions"`
	ActivityEvents    int                            `json:"activity_events"`
	InputTokens       int64                          `json:"input_tokens"`
	OutputTokens      int64                          `json:"output_tokens"`
	Cost              superAdminCostEstimate         `json:"cost"`
	CostBreakdown     []superAdminCostBreakdownLine  `json:"cost_breakdown"`
	Features          superAdminTenantFeatures       `json:"features"`
	FunnelStage       string                         `json:"funnel_stage"`
	FunnelReached     []string                       `json:"funnel_reached"`
	FunnelEvidence    superAdminTenantFunnelEvidence `json:"funnel_evidence"`
	Risk              string                         `json:"risk"`
	RiskReason        string                         `json:"risk_reason"`
}

type superAdminPortfolioSummary struct {
	TotalTenants   int                    `json:"total_tenants"`
	ActiveTenants  int                    `json:"active_tenants"`
	RecoveryQueue  int                    `json:"recovery_queue"`
	NeedsAttention int                    `json:"needs_attention"`
	Cost           superAdminCostEstimate `json:"cost"`
}

type superAdminPortfolio struct {
	GeneratedAt         time.Time                   `json:"generated_at"`
	Summary             superAdminPortfolioSummary  `json:"summary"`
	Funnel              []superAdminFunnelStep      `json:"funnel"`
	Tenants             []superAdminTenantSummary   `json:"tenants"`
	RecoveryQueue       []superAdminTenantSummary   `json:"recovery_queue"`
	PermanentPurge      superAdminPurgeCapability   `json:"permanent_purge"`
	FilteredTenantCount int                         `json:"filtered_tenant_count"`
	FiltersApplied      bool                        `json:"filters_applied"`
	ReadModel           superAdminReadModelMetadata `json:"read_model"`
}

type superAdminTenantAggregate struct {
	deviceCount           int
	activeDeviceCount     int
	deviceLastSeenAt      *time.Time
	firstEnrolledAt       *time.Time
	firstActivityAt       *time.Time
	lastActivityAt        *time.Time
	policyConfiguredAt    *time.Time
	policyTimestampStatus string
	versions              map[string]struct{}
	platforms             map[string]int
	activePlatforms       map[string]int
	sources               map[string]int
	activityEvents        int
	inputTokens           int64
	outputTokens          int64
	costEvents            []UsageEvent
	customTools           int
	routingConfigs        int
	policyManaged         bool
	members               int
}

func (s *superAdminService) handleOverview(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		w.Header().Set("Allow", http.MethodGet)
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "method not allowed"})
		return
	}
	if _, err := s.authenticateRequest(r); err != nil {
		writeSuperAdminAuthError(w)
		return
	}
	portfolio, err := s.buildPortfolio(r.Context())
	if err != nil {
		s.logReadModelError(err)
		writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "tenant portfolio is unavailable"})
		return
	}
	filterSuperAdminPortfolio(&portfolio, r.URL.Query().Get("q"), r.URL.Query().Get("stage"), r.URL.Query().Get("state"))
	writeJSON(w, http.StatusOK, portfolio)
}

func (s *superAdminService) handleTenantDetail(w http.ResponseWriter, r *http.Request, tenantID string) {
	if r.Method != http.MethodGet {
		w.Header().Set("Allow", http.MethodGet)
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "method not allowed"})
		return
	}
	if _, err := s.authenticateRequest(r); err != nil {
		writeSuperAdminAuthError(w)
		return
	}
	portfolio, err := s.buildPortfolio(r.Context())
	if err != nil {
		s.logReadModelError(err)
		writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "tenant detail is unavailable"})
		return
	}
	candidates := make([]superAdminTenantSummary, 0, len(portfolio.Tenants)+len(portfolio.RecoveryQueue))
	candidates = append(candidates, portfolio.Tenants...)
	candidates = append(candidates, portfolio.RecoveryQueue...)
	for _, candidate := range candidates {
		if candidate.TenantID == tenantID {
			writeJSON(w, http.StatusOK, map[string]any{
				"tenant":          candidate,
				"permanent_purge": portfolio.PermanentPurge,
			})
			return
		}
	}
	writeJSON(w, http.StatusNotFound, map[string]string{"error": "tenant not found"})
}

func (s *superAdminService) buildPortfolio(ctx context.Context) (superAdminPortfolio, error) {
	if s == nil || s.server == nil || s.server.rt == nil || s.server.rt.orgRegistry == nil {
		return superAdminPortfolio{}, errors.New("organization registry unavailable")
	}
	orgs, err := s.server.rt.orgRegistry.ListAllIncludingDeleted()
	if err != nil {
		return superAdminPortfolio{}, fmt.Errorf("list organizations: %w", err)
	}
	aggregates := make(map[string]*superAdminTenantAggregate, len(orgs))
	for _, rec := range orgs {
		aggregates[rec.TenantID] = newSuperAdminTenantAggregate()
	}
	if s.server.rt.orgRegistry.db != nil {
		if err := loadSuperAdminPGAggregates(ctx, s.server.rt.orgRegistry.db, aggregates); err != nil {
			return superAdminPortfolio{}, err
		}
	} else {
		loadSuperAdminMemoryAggregates(s.server.rt, aggregates)
	}

	now := s.config.now().UTC()
	allCostEvents := make([]UsageEvent, 0)
	portfolio := superAdminPortfolio{
		GeneratedAt:    now,
		PermanentPurge: blockedSuperAdminPurgeCapability(),
		ReadModel: superAdminReadModelMetadata{
			SummaryScope:          "global unfiltered dynamic-tenant portfolio",
			FunnelCohort:          "active dynamic tenants only; recovery tenants are excluded",
			ActivityHistoryScope:  "newest retained durable Fleet Activity events per tenant",
			ActivityRetentionCap:  superAdminActivityRetentionLimit,
			HistoricalDeviceScope: "all retained enrollment records, including revoked devices",
			ActiveDeviceScope:     "enrollment records whose revoked_at is null",
			CostScope:             "the same retained Fleet Activity history; not provider invoices",
		},
	}
	for _, rec := range orgs {
		aggregate := aggregates[rec.TenantID]
		tenant := buildSuperAdminTenantSummary(rec, aggregate, s.config.pricing, now)
		allCostEvents = append(allCostEvents, aggregate.costEvents...)
		portfolio.Summary.TotalTenants++
		if tenant.LifecycleState == orgLifecycleDeletionPending {
			portfolio.Summary.RecoveryQueue++
			portfolio.RecoveryQueue = append(portfolio.RecoveryQueue, tenant)
		} else {
			portfolio.Summary.ActiveTenants++
			portfolio.Tenants = append(portfolio.Tenants, tenant)
		}
		if tenant.Risk != "healthy" {
			portfolio.Summary.NeedsAttention++
		}
	}
	sort.Slice(portfolio.Tenants, func(i, j int) bool {
		if portfolio.Tenants[i].Risk != portfolio.Tenants[j].Risk {
			return superAdminRiskRank(portfolio.Tenants[i].Risk) < superAdminRiskRank(portfolio.Tenants[j].Risk)
		}
		return portfolio.Tenants[i].TenantID < portfolio.Tenants[j].TenantID
	})
	sort.Slice(portfolio.RecoveryQueue, func(i, j int) bool {
		left, right := portfolio.RecoveryQueue[i].RecoveryExpiresAt, portfolio.RecoveryQueue[j].RecoveryExpiresAt
		if left == nil || right == nil {
			return portfolio.RecoveryQueue[i].TenantID < portfolio.RecoveryQueue[j].TenantID
		}
		return left.Before(*right)
	})
	portfolio.Summary.Cost = estimateSuperAdminCosts(allCostEvents, s.config.pricing)
	portfolio.Funnel = buildSuperAdminFunnel(portfolio.Tenants)
	for i := range portfolio.Tenants {
		portfolio.Tenants[i].FunnelEvidence.CohortDenominator = portfolio.Summary.ActiveTenants
	}
	for i := range portfolio.RecoveryQueue {
		portfolio.RecoveryQueue[i].FunnelEvidence.CohortDenominator = portfolio.Summary.ActiveTenants
	}
	portfolio.FilteredTenantCount = len(portfolio.Tenants) + len(portfolio.RecoveryQueue)
	return portfolio, nil
}

func newSuperAdminTenantAggregate() *superAdminTenantAggregate {
	return &superAdminTenantAggregate{
		versions: make(map[string]struct{}), platforms: make(map[string]int),
		activePlatforms: make(map[string]int), sources: make(map[string]int),
		policyTimestampStatus: "not_configured",
	}
}

func loadSuperAdminPGAggregates(ctx context.Context, db *sql.DB, aggregates map[string]*superAdminTenantAggregate) error {
	rows, err := db.QueryContext(ctx, `SELECT tenant_id, lower(COALESCE(os, 'unknown')),
		COALESCE(version, ''), count(*), count(*) FILTER (WHERE revoked_at IS NULL),
		min(enrolled_at), max(last_seen_at) FILTER (WHERE revoked_at IS NULL)
		FROM demo.fleet_devices
		GROUP BY tenant_id, lower(COALESCE(os, 'unknown')), COALESCE(version, '')`)
	if err != nil {
		return fmt.Errorf("aggregate tenant devices: %w", err)
	}
	for rows.Next() {
		var tenantID, platform, version string
		var total, active int
		var firstEnrolled, lastSeen sql.NullTime
		if err := rows.Scan(&tenantID, &platform, &version, &total, &active, &firstEnrolled, &lastSeen); err != nil {
			rows.Close()
			return fmt.Errorf("scan tenant device aggregate: %w", err)
		}
		if aggregate := aggregates[tenantID]; aggregate != nil {
			aggregate.deviceCount += total
			aggregate.activeDeviceCount += active
			normalizedPlatform := normalizedSuperAdminPlatform(platform)
			aggregate.platforms[normalizedPlatform] += total
			if active > 0 {
				aggregate.activePlatforms[normalizedPlatform] += active
			}
			if version != "" {
				aggregate.versions[version] = struct{}{}
			}
			if firstEnrolled.Valid && (aggregate.firstEnrolledAt == nil || firstEnrolled.Time.Before(*aggregate.firstEnrolledAt)) {
				value := firstEnrolled.Time.UTC()
				aggregate.firstEnrolledAt = &value
			}
			if lastSeen.Valid && (aggregate.deviceLastSeenAt == nil || lastSeen.Time.After(*aggregate.deviceLastSeenAt)) {
				value := lastSeen.Time.UTC()
				aggregate.deviceLastSeenAt = &value
			}
		}
	}
	if err := rows.Close(); err != nil {
		return fmt.Errorf("close tenant device aggregates: %w", err)
	}
	if err := rows.Err(); err != nil {
		return fmt.Errorf("read tenant device aggregates: %w", err)
	}

	rows, err = db.QueryContext(ctx, `SELECT tenant_id,
		COALESCE(event_payload->>'provider', ''),
		COALESCE(event_payload->>'model', ''),
		lower(COALESCE(NULLIF(btrim(source), ''), 'unknown')),
		count(*),
		COALESCE(sum(CASE WHEN jsonb_typeof(event_payload->'input_tokens') = 'number'
			THEN (event_payload->>'input_tokens')::bigint ELSE 0 END), 0),
		COALESCE(sum(CASE WHEN jsonb_typeof(event_payload->'output_tokens') = 'number'
			THEN (event_payload->>'output_tokens')::bigint ELSE 0 END), 0),
		min(observed_at), max(observed_at)
		FROM demo.fleet_activity_events
		GROUP BY tenant_id, COALESCE(event_payload->>'provider', ''),
			COALESCE(event_payload->>'model', ''),
			lower(COALESCE(NULLIF(btrim(source), ''), 'unknown'))`)
	if err != nil {
		return fmt.Errorf("aggregate tenant activity: %w", err)
	}
	for rows.Next() {
		var tenantID, provider, model, source string
		var count int
		var inputTokens, outputTokens int64
		var firstActivity, lastActivity time.Time
		if err := rows.Scan(&tenantID, &provider, &model, &source, &count, &inputTokens, &outputTokens, &firstActivity, &lastActivity); err != nil {
			rows.Close()
			return fmt.Errorf("scan tenant activity aggregate: %w", err)
		}
		if aggregate := aggregates[tenantID]; aggregate != nil {
			aggregate.activityEvents += count
			aggregate.inputTokens += inputTokens
			aggregate.outputTokens += outputTokens
			aggregate.sources[source] += count
			aggregate.costEvents = append(aggregate.costEvents, UsageEvent{
				TenantID: tenantID, Provider: provider, Model: model,
				InputTokens: int(inputTokens), OutputTokens: int(outputTokens),
			})
			if aggregate.firstActivityAt == nil || firstActivity.Before(*aggregate.firstActivityAt) {
				value := firstActivity.UTC()
				aggregate.firstActivityAt = &value
			}
			if aggregate.lastActivityAt == nil || lastActivity.After(*aggregate.lastActivityAt) {
				value := lastActivity.UTC()
				aggregate.lastActivityAt = &value
			}
		}
	}
	if err := rows.Close(); err != nil {
		return fmt.Errorf("close tenant activity aggregates: %w", err)
	}
	if err := rows.Err(); err != nil {
		return fmt.Errorf("read tenant activity aggregates: %w", err)
	}

	rows, err = db.QueryContext(ctx, `SELECT tenant_id, feature, feature_count FROM (
		SELECT tenant_id, 'custom_tools'::text AS feature, count(*)::bigint AS feature_count
			FROM demo.monitored_tools GROUP BY tenant_id
		UNION ALL
		SELECT tenant_id, 'routing_configs', count(*)::bigint
			FROM demo.device_routing_configs GROUP BY tenant_id
		UNION ALL
		SELECT tenant_id, 'policy_managed', count(*)::bigint
			FROM demo.policy_heads GROUP BY tenant_id
		UNION ALL
		SELECT tenant_id, 'members', count(*)::bigint
			FROM demo.org_memberships GROUP BY tenant_id
	) AS features`)
	if err != nil {
		return fmt.Errorf("aggregate tenant features: %w", err)
	}
	for rows.Next() {
		var tenantID, feature string
		var count int
		if err := rows.Scan(&tenantID, &feature, &count); err != nil {
			return fmt.Errorf("scan tenant feature aggregate: %w", err)
		}
		if aggregate := aggregates[tenantID]; aggregate != nil {
			switch feature {
			case "custom_tools":
				aggregate.customTools = count
			case "routing_configs":
				aggregate.routingConfigs = count
			case "policy_managed":
				aggregate.policyManaged = count > 0
				aggregate.policyTimestampStatus = "configured_timestamp_unavailable"
			case "members":
				aggregate.members = count
			}
		}
	}
	if err := rows.Err(); err != nil {
		return fmt.Errorf("read tenant feature aggregates: %w", err)
	}
	if err := rows.Close(); err != nil {
		return fmt.Errorf("close tenant feature aggregates: %w", err)
	}

	rows, err = db.QueryContext(ctx, `SELECT h.tenant_id, min(v.created_at)
		FROM demo.policy_heads h
		JOIN demo.policy_versions v ON v.tenant_id = h.tenant_id
		GROUP BY h.tenant_id`)
	if err != nil {
		return fmt.Errorf("aggregate tenant policy timestamps: %w", err)
	}
	defer rows.Close()
	for rows.Next() {
		var tenantID string
		var configuredAt time.Time
		if err := rows.Scan(&tenantID, &configuredAt); err != nil {
			return fmt.Errorf("scan tenant policy timestamp: %w", err)
		}
		if aggregate := aggregates[tenantID]; aggregate != nil {
			value := configuredAt.UTC()
			aggregate.policyConfiguredAt = &value
			aggregate.policyTimestampStatus = "recorded"
		}
	}
	if err := rows.Err(); err != nil {
		return fmt.Errorf("read tenant policy timestamps: %w", err)
	}
	return nil
}

func loadSuperAdminMemoryAggregates(rt *demoRuntime, aggregates map[string]*superAdminTenantAggregate) {
	if rt == nil {
		return
	}
	if rt.fleetStore != nil {
		rt.fleetStore.mu.RLock()
		for _, device := range rt.fleetStore.devices {
			aggregate := aggregates[device.TenantID]
			if aggregate == nil {
				continue
			}
			aggregate.deviceCount++
			platform := normalizedSuperAdminPlatform(device.OS)
			if device.RevokedAt == nil {
				aggregate.activeDeviceCount++
				aggregate.activePlatforms[platform]++
			}
			aggregate.platforms[platform]++
			if device.Version != "" {
				aggregate.versions[device.Version] = struct{}{}
			}
			if aggregate.firstEnrolledAt == nil || device.EnrolledAt.Before(*aggregate.firstEnrolledAt) {
				value := device.EnrolledAt.UTC()
				aggregate.firstEnrolledAt = &value
			}
			if device.RevokedAt == nil && (aggregate.deviceLastSeenAt == nil || device.LastSeenAt.After(*aggregate.deviceLastSeenAt)) {
				value := device.LastSeenAt.UTC()
				aggregate.deviceLastSeenAt = &value
			}
		}
		for _, event := range rt.fleetStore.events {
			aggregate := aggregates[event.TenantID]
			if aggregate == nil {
				continue
			}
			aggregate.activityEvents++
			aggregate.inputTokens += int64(max(event.InputTokens, 0))
			aggregate.outputTokens += int64(max(event.OutputTokens, 0))
			aggregate.sources[normalizedSuperAdminActivitySource(event.Source)]++
			aggregate.costEvents = append(aggregate.costEvents, event)
			if aggregate.firstActivityAt == nil || event.Timestamp.Before(*aggregate.firstActivityAt) {
				value := event.Timestamp.UTC()
				aggregate.firstActivityAt = &value
			}
			if aggregate.lastActivityAt == nil || event.Timestamp.After(*aggregate.lastActivityAt) {
				value := event.Timestamp.UTC()
				aggregate.lastActivityAt = &value
			}
		}
		rt.fleetStore.mu.RUnlock()
	}
	for tenantID, aggregate := range aggregates {
		if rec, err := rt.orgRegistry.LookupByTenantIncludingDeleted(context.Background(), tenantID); err == nil {
			aggregate.policyManaged = len(rec.PolicyRoles) > 0
			if aggregate.policyManaged {
				aggregate.policyTimestampStatus = "unavailable_in_memory_mode"
			}
		}
	}
}

func buildSuperAdminTenantSummary(rec *OrgRecord, aggregate *superAdminTenantAggregate, catalog superAdminPricingCatalog, now time.Time) superAdminTenantSummary {
	if aggregate == nil {
		aggregate = newSuperAdminTenantAggregate()
	}
	versions := make([]string, 0, len(aggregate.versions))
	for version := range aggregate.versions {
		versions = append(versions, version)
	}
	sort.Strings(versions)
	cost := estimateSuperAdminCosts(aggregate.costEvents, catalog)
	costBreakdown := buildSuperAdminCostBreakdown(aggregate.costEvents, catalog)
	tenant := superAdminTenantSummary{
		TenantID: rec.TenantID, AdminEmail: rec.AdminEmail, AdminAuthSource: rec.AdminAuthSource,
		SSOProvider: rec.SSOProvider, CreatedAt: rec.CreatedAt, LifecycleState: rec.LifecycleState,
		LifecycleRevision: rec.LifecycleRevision, DeletedAt: rec.DeletedAt, DeleteReason: rec.DeleteReason,
		RecoveryExpiresAt: rec.RecoveryExpiresAt, DeviceCount: aggregate.deviceCount, ActiveDeviceCount: aggregate.activeDeviceCount,
		DeviceLastSeenAt: aggregate.deviceLastSeenAt, LastActivityAt: aggregate.lastActivityAt,
		Versions: versions, ActivityEvents: aggregate.activityEvents,
		InputTokens: aggregate.inputTokens, OutputTokens: aggregate.outputTokens, Cost: cost, CostBreakdown: costBreakdown,
		Features: superAdminTenantFeatures{
			HistoricalPlatforms: aggregate.platforms, ActivePlatforms: aggregate.activePlatforms,
			ActivitySources: aggregate.sources,
			CustomTools:     aggregate.customTools, RoutingConfigs: aggregate.routingConfigs,
			PolicyManaged: aggregate.policyManaged, Members: aggregate.members,
		},
		FunnelEvidence: superAdminTenantFunnelEvidence{
			Cohort: "active_dynamic_tenants", CreatedAt: rec.CreatedAt,
			FirstEnrolledAt: aggregate.firstEnrolledAt, PolicyConfiguredAt: aggregate.policyConfiguredAt,
			PolicyTimestampStatus: aggregate.policyTimestampStatus,
			FirstActivityAt:       aggregate.firstActivityAt, LastActivityAt: aggregate.lastActivityAt,
			RecentWindowDays: int(superAdminRecentWindow / (24 * time.Hour)),
		},
	}
	tenant.FunnelReached, tenant.FunnelStage = superAdminTenantFunnel(tenant, now)
	tenant.Risk, tenant.RiskReason = superAdminTenantRisk(tenant, now)
	return tenant
}

func superAdminTenantFunnel(tenant superAdminTenantSummary, now time.Time) ([]string, string) {
	reached := []string{"provisioned"}
	stage := "provisioned"
	if tenant.DeviceCount == 0 {
		return reached, stage
	}
	reached = append(reached, "enrolled")
	stage = "enrolled"
	if !tenant.Features.PolicyManaged {
		return reached, stage
	}
	reached = append(reached, "policy")
	stage = "policy"
	if tenant.ActivityEvents == 0 {
		return reached, stage
	}
	reached = append(reached, "first_activity")
	stage = "first_activity"
	if tenant.LastActivityAt != nil && now.Sub(*tenant.LastActivityAt) <= superAdminRecentWindow {
		reached = append(reached, "recent")
		stage = "recent"
	}
	return reached, stage
}

func superAdminTenantRisk(tenant superAdminTenantSummary, now time.Time) (string, string) {
	if tenant.LifecycleState == orgLifecycleDeletionPending {
		return "recovery", "Access is revoked; restore is available only before the recovery deadline."
	}
	if tenant.DeviceCount == 0 {
		return "setup", "No endpoint has completed enrollment."
	}
	if !tenant.Features.PolicyManaged {
		return "setup", "Enrollment exists, but no tenant policy is configured."
	}
	if tenant.LastActivityAt == nil || now.Sub(*tenant.LastActivityAt) > superAdminRecentWindow {
		return "stale", "No tenant activity has been observed in the last 30 days."
	}
	if tenant.Cost.CoverageStatus == "partial" || tenant.Cost.CoverageStatus == "unpriced" {
		return "cost_visibility", "Some observed provider/model usage has no exact configured price."
	}
	return "healthy", "Enrollment, policy, recent activity, and exact-price coverage are present."
}

func buildSuperAdminCostBreakdown(events []UsageEvent, catalog superAdminPricingCatalog) []superAdminCostBreakdownLine {
	type costGroup struct {
		provider string
		model    string
		events   []UsageEvent
	}
	groups := make(map[string]*costGroup)
	for _, event := range events {
		key := superAdminPriceKey(event.Provider, event.Model)
		group := groups[key]
		if group == nil {
			group = &costGroup{provider: strings.TrimSpace(event.Provider), model: strings.TrimSpace(event.Model)}
			groups[key] = group
		}
		group.events = append(group.events, event)
	}
	lines := make([]superAdminCostBreakdownLine, 0, len(groups))
	for _, group := range groups {
		estimate := estimateSuperAdminCosts(group.events, catalog)
		provider, model := group.provider, group.model
		if provider == "" {
			provider = "unknown"
		}
		if model == "" {
			model = "unknown"
		}
		line := superAdminCostBreakdownLine{
			Provider: provider, Model: model,
			PricedInputTokens: estimate.PricedInputTokens, PricedOutputTokens: estimate.PricedOutputTokens,
			UnpricedInputTokens: estimate.UnpricedInputTokens, UnpricedOutputTokens: estimate.UnpricedOutputTokens,
			Estimated: estimate.Estimated, EstimatedUSD: estimate.EstimatedUSD,
			CoverageStatus:             estimate.CoverageStatus,
			PricedTokenCoveragePercent: estimate.PricedTokenCoveragePercent,
		}
		for _, event := range group.events {
			line.InputTokens += int64(max(event.InputTokens, 0))
			line.OutputTokens += int64(max(event.OutputTokens, 0))
		}
		lines = append(lines, line)
	}
	sort.Slice(lines, func(i, j int) bool {
		if lines[i].Provider != lines[j].Provider {
			return lines[i].Provider < lines[j].Provider
		}
		return lines[i].Model < lines[j].Model
	})
	return lines
}

func buildSuperAdminFunnel(tenants []superAdminTenantSummary) []superAdminFunnelStep {
	definitions := []struct{ key, label string }{
		{"provisioned", "Provisioned"},
		{"enrolled", "Enrolled"},
		{"policy", "Policy"},
		{"first_activity", "First activity"},
		{"recent", "Recent"},
	}
	steps := make([]superAdminFunnelStep, len(definitions))
	previous := len(tenants)
	for i, definition := range definitions {
		count := 0
		for _, tenant := range tenants {
			for _, reached := range tenant.FunnelReached {
				if reached == definition.key {
					count++
					break
				}
			}
		}
		steps[i] = superAdminFunnelStep{
			Key: definition.key, Label: definition.label, Count: count,
			CohortDenominator: len(tenants), PriorStageCount: previous,
		}
		if i > 0 {
			steps[i].Dropoff = previous - count
		}
		previous = count
	}
	return steps
}

func normalizedSuperAdminPlatform(raw string) string {
	value := strings.ToLower(strings.TrimSpace(raw))
	switch {
	case strings.Contains(value, "win"):
		return "windows"
	case strings.Contains(value, "mac"), strings.Contains(value, "darwin"):
		return "macos"
	case strings.Contains(value, "linux"):
		return "linux"
	case value == "":
		return "unknown"
	default:
		return value
	}
}

func normalizedSuperAdminActivitySource(raw string) string {
	value := strings.ToLower(strings.TrimSpace(raw))
	if value == "" {
		return "unknown"
	}
	return value
}

func superAdminRiskRank(risk string) int {
	switch risk {
	case "recovery":
		return 0
	case "setup":
		return 1
	case "stale":
		return 2
	case "cost_visibility":
		return 3
	default:
		return 4
	}
}

func filterSuperAdminPortfolio(portfolio *superAdminPortfolio, query, stage, state string) {
	query = strings.ToLower(strings.TrimSpace(query))
	stage = strings.TrimSpace(stage)
	state = strings.TrimSpace(state)
	portfolio.FiltersApplied = query != "" || stage != "" || state != ""
	filter := func(input []superAdminTenantSummary) []superAdminTenantSummary {
		out := make([]superAdminTenantSummary, 0, len(input))
		for _, tenant := range input {
			if query != "" && !strings.Contains(strings.ToLower(tenant.TenantID+" "+tenant.AdminEmail+" "+tenant.SSOProvider), query) {
				continue
			}
			if state != "" && tenant.LifecycleState != state {
				continue
			}
			if stage != "" {
				found := false
				for _, reached := range tenant.FunnelReached {
					if reached == stage {
						found = true
						break
					}
				}
				if !found {
					continue
				}
			}
			out = append(out, tenant)
		}
		return out
	}
	portfolio.Tenants = filter(portfolio.Tenants)
	portfolio.RecoveryQueue = filter(portfolio.RecoveryQueue)
	portfolio.FilteredTenantCount = len(portfolio.Tenants) + len(portfolio.RecoveryQueue)
}

func (s *superAdminService) logReadModelError(err error) {
	if s != nil && s.server != nil && s.server.rt != nil && s.server.rt.logger != nil {
		s.server.rt.logger.Error("super_admin_read_model_failed", "error", err)
	}
}
