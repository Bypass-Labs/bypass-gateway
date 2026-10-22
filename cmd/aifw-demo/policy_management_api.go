package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/aifw/aifw/internal/applicationpolicy"
	"github.com/aifw/aifw/internal/catalog"
	"github.com/aifw/aifw/internal/controlplane"
	"github.com/aifw/aifw/internal/detection/normalizer"
	"github.com/aifw/aifw/internal/detection/rules"
	"github.com/aifw/aifw/internal/detection/rules/builtin"
	"github.com/aifw/aifw/internal/policy"
	"github.com/aifw/aifw/internal/policy/abac"
	"github.com/google/uuid"
)

type applicationPolicyItemDTO struct {
	MonitoredTool
	Intent           applicationpolicy.Intent      `json:"intent"`
	EffectiveState   applicationpolicy.Disposition `json:"effective_state"`
	ReasonCode       string                        `json:"reason_code"`
	AvailableActions []string                      `json:"available_actions"`
	Aliases          []string                      `json:"aliases"`
}

type policyRuleTelemetryDTO struct {
	Available         bool       `json:"available"`
	MatchCount        *int       `json:"match_count"`
	LastMatchAt       *time.Time `json:"last_match_at,omitempty"`
	EvidenceAvailable bool       `json:"evidence_available"`
	Scope             string     `json:"scope,omitempty"`
	Source            string     `json:"source,omitempty"`
	WindowDays        int        `json:"window_days,omitempty"`
	Notice            string     `json:"notice,omitempty"`
}

type policyRuleDTO struct {
	ID               string                 `json:"id"`
	Version          string                 `json:"version"`
	Revision         int64                  `json:"revision"`
	Name             string                 `json:"name"`
	Description      string                 `json:"description"`
	Source           string                 `json:"source"`
	Status           ruleStatus             `json:"status"`
	ConfiguredAction ruleAction             `json:"configured_action"`
	EffectiveAction  ruleAction             `json:"effective_action"`
	OverrideApplied  bool                   `json:"override_applied"`
	OverrideLocked   bool                   `json:"override_locked"`
	Priority         int                    `json:"priority"`
	Severity         string                 `json:"severity"`
	Conditions       ruleConditions         `json:"conditions"`
	Exceptions       ruleConditions         `json:"exceptions"`
	Owner            string                 `json:"owner"`
	ApprovalRequired bool                   `json:"approval_required"`
	Validation       ruleValidationResult   `json:"validation"`
	AI               *aiRuleProvenance      `json:"ai,omitempty"`
	Purpose          string                 `json:"purpose,omitempty"`
	Detection        string                 `json:"detection,omitempty"`
	Signals          []string               `json:"signals,omitempty"`
	Scope            string                 `json:"scope,omitempty"`
	Limitations      []string               `json:"limitations"`
	SupportedActions []string               `json:"supported_actions"`
	Telemetry        policyRuleTelemetryDTO `json:"telemetry"`
	CreatedAt        time.Time              `json:"created_at,omitempty"`
	UpdatedAt        time.Time              `json:"updated_at,omitempty"`
}

type tenantPolicyAdminDTO struct {
	TenantID               string                     `json:"tenant_id"`
	Revision               int64                      `json:"revision"`
	Version                string                     `json:"version"`
	ApplicationMode        applicationpolicy.Mode     `json:"application_mode"`
	ApplicationCounts      applicationpolicy.Counts   `json:"application_counts"`
	Applications           []applicationPolicyItemDTO `json:"applications"`
	RuleActionOverride     ruleAction                 `json:"rule_action_override,omitempty"`
	AIInstructionRetention aiInstructionRetention     `json:"ai_instruction_retention"`
	Rules                  []policyRuleDTO            `json:"rules"`
	CanManage              bool                       `json:"can_manage"`
	UpdatedAt              time.Time                  `json:"updated_at"`
}

type policyPreviewDTO struct {
	ExpectedRevision  int64                           `json:"expected_revision"`
	CurrentVersion    string                          `json:"current_version"`
	PreviewHash       string                          `json:"preview_hash"`
	CatalogHash       string                          `json:"catalog_hash"`
	Before            applicationpolicy.Counts        `json:"before"`
	After             applicationpolicy.Counts        `json:"after"`
	Summary           string                          `json:"summary"`
	Changes           []string                        `json:"changes"`
	AffectedRules     int                             `json:"affected_rules,omitempty"`
	Exceptions        []string                        `json:"exceptions"`
	StructuredChanges []applicationEffectiveChangeDTO `json:"structured_changes"`
}

type applicationEffectiveChangeDTO struct {
	ApplicationID string                        `json:"application_id"`
	Name          string                        `json:"name"`
	BeforeIntent  applicationpolicy.Intent      `json:"before_intent"`
	AfterIntent   applicationpolicy.Intent      `json:"after_intent"`
	BeforeState   applicationpolicy.Disposition `json:"before_effective_state"`
	AfterState    applicationpolicy.Disposition `json:"after_effective_state"`
	BeforeReason  string                        `json:"before_reason_code"`
	AfterReason   string                        `json:"after_reason_code"`
}

type policyOperationPreviewDTO struct {
	ExpectedRevision int64                 `json:"expected_revision"`
	CurrentVersion   string                `json:"current_version"`
	Operation        string                `json:"operation"`
	PreviewHash      string                `json:"preview_hash"`
	Summary          string                `json:"summary"`
	AffectedRules    int                   `json:"affected_rules,omitempty"`
	Exceptions       []string              `json:"exceptions"`
	Validation       *ruleValidationResult `json:"validation,omitempty"`
	Rule             *policyRuleDTO        `json:"rule,omitempty"`
	RuleVersion      int64                 `json:"rule_version,omitempty"`
	TargetRevision   int64                 `json:"target_revision,omitempty"`
}

type applicationPolicyChange struct {
	ApplicationID string                   `json:"application_id"`
	Intent        applicationpolicy.Intent `json:"intent"`
}

type applicationPolicyMutationRequest struct {
	ExpectedRevision int                       `json:"expected_revision"`
	Mode             applicationpolicy.Mode    `json:"mode,omitempty"`
	Changes          []applicationPolicyChange `json:"changes,omitempty"`
	PreviewHash      string                    `json:"preview_hash"`
	Summary          string                    `json:"summary,omitempty"`
}

var builtinApplicationAliases = map[string][]string{
	// Anthropic identifies the API/platform hosts as Claude chat endpoints and
	// the bridge host as the dedicated Desktop/Chrome connector transport. All
	// are Claude application surfaces; broad apex domains remain excluded
	// because aliases use suffix matching:
	// https://support.claude.com/en/articles/13065128-claude-in-chrome-admin-controls
	"claude":     {"api.anthropic.com", "bridge.claudeusercontent.com", "platform.claude.com"},
	"gemini":     {"generativelanguage.googleapis.com"},
	"perplexity": {"api.perplexity.ai"},
	"deepseek":   {"api.deepseek.com"},
	"grok":       {"api.x.ai", "x.ai"},
	"groq":       {"api.groq.com"},
	"mistral":    {"api.mistral.ai"},
	"cohere":     {"api.cohere.ai"},
	"openrouter": {"api.openrouter.ai"},
	"poe":        {"api.poe.com"},
	"kimi":       {"api.moonshot.ai"},
}

func policyCorrelationID(r *http.Request) string {
	if raw := strings.TrimSpace(r.Header.Get("X-Correlation-ID")); raw != "" {
		if parsed, err := uuid.Parse(raw); err == nil && parsed != uuid.Nil {
			return parsed.String()
		}
	}
	return uuid.NewString()
}

func policyTenantFromRequest(r *http.Request) (string, error) {
	tenantID := strings.TrimSpace(r.URL.Query().Get("tenant_id"))
	if tenantID == "" {
		return "", fmt.Errorf("%w: tenant_id is required", errInvalidPolicyMutation)
	}
	return normalizePolicyTenant(tenantID)
}

// policyActorEmail extracts the operator email from the principal subject, which
// is formatted "<auth-source>:<email>".
func policyActorEmail(p controlplane.Principal) string {
	s := strings.TrimSpace(p.Subject)
	if i := strings.IndexByte(s, ':'); i >= 0 && i < len(s)-1 {
		return s[i+1:]
	}
	return s
}

func policyPrincipal(r *http.Request) (controlplane.Principal, error) {
	principal, ok := controlplane.PrincipalFromContext(r.Context())
	if !ok {
		return controlplane.Principal{}, errors.New("authenticated administrator is required")
	}
	return principal, nil
}

func canManagePolicy(r *http.Request) bool {
	principal, ok := controlplane.PrincipalFromContext(r.Context())
	return ok && principal.HasAnyRole("admin", "policy_admin")
}

func policyRequestHash(r *http.Request, value any) [sha256.Size]byte {
	raw, _ := json.Marshal(value)
	hash := sha256.New()
	hash.Write([]byte(r.Method))
	hash.Write([]byte{0})
	hash.Write([]byte(r.URL.Path))
	hash.Write([]byte{0})
	hash.Write(raw)
	var out [sha256.Size]byte
	copy(out[:], hash.Sum(nil))
	return out
}

func (s *demoServer) policyReplayForRequest(r *http.Request, tenantID string, value any) (tenantPolicySnapshot, policyVersionEvent, bool, error) {
	// Every caller is a state-changing (non-preview) policy operation, so the
	// Idempotency-Key requirement is enforced here — the first step after body
	// validation — instead of only surfacing later during the commit.
	key := strings.TrimSpace(r.Header.Get("Idempotency-Key"))
	if key == "" {
		return tenantPolicySnapshot{}, policyVersionEvent{}, false, errPolicyIdempotencyKeyRequired
	}
	return s.rt.policyStore.Replay(r.Context(), tenantID, key, policyRequestHash(r, value))
}

func writePolicyReplayHeaders(w http.ResponseWriter, snapshot tenantPolicySnapshot, event policyVersionEvent) {
	w.Header().Set("Idempotency-Replayed", "true")
	w.Header().Set("X-Correlation-ID", event.CorrelationID)
	w.Header().Set("ETag", fmt.Sprintf(`"%d"`, snapshot.Revision))
}

// policyDecodeError turns a request-body decode failure into an actionable
// validation error, surfacing the specific reason (unknown field, malformed
// JSON, empty body) instead of a generic "invalid JSON" that gave integrators
// nothing to fix.
func policyDecodeError(err error) error {
	if errors.Is(err, io.EOF) {
		return fmt.Errorf("%w: request body is empty; send a JSON object", errInvalidPolicyMutation)
	}
	reason := strings.TrimPrefix(err.Error(), "json: ")
	return fmt.Errorf("%w: request body could not be parsed: %s", errInvalidPolicyMutation, reason)
}

func policyMutationForRequest(r *http.Request, expected int64, action, source, target, summary string, details map[string]any, value any) (policyMutation, error) {
	principal, err := policyPrincipal(r)
	if err != nil {
		return policyMutation{}, err
	}
	key := strings.TrimSpace(r.Header.Get("Idempotency-Key"))
	if key == "" {
		return policyMutation{}, errPolicyIdempotencyKeyRequired
	}
	// Carry a human-readable actor email for display in the revision history. This
	// is metadata only — the tamper-evident chain still binds the actor HMAC, not
	// this field.
	if email := policyActorEmail(principal); email != "" {
		if details == nil {
			details = map[string]any{}
		}
		details["actor_email"] = email
	}
	return policyMutation{
		ExpectedRevision: expected,
		IdempotencyKey:   key,
		RequestHash:      policyRequestHash(r, value),
		Action:           action,
		SourceScreen:     source,
		Target:           target,
		ActorHMAC:        principal.ActorHMAC(),
		Summary:          summary,
		Details:          details,
		CorrelationID:    policyCorrelationID(r),
	}, nil
}

func writePolicyError(w http.ResponseWriter, r *http.Request, err error, languages ...string) {
	correlationID := policyCorrelationID(r)
	w.Header().Set("X-Correlation-ID", correlationID)
	status := http.StatusInternalServerError
	code := "policy_internal_error"
	message := "The policy operation failed. Retry or contact support with the correlation ID."
	unexpected := true
	response := map[string]any{"error": message, "code": code, "correlation_id": correlationID}
	var conflict *policyRevisionConflictError
	switch {
	case errors.As(err, &conflict):
		unexpected = false
		status, code = http.StatusConflict, "policy_version_conflict"
		message = "The policy changed in another session. Reload and review the latest impact before retrying."
		response["expected_revision"] = conflict.Expected
		response["current_revision"] = conflict.Current
	case errors.Is(err, errPolicyIdempotencyKeyRequired):
		unexpected = false
		status, code = http.StatusPreconditionRequired, "policy_idempotency_key_required"
		message = "Send an Idempotency-Key header. Use a unique value per change; reuse the same key only to safely retry the identical request."
	case errors.Is(err, errPolicyRevisionRequired):
		unexpected = false
		status, code = http.StatusPreconditionRequired, "policy_precondition_required"
		message = "A current expected_revision and a matching preview_hash are required. Run a preview, then confirm with its hash."
	case errors.Is(err, errPolicyIdempotencyConflict):
		unexpected = false
		status, code = http.StatusConflict, "idempotency_key_conflict"
		message = "This Idempotency-Key was already used for a different request."
	case errors.Is(err, errPolicyVersionNotFound):
		unexpected = false
		status, code = http.StatusNotFound, "policy_version_not_found"
		message = "The requested policy version was not found."
	case errors.Is(err, errInvalidPolicyMutation), errors.Is(err, applicationpolicy.ErrInvalidPolicy):
		unexpected = false
		status, code = http.StatusUnprocessableEntity, "policy_validation_failed"
		message = err.Error()
	case errors.Is(err, context.DeadlineExceeded), errors.Is(err, context.Canceled):
		unexpected = false
		status, code = http.StatusServiceUnavailable, "policy_publication_interrupted"
		message = "Policy publication was interrupted before its outcome was known. Reload before retrying."
	case errors.Is(err, errPolicyCommitUnknown):
		unexpected = false
		status, code = http.StatusServiceUnavailable, "policy_publication_outcome_unknown"
		message = "The commit outcome is unknown. Retry the identical request with the same Idempotency-Key to resolve it safely."
	case errors.Is(err, errPolicyAIAuthoringUnavailable):
		unexpected = false
		status, code = http.StatusServiceUnavailable, "policy_ai_authoring_unavailable"
		message = "AI-assisted authoring is temporarily unavailable. Manual policy authoring remains available."
		response["manual_authoring_available"] = true
	}
	if unexpected {
		slog.Error("policy request failed", "correlation_id", correlationID, "error_type", fmt.Sprintf("%T", err))
	}
	if len(languages) > 0 {
		message = localizedPolicyAIError(languages[0], code, message)
	}
	response["error"] = message
	response["code"] = code
	writeJSON(w, status, response)
}

func (s *demoServer) policyTools(ctx context.Context, tenantID string) ([]MonitoredTool, error) {
	if s.rt == nil || s.rt.toolsStore == nil {
		return nil, errors.New("application inventory is unavailable")
	}
	return s.rt.toolsStore.List(ctx, tenantID)
}

func applicationServices(document tenantPolicyDocument, tools []MonitoredTool) ([]applicationpolicy.Service, error) {
	known := make(map[string]struct{}, len(tools))
	services := make([]applicationpolicy.Service, 0, len(tools))
	for _, tool := range tools {
		known[tool.ID] = struct{}{}
		intent := document.ApplicationIntents[tool.ID]
		if intent == "" {
			intent = applicationpolicy.IntentInherit
		}
		services = append(services, applicationpolicy.Service{
			ID: tool.ID, Domain: tool.Domain,
			Aliases:      append([]string(nil), builtinApplicationAliases[tool.ID]...),
			Dependencies: append([]applicationpolicy.Dependency(nil), builtinApplicationDependencies[tool.ID]...),
			Intent:       intent,
		})
	}
	for id := range document.ApplicationIntents {
		if _, ok := known[id]; !ok {
			return nil, fmt.Errorf("%w: application %q no longer exists; clear its policy intent before publishing", errInvalidPolicyMutation, id)
		}
	}
	for _, rule := range document.Rules {
		for _, reference := range []struct {
			name   string
			values []string
		}{
			{name: "condition", values: rule.Conditions.Applications},
			{name: "exception", values: rule.Exceptions.Applications},
		} {
			for _, id := range reference.values {
				if _, ok := known[id]; !ok {
					return nil, fmt.Errorf("%w: rule %q %s references application %q that no longer exists", errInvalidPolicyMutation, rule.ID, reference.name, id)
				}
			}
		}
	}
	return services, nil
}

func applicationSnapshot(snapshot tenantPolicySnapshot, tools []MonitoredTool) (applicationpolicy.Snapshot, error) {
	services, err := applicationServices(snapshot.Document, tools)
	if err != nil {
		return applicationpolicy.Snapshot{}, err
	}
	return applicationpolicy.Validate(applicationpolicy.Snapshot{
		Version: snapshot.Version, Mode: snapshot.Document.ApplicationMode, Services: services,
	})
}

func applicationActions(mode applicationpolicy.Mode, intent applicationpolicy.Intent) []string {
	switch mode {
	case applicationpolicy.ModeAllowlist:
		if intent == applicationpolicy.IntentAllow {
			return []string{"remove_from_allowlist"}
		}
		return []string{"add_to_allowlist"}
	case applicationpolicy.ModeDenylist:
		if intent == applicationpolicy.IntentBlock {
			return []string{"remove_from_denylist"}
		}
		return []string{"add_to_denylist"}
	default:
		switch intent {
		case applicationpolicy.IntentAllow:
			return []string{"prepare_block", "clear_prepared_change"}
		case applicationpolicy.IntentBlock:
			return []string{"prepare_allow", "clear_prepared_change"}
		default:
			return []string{"prepare_allow", "prepare_block"}
		}
	}
}

type ruleTelemetryValue struct {
	Count int
	Last  *time.Time
}

type ruleTelemetrySnapshot struct {
	Available bool
	Values    map[string]ruleTelemetryValue
	Notice    string
}

const (
	ruleTelemetryWindow = 30 * 24 * time.Hour
	ruleTelemetryDays   = 30
	ruleTelemetryScope  = "durable_last_30_days"
	ruleTelemetrySource = "gateway_and_verified_clients"
)

func (s *demoServer) loadRuleTelemetry(ctx context.Context, tenantID string) ruleTelemetrySnapshot {
	unavailable := ruleTelemetrySnapshot{
		Values: map[string]ruleTelemetryValue{},
		Notice: "Durable structured rule evidence is unavailable; no match count or last-match time can be established.",
	}
	if s.rt == nil || s.rt.demoDB == nil || s.rt.demoDB.db == nil {
		return unavailable
	}
	queryCtx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	windowStart := time.Now().UTC().Add(-ruleTelemetryWindow)
	rows, err := s.rt.demoDB.db.QueryContext(queryCtx, `WITH unique_evidence AS (
		  SELECT source, request_id, rule_id, max(observed_at) AS observed_at
		  FROM demo.durable_policy_rule_evidence
		  WHERE tenant_id = $1 AND observed_at >= $2 AND rule_id <> ''
		  GROUP BY source, request_id, rule_id
		)
		SELECT rule_id, count(*), max(observed_at)
		FROM unique_evidence
		GROUP BY rule_id`, tenantID, windowStart)
	if err != nil {
		s.logRuleTelemetryUnavailable(tenantID, err)
		return unavailable
	}
	defer rows.Close()
	values := map[string]ruleTelemetryValue{}
	for rows.Next() {
		var id string
		var value ruleTelemetryValue
		var last time.Time
		if err := rows.Scan(&id, &value.Count, &last); err != nil {
			s.logRuleTelemetryUnavailable(tenantID, err)
			return unavailable
		}
		last = last.UTC()
		value.Last = &last
		values[id] = value
	}
	if err := rows.Err(); err != nil {
		s.logRuleTelemetryUnavailable(tenantID, err)
		return unavailable
	}
	return ruleTelemetrySnapshot{
		Available: true,
		Values:    values,
		Notice:    "Counts cover unique durable structured outcomes recorded in the last 30 days across gateway requests and verified enrolled clients; detector-only flags are excluded.",
	}
}

func (s *demoServer) logRuleTelemetryUnavailable(tenantID string, err error) {
	if s.rt != nil && s.rt.logger != nil {
		s.rt.logger.Warn("policy rule telemetry unavailable", "tenant", tenantID, "err", err)
	}
}

func ruleTelemetryDTO(snapshot ruleTelemetrySnapshot, value ruleTelemetryValue) policyRuleTelemetryDTO {
	dto := policyRuleTelemetryDTO{
		Available: false, MatchCount: nil, LastMatchAt: nil, EvidenceAvailable: false,
		Scope: ruleTelemetryScope, Source: ruleTelemetrySource, WindowDays: ruleTelemetryDays, Notice: snapshot.Notice,
	}
	if !snapshot.Available {
		return dto
	}
	count := value.Count
	dto.Available = true
	dto.MatchCount = &count
	dto.LastMatchAt = value.Last
	dto.EvidenceAvailable = count > 0
	return dto
}

func managedRuleDefaultAction(severity rules.Severity, failClosed bool) ruleAction {
	// Preserve the detector's established blocking posture when existing
	// tenants first acquire explicit lifecycle controls. High and critical
	// signatures therefore start at Block; lower-confidence signatures start
	// at Monitor and can be promoted after review.
	if failClosed || severity >= rules.SevHigh {
		return ruleActionBlock
	}
	return ruleActionMonitor
}

func effectiveRuleAction(configured, override ruleAction, locked bool) (ruleAction, bool) {
	if override != "" && !locked {
		return override, override != configured
	}
	return configured, false
}

func (s *demoServer) buildPolicyRules(ctx context.Context, snapshot tenantPolicySnapshot) []policyRuleDTO {
	telemetry := s.loadRuleTelemetry(ctx, snapshot.TenantID)
	ruleSet := builtin.MustLoad()
	out := make([]policyRuleDTO, 0, len(ruleSet.Rules)+len(ruleSet.Combos)+len(snapshot.Document.Rules))
	appendManaged := func(id string, category rules.Category, severity rules.Severity, failClosed bool, kind string) {
		meta := buildManagedRuleDTO(id, category, severity, failClosed, kind, ruleSet.Version)
		configured := managedRuleDefaultAction(severity, failClosed)
		status := ruleStatusActive
		revision := int64(1)
		updatedAt := snapshot.UpdatedAt
		// Every managed rule is tenant-configurable (Monitor or Block) and
		// disableable — including former fail-closed detectors. The pack's
		// fail-closed flag now only seeds the default action, it is not a lock.
		supportedActions := []string{"monitor", "block"}
		priority := rules.DefaultPriority(severity)
		if control, ok := snapshot.Document.ManagedRules[id]; ok {
			configured, status, revision, updatedAt = control.ConfiguredAction, control.Status, control.Version, control.UpdatedAt
			if control.Priority > 0 {
				priority = control.Priority
			}
		}
		effective, applied := effectiveRuleAction(configured, snapshot.Document.RuleActionOverride, false)
		value := telemetry.Values[id]
		out = append(out, policyRuleDTO{
			ID: id, Version: ruleSet.Version, Revision: revision, Name: meta.Name, Description: meta.Detection,
			Source: "managed", Status: status, ConfiguredAction: configured, EffectiveAction: effective,
			OverrideApplied: applied, OverrideLocked: false, Priority: priority, Severity: managedRuleSeverityName(severity),
			Conditions: ruleConditions{}, Exceptions: ruleConditions{}, Purpose: meta.Purpose,
			Detection: meta.Detection, Signals: managedRuleSignalsFor(id), Scope: meta.Scope, Limitations: nonNilStrings(meta.Limitations),
			SupportedActions: supportedActions, UpdatedAt: updatedAt,
			Telemetry: ruleTelemetryDTO(telemetry, value),
		})
	}
	for _, rule := range ruleSet.Rules {
		appendManaged(rule.ID, rule.Category, rule.Severity, rule.FailClosed, "signature")
	}
	for _, combo := range ruleSet.Combos {
		appendManaged(combo.ID, combo.Category, combo.Severity, combo.FailClosed, "multi-signal")
	}
	for _, rule := range snapshot.Document.Rules {
		effective, applied := effectiveRuleAction(rule.ConfiguredAction, snapshot.Document.RuleActionOverride, false)
		value := telemetry.Values[rule.ID]
		priority := ruleDefaultPriority(rule.Severity)
		if rule.Priority > 0 {
			priority = rule.Priority
		}
		out = append(out, policyRuleDTO{
			ID: rule.ID, Version: fmt.Sprintf("%d", rule.Version), Revision: rule.Version,
			Name: rule.Name, Description: rule.Description, Source: string(rule.Source), Status: rule.Status,
			ConfiguredAction: rule.ConfiguredAction, EffectiveAction: effective, OverrideApplied: applied,
			Priority: priority, Severity: rule.Severity, Conditions: rule.Conditions, Exceptions: rule.Exceptions, Owner: rule.Owner,
			ApprovalRequired: rule.ApprovalRequired, Validation: rule.Validation, AI: rule.AI,
			SupportedActions: []string{"monitor", "block"}, CreatedAt: rule.CreatedAt, UpdatedAt: rule.UpdatedAt,
			Telemetry: ruleTelemetryDTO(telemetry, value),
		})
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Source == out[j].Source {
			return strings.ToLower(out[i].Name) < strings.ToLower(out[j].Name)
		}
		return out[i].Source < out[j].Source
	})
	return out
}

func (s *demoServer) buildPolicyAdminDTO(ctx context.Context, snapshot tenantPolicySnapshot, canManage bool) (tenantPolicyAdminDTO, error) {
	tools, err := s.policyTools(ctx, snapshot.TenantID)
	if err != nil {
		return tenantPolicyAdminDTO{}, err
	}
	appSnapshot, err := applicationSnapshot(snapshot, tools)
	if err != nil {
		return tenantPolicyAdminDTO{}, err
	}
	counts, err := applicationpolicy.Count(appSnapshot)
	if err != nil {
		return tenantPolicyAdminDTO{}, err
	}
	apps := make([]applicationPolicyItemDTO, 0, len(tools))
	for _, tool := range tools {
		decision, err := applicationpolicy.Evaluate(appSnapshot, tool.Domain)
		if err != nil {
			return tenantPolicyAdminDTO{}, err
		}
		intent := snapshot.Document.ApplicationIntents[tool.ID]
		if intent == "" {
			intent = applicationpolicy.IntentInherit
		}
		apps = append(apps, applicationPolicyItemDTO{
			MonitoredTool: tool, Intent: intent, EffectiveState: decision.Disposition,
			ReasonCode: decision.ReasonCode, AvailableActions: applicationActions(snapshot.Document.ApplicationMode, intent),
			Aliases: append([]string(nil), builtinApplicationAliases[tool.ID]...),
		})
	}
	return tenantPolicyAdminDTO{
		TenantID: snapshot.TenantID, Revision: snapshot.Revision, Version: snapshot.Version,
		ApplicationMode: snapshot.Document.ApplicationMode, ApplicationCounts: counts,
		Applications: apps, RuleActionOverride: snapshot.Document.RuleActionOverride,
		AIInstructionRetention: snapshot.Document.AIInstructionRetention,
		Rules:                  s.buildPolicyRules(ctx, snapshot), CanManage: canManage, UpdatedAt: snapshot.UpdatedAt,
	}, nil
}

func previewHash(document tenantPolicyDocument, tools []MonitoredTool) (string, string, error) {
	services, err := applicationServices(document, tools)
	if err != nil {
		return "", "", err
	}
	normalized, err := applicationpolicy.Validate(applicationpolicy.Snapshot{Version: "preview", Mode: document.ApplicationMode, Services: services})
	if err != nil {
		return "", "", err
	}
	catalogRaw, err := json.Marshal(normalized.Services)
	if err != nil {
		return "", "", err
	}
	catalogSum := sha256.Sum256(catalogRaw)
	catalogHash := hex.EncodeToString(catalogSum[:])
	raw, err := json.Marshal(struct {
		Document     tenantPolicyDocument        `json:"document"`
		Applications []applicationpolicy.Service `json:"applications"`
	}{Document: document, Applications: normalized.Services})
	if err != nil {
		return "", "", err
	}
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:]), catalogHash, nil
}

// policyOperationPreviewHash binds a confirmation to the exact immutable
// policy head, operation payload, and application catalog used for impact
// analysis. Any concurrent policy or catalog change invalidates the token.
func policyOperationPreviewHash(snapshot tenantPolicySnapshot, operation string, payload any, tools []MonitoredTool) (string, error) {
	services, err := applicationServices(snapshot.Document, tools)
	if err != nil {
		return "", err
	}
	normalized, err := applicationpolicy.Validate(applicationpolicy.Snapshot{
		Version:  snapshot.Version,
		Mode:     snapshot.Document.ApplicationMode,
		Services: services,
	})
	if err != nil {
		return "", err
	}
	raw, err := json.Marshal(struct {
		TenantID     string                      `json:"tenant_id"`
		Revision     int64                       `json:"revision"`
		Version      string                      `json:"version"`
		Document     tenantPolicyDocument        `json:"document"`
		Operation    string                      `json:"operation"`
		Payload      any                         `json:"payload"`
		Applications []applicationpolicy.Service `json:"applications"`
	}{
		TenantID: snapshot.TenantID, Revision: snapshot.Revision, Version: snapshot.Version,
		Document: snapshot.Document, Operation: operation, Payload: payload,
		Applications: normalized.Services,
	})
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:]), nil
}

func applicationIntent(document tenantPolicyDocument, id string) applicationpolicy.Intent {
	intent := document.ApplicationIntents[id]
	if intent == "" {
		return applicationpolicy.IntentInherit
	}
	return intent
}

func applicationEffectiveChanges(before, after tenantPolicyDocument, tools []MonitoredTool) ([]applicationEffectiveChangeDTO, error) {
	beforeServices, err := applicationServices(before, tools)
	if err != nil {
		return nil, err
	}
	afterServices, err := applicationServices(after, tools)
	if err != nil {
		return nil, err
	}
	beforeSnapshot, err := applicationpolicy.Validate(applicationpolicy.Snapshot{Version: "before", Mode: before.ApplicationMode, Services: beforeServices})
	if err != nil {
		return nil, err
	}
	afterSnapshot, err := applicationpolicy.Validate(applicationpolicy.Snapshot{Version: "after", Mode: after.ApplicationMode, Services: afterServices})
	if err != nil {
		return nil, err
	}
	changes := make([]applicationEffectiveChangeDTO, 0, len(tools))
	for _, tool := range tools {
		beforeDecision, err := applicationpolicy.Evaluate(beforeSnapshot, tool.Domain)
		if err != nil {
			return nil, err
		}
		afterDecision, err := applicationpolicy.Evaluate(afterSnapshot, tool.Domain)
		if err != nil {
			return nil, err
		}
		beforeIntent, afterIntent := applicationIntent(before, tool.ID), applicationIntent(after, tool.ID)
		if beforeIntent == afterIntent && beforeDecision.Disposition == afterDecision.Disposition && beforeDecision.ReasonCode == afterDecision.ReasonCode {
			continue
		}
		changes = append(changes, applicationEffectiveChangeDTO{
			ApplicationID: tool.ID, Name: tool.Name, BeforeIntent: beforeIntent, AfterIntent: afterIntent,
			BeforeState: beforeDecision.Disposition, AfterState: afterDecision.Disposition,
			BeforeReason: beforeDecision.ReasonCode, AfterReason: afterDecision.ReasonCode,
		})
	}
	return changes, nil
}

func normalizeApplicationChanges(document *tenantPolicyDocument, changes []applicationPolicyChange, known map[string]MonitoredTool) ([]string, error) {
	if len(changes) == 0 || len(changes) > 1000 {
		return nil, fmt.Errorf("%w: changes must contain 1 to 1000 applications", errInvalidPolicyMutation)
	}
	seen := make(map[string]struct{}, len(changes))
	summaries := make([]string, 0, len(changes))
	for _, change := range changes {
		id := strings.TrimSpace(change.ApplicationID)
		tool, ok := known[id]
		if !ok {
			return nil, fmt.Errorf("%w: unknown application %q", errInvalidPolicyMutation, id)
		}
		if _, duplicate := seen[id]; duplicate {
			return nil, fmt.Errorf("%w: duplicate application change %q", errInvalidPolicyMutation, id)
		}
		seen[id] = struct{}{}
		if !applicationpolicy.ValidIntent(change.Intent) {
			return nil, fmt.Errorf("%w: unsupported intent %q", errInvalidPolicyMutation, change.Intent)
		}
		if document.ApplicationMode == applicationpolicy.ModeAllowlist && change.Intent == applicationpolicy.IntentBlock {
			return nil, fmt.Errorf("%w: Allowlist mode accepts allow or inherit intents; prepare Block only in Monitor-only", errInvalidPolicyMutation)
		}
		if document.ApplicationMode == applicationpolicy.ModeDenylist && change.Intent == applicationpolicy.IntentAllow {
			return nil, fmt.Errorf("%w: Denylist mode accepts block or inherit intents; prepare Allow only in Monitor-only", errInvalidPolicyMutation)
		}
		before := document.ApplicationIntents[id]
		if before == "" {
			before = applicationpolicy.IntentInherit
		}
		if before == change.Intent {
			continue
		}
		if change.Intent == applicationpolicy.IntentInherit {
			delete(document.ApplicationIntents, id)
		} else {
			document.ApplicationIntents[id] = change.Intent
		}
		summaries = append(summaries, fmt.Sprintf("%s: %s to %s", tool.Name, before, change.Intent))
	}
	return summaries, nil
}

func (s *demoServer) previewApplicationMutation(ctx context.Context, snapshot tenantPolicySnapshot, request applicationPolicyMutationRequest) (tenantPolicyDocument, policyPreviewDTO, error) {
	if int64(request.ExpectedRevision) != snapshot.Revision {
		return tenantPolicyDocument{}, policyPreviewDTO{}, &policyRevisionConflictError{Expected: int64(request.ExpectedRevision), Current: snapshot.Revision}
	}
	tools, err := s.policyTools(ctx, snapshot.TenantID)
	if err != nil {
		return tenantPolicyDocument{}, policyPreviewDTO{}, err
	}
	known := make(map[string]MonitoredTool, len(tools))
	for _, tool := range tools {
		known[tool.ID] = tool
	}
	beforeSnapshot, err := applicationSnapshot(snapshot, tools)
	if err != nil {
		return tenantPolicyDocument{}, policyPreviewDTO{}, err
	}
	before, err := applicationpolicy.Count(beforeSnapshot)
	if err != nil {
		return tenantPolicyDocument{}, policyPreviewDTO{}, err
	}
	candidate, err := cloneTenantPolicyDocument(snapshot.Document)
	if err != nil {
		return tenantPolicyDocument{}, policyPreviewDTO{}, err
	}
	changes := []string{}
	if request.Mode != "" {
		if !applicationpolicy.ValidMode(request.Mode) {
			return tenantPolicyDocument{}, policyPreviewDTO{}, fmt.Errorf("%w: unsupported application mode", errInvalidPolicyMutation)
		}
		if request.Mode != candidate.ApplicationMode {
			changes = append(changes, fmt.Sprintf("Application mode: %s to %s", candidate.ApplicationMode, request.Mode))
			candidate.ApplicationMode = request.Mode
			incompatible := make([]string, 0)
			for id, intent := range candidate.ApplicationIntents {
				if request.Mode == applicationpolicy.ModeAllowlist && intent == applicationpolicy.IntentBlock ||
					request.Mode == applicationpolicy.ModeDenylist && intent == applicationpolicy.IntentAllow {
					incompatible = append(incompatible, id)
				}
			}
			sort.Strings(incompatible)
			for _, id := range incompatible {
				intent := candidate.ApplicationIntents[id]
				delete(candidate.ApplicationIntents, id)
				name := id
				if tool, exists := known[id]; exists {
					name = tool.Name
				}
				changes = append(changes, fmt.Sprintf("%s: cleared prepared %s intent because it is not used by %s mode", name, intent, request.Mode))
			}
		}
	}
	if len(request.Changes) > 0 {
		changeSummary, err := normalizeApplicationChanges(&candidate, request.Changes, known)
		if err != nil {
			return tenantPolicyDocument{}, policyPreviewDTO{}, err
		}
		changes = append(changes, changeSummary...)
	}
	if len(changes) == 0 {
		return tenantPolicyDocument{}, policyPreviewDTO{}, fmt.Errorf("%w: no policy change was requested", errInvalidPolicyMutation)
	}
	candidate, err = validateTenantPolicyDocument(candidate)
	if err != nil {
		return tenantPolicyDocument{}, policyPreviewDTO{}, err
	}
	afterServices, err := applicationServices(candidate, tools)
	if err != nil {
		return tenantPolicyDocument{}, policyPreviewDTO{}, err
	}
	after, err := applicationpolicy.Count(applicationpolicy.Snapshot{Version: "preview", Mode: candidate.ApplicationMode, Services: afterServices})
	if err != nil {
		return tenantPolicyDocument{}, policyPreviewDTO{}, err
	}
	hash, catalogHash, err := previewHash(candidate, tools)
	if err != nil {
		return tenantPolicyDocument{}, policyPreviewDTO{}, err
	}
	structuredChanges, err := applicationEffectiveChanges(snapshot.Document, candidate, tools)
	if err != nil {
		return tenantPolicyDocument{}, policyPreviewDTO{}, err
	}
	summary := fmt.Sprintf("Publishing this change will leave %d allowed, %d blocked, and %d monitored supported applications.", after.Allowed, after.Blocked, after.Monitored)
	return candidate, policyPreviewDTO{
		ExpectedRevision: snapshot.Revision, CurrentVersion: snapshot.Version, PreviewHash: hash, CatalogHash: catalogHash,
		Before: before, After: after, Summary: summary, Changes: changes, Exceptions: []string{}, StructuredChanges: structuredChanges,
	}, nil
}

func (s *demoServer) handleAdminPolicyManagement(w http.ResponseWriter, r *http.Request) {
	if s.rt == nil || s.rt.policyStore == nil {
		writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "policy service unavailable"})
		return
	}
	tenantID, err := policyTenantFromRequest(r)
	if err != nil {
		writePolicyError(w, r, err)
		return
	}
	if policyRequestPublishes(r.Method, r.URL.Path) {
		captured := &policyStatusWriter{ResponseWriter: w}
		w = captured
		defer func() {
			if captured.status >= http.StatusBadRequest {
				s.rt.operationalMetrics().recordPolicyPublicationFailure(tenantID, captured.status)
			}
		}()
	}
	if !controlplane.AuthorizeTenant(r.Context(), tenantID) {
		writeJSON(w, http.StatusForbidden, map[string]string{"error": "tenant forbidden"})
		return
	}
	if r.Method != http.MethodGet && !canManagePolicy(r) {
		writeJSON(w, http.StatusForbidden, map[string]string{"error": "policy administrator role required", "code": "policy_role_required"})
		return
	}
	path := strings.TrimPrefix(r.URL.Path, "/api/admin/policy")
	path = strings.Trim(path, "/")
	switch {
	case path == "" && r.Method == http.MethodGet:
		s.handleGetTenantPolicy(w, r, tenantID)
	case path == "preview" && r.Method == http.MethodPost:
		s.handlePreviewTenantPolicy(w, r, tenantID)
	case path == "application-mode" && r.Method == http.MethodPut:
		s.handlePublishApplicationPolicy(w, r, tenantID, true)
	case path == "applications" && r.Method == http.MethodPut:
		s.handlePublishApplicationPolicy(w, r, tenantID, false)
	case path == "history" && r.Method == http.MethodGet:
		s.handlePolicyHistory(w, r, tenantID)
	case path == "version" && r.Method == http.MethodGet:
		s.handlePolicyVersion(w, r, tenantID)
	case path == "rollback/preview" && r.Method == http.MethodPost:
		s.handlePolicyRollbackPreview(w, r, tenantID)
	case path == "rollback" && r.Method == http.MethodPost:
		s.handlePolicyRollback(w, r, tenantID)
	case path == "override/preview" && r.Method == http.MethodPost:
		s.handleRuleOverridePreview(w, r, tenantID)
	case path == "override" && (r.Method == http.MethodPut || r.Method == http.MethodDelete):
		s.handleRuleOverride(w, r, tenantID)
	case path == "ai-instruction-retention/preview" && r.Method == http.MethodPost:
		s.handleAIInstructionRetentionPreview(w, r, tenantID)
	case path == "ai-instruction-retention" && r.Method == http.MethodPut:
		s.handleAIInstructionRetention(w, r, tenantID)
	case path == "role-scope/preview" && r.Method == http.MethodPost:
		s.handleRoleScopePreview(w, r, tenantID)
	case path == "role-scope" && r.Method == http.MethodPut:
		s.handleRoleScopeCommit(w, r, tenantID)
	case path == "rules" && r.Method == http.MethodGet:
		s.handlePolicyRuleList(w, r, tenantID)
	case path == "evidence" && r.Method == http.MethodGet:
		s.handlePolicyRuleEvidence(w, r, tenantID)
	case path == "rules/preview" && r.Method == http.MethodPost:
		s.handlePolicyRuleWritePreview(w, r, tenantID)
	case path == "rules/bulk-preview" && r.Method == http.MethodPost:
		s.handlePolicyRuleBulkPreview(w, r, tenantID)
	case path == "rules/bulk" && r.Method == http.MethodPost:
		s.handlePolicyRuleBulk(w, r, tenantID)
	case path == "rules" && r.Method == http.MethodPost:
		s.handlePolicyRuleCreate(w, r, tenantID)
	case path == "rule-priority" && r.Method == http.MethodPost:
		s.handleAdminRulePriority(w, r, tenantID)
	case strings.HasPrefix(path, "rules/"):
		s.handlePolicyRulePath(w, r, tenantID, strings.TrimPrefix(path, "rules/"))
	case path == "test" && r.Method == http.MethodPost:
		s.handlePolicyRuleTest(w, r, tenantID)
	case path == "ai-propose" && r.Method == http.MethodPost:
		s.handlePolicyAIProposal(w, r, tenantID)
	default:
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "method not allowed"})
	}
}

func (s *demoServer) handleGetTenantPolicy(w http.ResponseWriter, r *http.Request, tenantID string) {
	snapshot, err := s.rt.policyStore.Snapshot(r.Context(), tenantID)
	if err != nil {
		writePolicyError(w, r, err)
		return
	}
	dto, err := s.buildPolicyAdminDTO(r.Context(), snapshot, canManagePolicy(r))
	if err != nil {
		writePolicyError(w, r, err)
		return
	}
	w.Header().Set("ETag", fmt.Sprintf(`"%d"`, snapshot.Revision))
	writeJSON(w, http.StatusOK, dto)
}

func (s *demoServer) handlePreviewTenantPolicy(w http.ResponseWriter, r *http.Request, tenantID string) {
	var request applicationPolicyMutationRequest
	if err := decodeRequestJSON(r, &request); err != nil {
		writePolicyError(w, r, policyDecodeError(err))
		return
	}
	snapshot, err := s.rt.policyStore.Snapshot(r.Context(), tenantID)
	if err != nil {
		writePolicyError(w, r, err)
		return
	}
	_, preview, err := s.previewApplicationMutation(r.Context(), snapshot, request)
	if err != nil {
		writePolicyError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, preview)
}

func (s *demoServer) handlePublishApplicationPolicy(w http.ResponseWriter, r *http.Request, tenantID string, modeOnly bool) {
	var request applicationPolicyMutationRequest
	if err := decodeRequestJSON(r, &request); err != nil {
		writePolicyError(w, r, policyDecodeError(err))
		return
	}
	if (modeOnly && (request.Mode == "" || len(request.Changes) != 0)) || (!modeOnly && len(request.Changes) == 0) {
		writePolicyError(w, r, fmt.Errorf("%w: request does not match this operation", errInvalidPolicyMutation))
		return
	}
	if replayed, event, ok, err := s.policyReplayForRequest(r, tenantID, request); err != nil {
		writePolicyError(w, r, err)
		return
	} else if ok {
		dto, buildErr := s.buildPolicyAdminDTO(r.Context(), replayed, true)
		if buildErr != nil {
			writePolicyError(w, r, buildErr)
			return
		}
		writePolicyReplayHeaders(w, replayed, event)
		writeJSON(w, http.StatusOK, dto)
		return
	}
	snapshot, err := s.rt.policyStore.Snapshot(r.Context(), tenantID)
	if err != nil {
		writePolicyError(w, r, err)
		return
	}
	candidate, preview, err := s.previewApplicationMutation(r.Context(), snapshot, request)
	if err != nil {
		writePolicyError(w, r, err)
		return
	}
	if request.PreviewHash == "" || request.PreviewHash != preview.PreviewHash {
		writePolicyError(w, r, errPolicyRevisionRequired)
		return
	}
	action := "policy.application_change"
	target := "applications"
	if modeOnly {
		action, target = "policy.application_mode", "application_mode"
	}
	summary := strings.TrimSpace(request.Summary)
	if summary == "" {
		summary = preview.Summary
	}
	mutation, err := policyMutationForRequest(r, snapshot.Revision, action, "applications", target, summary,
		map[string]any{
			"preview_hash": preview.PreviewHash, "changes": preview.Changes,
			"structured_changes": preview.StructuredChanges, "before": preview.Before, "after": preview.After,
			"before_mode": snapshot.Document.ApplicationMode, "after_mode": candidate.ApplicationMode,
		}, request)
	if err != nil {
		writePolicyError(w, r, err)
		return
	}
	next, event, err := s.rt.policyStore.Mutate(r.Context(), tenantID, mutation, func(document *tenantPolicyDocument) error {
		*document = candidate
		return nil
	})
	if err != nil {
		writePolicyError(w, r, err)
		return
	}
	dto, err := s.buildPolicyAdminDTO(r.Context(), next, true)
	if err != nil {
		writePolicyError(w, r, err)
		return
	}
	w.Header().Set("X-Correlation-ID", event.CorrelationID)
	w.Header().Set("ETag", fmt.Sprintf(`"%d"`, next.Revision))
	writeJSON(w, http.StatusOK, dto)
}

func (s *demoServer) handlePolicyHistory(w http.ResponseWriter, r *http.Request, tenantID string) {
	limit, _ := strconv.Atoi(r.URL.Query().Get("limit"))
	target := strings.TrimSpace(r.URL.Query().Get("target"))
	events, err := s.rt.policyStore.History(r.Context(), tenantID, limit, target)
	if err != nil {
		writePolicyError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"events": events})
}

func (s *demoServer) handlePolicyVersion(w http.ResponseWriter, r *http.Request, tenantID string) {
	revision, err := strconv.ParseInt(r.URL.Query().Get("revision"), 10, 64)
	if err != nil || revision < 1 {
		writePolicyError(w, r, errPolicyVersionNotFound)
		return
	}
	snapshot, event, err := s.rt.policyStore.Version(r.Context(), tenantID, revision)
	if err != nil {
		writePolicyError(w, r, err)
		return
	}
	dto, err := s.buildPolicyAdminDTO(r.Context(), snapshot, canManagePolicy(r))
	if err != nil {
		writePolicyError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"policy": dto, "event": event})
}

type policyRollbackRequest struct {
	ExpectedRevision int64  `json:"expected_revision"`
	TargetRevision   int64  `json:"target_revision"`
	PreviewHash      string `json:"preview_hash,omitempty"`
	Confirmed        bool   `json:"confirmed,omitempty"`
	Summary          string `json:"summary,omitempty"`
}

func (s *demoServer) preparePolicyRollback(ctx context.Context, tenantID string, request policyRollbackRequest) (tenantPolicySnapshot, tenantPolicySnapshot, policyOperationPreviewDTO, error) {
	if request.TargetRevision < 1 {
		return tenantPolicySnapshot{}, tenantPolicySnapshot{}, policyOperationPreviewDTO{}, fmt.Errorf("%w: target_revision is required", errInvalidPolicyMutation)
	}
	current, err := s.rt.policyStore.Snapshot(ctx, tenantID)
	if err != nil {
		return tenantPolicySnapshot{}, tenantPolicySnapshot{}, policyOperationPreviewDTO{}, err
	}
	if request.ExpectedRevision != current.Revision {
		return tenantPolicySnapshot{}, tenantPolicySnapshot{}, policyOperationPreviewDTO{}, &policyRevisionConflictError{Expected: request.ExpectedRevision, Current: current.Revision}
	}
	if request.TargetRevision == current.Revision {
		return tenantPolicySnapshot{}, tenantPolicySnapshot{}, policyOperationPreviewDTO{}, fmt.Errorf("%w: target revision is already active", errInvalidPolicyMutation)
	}
	target, _, err := s.rt.policyStore.Version(ctx, tenantID, request.TargetRevision)
	if err != nil {
		return tenantPolicySnapshot{}, tenantPolicySnapshot{}, policyOperationPreviewDTO{}, err
	}
	target.Document, err = validateTenantPolicyDocument(target.Document)
	if err != nil {
		return tenantPolicySnapshot{}, tenantPolicySnapshot{}, policyOperationPreviewDTO{}, err
	}
	tools, err := s.policyTools(ctx, tenantID)
	if err != nil {
		return tenantPolicySnapshot{}, tenantPolicySnapshot{}, policyOperationPreviewDTO{}, err
	}
	if _, err := applicationSnapshot(target, tools); err != nil {
		return tenantPolicySnapshot{}, tenantPolicySnapshot{}, policyOperationPreviewDTO{}, fmt.Errorf("%w: historical application inventory is no longer compatible: %v", errInvalidPolicyMutation, err)
	}
	appChanges, err := applicationEffectiveChanges(current.Document, target.Document, tools)
	if err != nil {
		return tenantPolicySnapshot{}, tenantPolicySnapshot{}, policyOperationPreviewDTO{}, err
	}
	payload := struct {
		TargetRevision int64                `json:"target_revision"`
		TargetVersion  string               `json:"target_version"`
		TargetDocument tenantPolicyDocument `json:"target_document"`
	}{TargetRevision: target.Revision, TargetVersion: target.Version, TargetDocument: target.Document}
	hash, err := policyOperationPreviewHash(current, "policy.rollback", payload, tools)
	if err != nil {
		return tenantPolicySnapshot{}, tenantPolicySnapshot{}, policyOperationPreviewDTO{}, err
	}
	summary := fmt.Sprintf("Restore revision %d as a new active version; %d application decisions and the complete rule set will be restored.", target.Revision, len(appChanges))
	return current, target, policyOperationPreviewDTO{
		ExpectedRevision: current.Revision, CurrentVersion: current.Version, Operation: "rollback",
		PreviewHash: hash, Summary: summary, TargetRevision: target.Revision, Exceptions: []string{},
	}, nil
}

func (s *demoServer) handlePolicyRollbackPreview(w http.ResponseWriter, r *http.Request, tenantID string) {
	var request policyRollbackRequest
	if err := decodeRequestJSON(r, &request); err != nil {
		writePolicyError(w, r, policyDecodeError(err))
		return
	}
	_, _, preview, err := s.preparePolicyRollback(r.Context(), tenantID, request)
	if err != nil {
		writePolicyError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, preview)
}

func (s *demoServer) handlePolicyRollback(w http.ResponseWriter, r *http.Request, tenantID string) {
	var request policyRollbackRequest
	if err := decodeRequestJSON(r, &request); err != nil || !request.Confirmed {
		writePolicyError(w, r, fmt.Errorf("%w: confirmed rollback request is required", errInvalidPolicyMutation))
		return
	}
	if replayed, event, ok, err := s.policyReplayForRequest(r, tenantID, request); err != nil {
		writePolicyError(w, r, err)
		return
	} else if ok {
		dto, buildErr := s.buildPolicyAdminDTO(r.Context(), replayed, true)
		if buildErr != nil {
			writePolicyError(w, r, buildErr)
			return
		}
		writePolicyReplayHeaders(w, replayed, event)
		writeJSON(w, http.StatusOK, dto)
		return
	}
	current, target, preview, err := s.preparePolicyRollback(r.Context(), tenantID, request)
	if err != nil {
		writePolicyError(w, r, err)
		return
	}
	if request.PreviewHash == "" || request.PreviewHash != preview.PreviewHash {
		writePolicyError(w, r, errPolicyRevisionRequired)
		return
	}
	summary := strings.TrimSpace(request.Summary)
	if summary == "" {
		summary = preview.Summary
	}
	mutation, err := policyMutationForRequest(r, request.ExpectedRevision, "policy.rollback", "policies", "tenant_policy", summary,
		map[string]any{"restored_revision": request.TargetRevision, "restored_version": target.Version, "preview_hash": preview.PreviewHash, "replaced_version": current.Version}, request)
	if err != nil {
		writePolicyError(w, r, err)
		return
	}
	next, event, err := s.rt.policyStore.Mutate(r.Context(), tenantID, mutation, func(document *tenantPolicyDocument) error {
		*document = target.Document
		return nil
	})
	if err != nil {
		writePolicyError(w, r, err)
		return
	}
	dto, err := s.buildPolicyAdminDTO(r.Context(), next, true)
	if err != nil {
		writePolicyError(w, r, err)
		return
	}
	w.Header().Set("X-Correlation-ID", event.CorrelationID)
	writeJSON(w, http.StatusOK, dto)
}

type ruleOverrideRequest struct {
	ExpectedRevision int64      `json:"expected_revision"`
	Action           ruleAction `json:"action,omitempty"`
	PreviewHash      string     `json:"preview_hash,omitempty"`
	Confirmed        bool       `json:"confirmed,omitempty"`
}

func (s *demoServer) prepareRuleOverride(ctx context.Context, tenantID string, request ruleOverrideRequest) (tenantPolicySnapshot, policyOperationPreviewDTO, error) {
	if request.Action != "" && !validRuleAction(request.Action) {
		return tenantPolicySnapshot{}, policyOperationPreviewDTO{}, fmt.Errorf("%w: action must be monitor, block, or empty to restore configured actions", errInvalidPolicyMutation)
	}
	snapshot, err := s.rt.policyStore.Snapshot(ctx, tenantID)
	if err != nil {
		return tenantPolicySnapshot{}, policyOperationPreviewDTO{}, err
	}
	if request.ExpectedRevision != snapshot.Revision {
		return tenantPolicySnapshot{}, policyOperationPreviewDTO{}, &policyRevisionConflictError{Expected: request.ExpectedRevision, Current: snapshot.Revision}
	}
	if request.Action == snapshot.Document.RuleActionOverride {
		return tenantPolicySnapshot{}, policyOperationPreviewDTO{}, fmt.Errorf("%w: requested override is already active", errInvalidPolicyMutation)
	}
	ruleList := s.buildPolicyRules(ctx, snapshot)
	affected := 0
	for _, rule := range ruleList {
		if rule.Status != ruleStatusActive {
			continue
		}
		configuredEffective, _ := effectiveRuleAction(rule.ConfiguredAction, snapshot.Document.RuleActionOverride, false)
		candidateEffective, _ := effectiveRuleAction(rule.ConfiguredAction, request.Action, false)
		if configuredEffective != candidateEffective {
			affected++
		}
	}
	tools, err := s.policyTools(ctx, tenantID)
	if err != nil {
		return tenantPolicySnapshot{}, policyOperationPreviewDTO{}, err
	}
	hash, err := policyOperationPreviewHash(snapshot, "policy.rule_override", struct {
		Action ruleAction `json:"action"`
	}{Action: request.Action}, tools)
	if err != nil {
		return tenantPolicySnapshot{}, policyOperationPreviewDTO{}, err
	}
	label := string(request.Action)
	if label == "" {
		label = "configured actions"
	}
	summary := fmt.Sprintf("Set the tenant rule action override to %s; %d active rules change.", label, affected)
	return snapshot, policyOperationPreviewDTO{
		ExpectedRevision: snapshot.Revision, CurrentVersion: snapshot.Version, Operation: "rule_override",
		PreviewHash: hash, Summary: summary, AffectedRules: affected, Exceptions: []string{},
	}, nil
}

func (s *demoServer) handleRuleOverridePreview(w http.ResponseWriter, r *http.Request, tenantID string) {
	var request ruleOverrideRequest
	if err := decodeRequestJSON(r, &request); err != nil {
		writePolicyError(w, r, policyDecodeError(err))
		return
	}
	_, preview, err := s.prepareRuleOverride(r.Context(), tenantID, request)
	if err != nil {
		writePolicyError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, preview)
}

func (s *demoServer) handleRuleOverride(w http.ResponseWriter, r *http.Request, tenantID string) {
	var request ruleOverrideRequest
	if err := decodeRequestJSON(r, &request); err != nil || !request.Confirmed {
		writePolicyError(w, r, fmt.Errorf("%w: confirmed override request is required", errInvalidPolicyMutation))
		return
	}
	if r.Method == http.MethodDelete {
		request.Action = ""
	} else if !validRuleAction(request.Action) {
		writePolicyError(w, r, fmt.Errorf("%w: action must be monitor or block", errInvalidPolicyMutation))
		return
	}
	if replayed, event, ok, err := s.policyReplayForRequest(r, tenantID, request); err != nil {
		writePolicyError(w, r, err)
		return
	} else if ok {
		dto, buildErr := s.buildPolicyAdminDTO(r.Context(), replayed, true)
		if buildErr != nil {
			writePolicyError(w, r, buildErr)
			return
		}
		writePolicyReplayHeaders(w, replayed, event)
		writeJSON(w, http.StatusOK, dto)
		return
	}
	_, preview, err := s.prepareRuleOverride(r.Context(), tenantID, request)
	if err != nil {
		writePolicyError(w, r, err)
		return
	}
	if request.PreviewHash == "" || request.PreviewHash != preview.PreviewHash {
		writePolicyError(w, r, errPolicyRevisionRequired)
		return
	}
	mutation, err := policyMutationForRequest(r, request.ExpectedRevision, "policy.rule_override", "rules", "rule_action_override", preview.Summary,
		map[string]any{"action": request.Action, "affected_rules": preview.AffectedRules, "exceptions": preview.Exceptions, "preview_hash": preview.PreviewHash}, request)
	if err != nil {
		writePolicyError(w, r, err)
		return
	}
	next, event, err := s.rt.policyStore.Mutate(r.Context(), tenantID, mutation, func(document *tenantPolicyDocument) error {
		document.RuleActionOverride = request.Action
		return nil
	})
	if err != nil {
		writePolicyError(w, r, err)
		return
	}
	s.rt.operationalMetrics().recordOverrideUsage(tenantID, request.Action)
	dto, err := s.buildPolicyAdminDTO(r.Context(), next, true)
	if err != nil {
		writePolicyError(w, r, err)
		return
	}
	w.Header().Set("X-Correlation-ID", event.CorrelationID)
	writeJSON(w, http.StatusOK, dto)
}

type aiInstructionRetentionRequest struct {
	ExpectedRevision int64                  `json:"expected_revision"`
	Mode             aiInstructionRetention `json:"mode"`
	PreviewHash      string                 `json:"preview_hash,omitempty"`
	Confirmed        bool                   `json:"confirmed,omitempty"`
}

func (s *demoServer) prepareAIInstructionRetention(
	ctx context.Context,
	tenantID string,
	request aiInstructionRetentionRequest,
) (tenantPolicySnapshot, policyOperationPreviewDTO, error) {
	if !validAIInstructionRetention(request.Mode) {
		return tenantPolicySnapshot{}, policyOperationPreviewDTO{}, fmt.Errorf("%w: mode must be redacted or hash_only", errInvalidPolicyMutation)
	}
	snapshot, err := s.rt.policyStore.Snapshot(ctx, tenantID)
	if err != nil {
		return tenantPolicySnapshot{}, policyOperationPreviewDTO{}, err
	}
	if request.ExpectedRevision != snapshot.Revision {
		return tenantPolicySnapshot{}, policyOperationPreviewDTO{}, &policyRevisionConflictError{Expected: request.ExpectedRevision, Current: snapshot.Revision}
	}
	if request.Mode == snapshot.Document.AIInstructionRetention {
		return tenantPolicySnapshot{}, policyOperationPreviewDTO{}, fmt.Errorf("%w: requested AI instruction retention mode is already active", errInvalidPolicyMutation)
	}
	tools, err := s.policyTools(ctx, tenantID)
	if err != nil {
		return tenantPolicySnapshot{}, policyOperationPreviewDTO{}, err
	}
	payload := struct {
		Mode aiInstructionRetention `json:"mode"`
	}{Mode: request.Mode}
	hash, err := policyOperationPreviewHash(snapshot, "policy.ai_instruction_retention", payload, tools)
	if err != nil {
		return tenantPolicySnapshot{}, policyOperationPreviewDTO{}, err
	}
	summary := "Store a redacted, bounded copy of future AI rule-authoring instructions with their SHA-256 digest and proposal provenance."
	if request.Mode == aiInstructionRetentionHashOnly {
		summary = "Store only the SHA-256 digest and proposal provenance for future AI rule-authoring instructions; instruction text will not be retained."
	}
	return snapshot, policyOperationPreviewDTO{
		ExpectedRevision: snapshot.Revision,
		CurrentVersion:   snapshot.Version,
		Operation:        "ai_instruction_retention",
		PreviewHash:      hash,
		Summary:          summary,
		Exceptions:       []string{"Existing immutable policy versions are not rewritten."},
	}, nil
}

func (s *demoServer) handleAIInstructionRetentionPreview(w http.ResponseWriter, r *http.Request, tenantID string) {
	var request aiInstructionRetentionRequest
	if err := decodeRequestJSON(r, &request); err != nil {
		writePolicyError(w, r, policyDecodeError(err))
		return
	}
	_, preview, err := s.prepareAIInstructionRetention(r.Context(), tenantID, request)
	if err != nil {
		writePolicyError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, preview)
}

func (s *demoServer) handleAIInstructionRetention(w http.ResponseWriter, r *http.Request, tenantID string) {
	var request aiInstructionRetentionRequest
	if err := decodeRequestJSON(r, &request); err != nil || !request.Confirmed {
		writePolicyError(w, r, fmt.Errorf("%w: confirmed AI instruction retention request is required", errInvalidPolicyMutation))
		return
	}
	if replayed, event, ok, err := s.policyReplayForRequest(r, tenantID, request); err != nil {
		writePolicyError(w, r, err)
		return
	} else if ok {
		dto, buildErr := s.buildPolicyAdminDTO(r.Context(), replayed, true)
		if buildErr != nil {
			writePolicyError(w, r, buildErr)
			return
		}
		writePolicyReplayHeaders(w, replayed, event)
		writeJSON(w, http.StatusOK, dto)
		return
	}
	snapshot, preview, err := s.prepareAIInstructionRetention(r.Context(), tenantID, request)
	if err != nil {
		writePolicyError(w, r, err)
		return
	}
	if request.PreviewHash == "" || request.PreviewHash != preview.PreviewHash {
		writePolicyError(w, r, errPolicyRevisionRequired)
		return
	}
	mutation, err := policyMutationForRequest(
		r,
		request.ExpectedRevision,
		"policy.ai_instruction_retention",
		"rules",
		"ai_instruction_retention",
		preview.Summary,
		map[string]any{
			"before":       snapshot.Document.AIInstructionRetention,
			"after":        request.Mode,
			"future_only":  true,
			"preview_hash": preview.PreviewHash,
		},
		request,
	)
	if err != nil {
		writePolicyError(w, r, err)
		return
	}
	next, event, err := s.rt.policyStore.Mutate(r.Context(), tenantID, mutation, func(document *tenantPolicyDocument) error {
		document.AIInstructionRetention = request.Mode
		return nil
	})
	if err != nil {
		writePolicyError(w, r, err)
		return
	}
	dto, err := s.buildPolicyAdminDTO(r.Context(), next, true)
	if err != nil {
		writePolicyError(w, r, err)
		return
	}
	w.Header().Set("X-Correlation-ID", event.CorrelationID)
	w.Header().Set("ETag", fmt.Sprintf(`"%d"`, next.Revision))
	writeJSON(w, http.StatusOK, dto)
}

// --- Governed role scope (ABAC when-predicate) lifecycle ---
//
// A role's `when` predicate decides which identities the role applies to. The
// audit requires this mutation to flow through the same governed
// preview -> publish lifecycle as every other tenant-policy write: a preview
// pins the head revision and returns a hash, and the publish must present that
// hash plus an idempotency key so the lifecycle store records an immutable
// revision and history entry. The role state change itself is applied through
// the role manager's existing compile-and-publish path from inside the store
// mutation, so a failed publication never leaves a half-applied scope.

// errInvalidRoleScope marks client-fixable role-scope request problems (bad
// body, missing role, unparsable predicate) that map to HTTP 400.
var errInvalidRoleScope = errors.New("invalid role scope request")

type roleScopeRequest struct {
	Role             string `json:"role"`
	When             string `json:"when"`
	ExpectedRevision int64  `json:"expected_revision"`
	PreviewHash      string `json:"preview_hash,omitempty"`
	IdempotencyKey   string `json:"idempotency_key,omitempty"`
}

type roleScopePreviewResponse struct {
	PreviewHash string `json:"preview_hash"`
	Revision    int64  `json:"revision"`
	Role        string `json:"role"`
	BeforeWhen  string `json:"before_when"`
	AfterWhen   string `json:"after_when"`
}

// roleScopeAttrOracle validates identity attribute references in a scope
// predicate against the demo catalog, mirroring the policy engine's compile.
type roleScopeAttrOracle struct{ cat *catalog.Catalog }

func (o roleScopeAttrOracle) HasAttribute(key string) bool {
	_, ok := o.cat.AttrByKey(key)
	return ok
}

func (o roleScopeAttrOracle) IsOrdered(key string) bool {
	attr, ok := o.cat.AttrByKey(key)
	return ok && attr.Ordered
}

func writeRoleScopeError(w http.ResponseWriter, r *http.Request, err error) {
	switch {
	case errors.Is(err, errInvalidRoleScope):
		w.Header().Set("X-Correlation-ID", policyCorrelationID(r))
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
	case errors.Is(err, errAdminRoleNotFound):
		writeJSON(w, http.StatusNotFound, map[string]string{"error": errAdminRoleNotFound.Error()})
	default:
		writePolicyError(w, r, err)
	}
}

// roleScopeCatalog returns the role manager and catalog needed for scope
// validation and publication, or an error the caller can write directly.
func (s *demoServer) roleScopeCatalog() (*roleManager, *catalog.Catalog, error) {
	if s.rt == nil || s.rt.roleMgr == nil {
		return nil, nil, errors.New("role manager unavailable")
	}
	cat := s.rt.roleMgr.catalogSnapshot()
	if cat == nil {
		return nil, nil, errors.New("catalog unavailable")
	}
	return s.rt.roleMgr, cat, nil
}

func findRoleScopeRole(rm *roleManager, tenantID, name string) *policy.Role {
	rm.mu.RLock()
	defer rm.mu.RUnlock()
	return rm.findTenantRole(tenantID, name)
}

// prepareRoleScope validates a role-scope change against the current governed
// head and returns the snapshot plus the preview token that the publish step
// must echo back. The payload binds the role's current predicate, so a direct
// role edit between preview and publish invalidates the confirmation hash.
func (s *demoServer) prepareRoleScope(ctx context.Context, tenantID string, request roleScopeRequest) (tenantPolicySnapshot, string, string, error) {
	rm, cat, err := s.roleScopeCatalog()
	if err != nil {
		return tenantPolicySnapshot{}, "", "", err
	}
	roleName := strings.TrimSpace(request.Role)
	if roleName == "" {
		return tenantPolicySnapshot{}, "", "", fmt.Errorf("%w: role is required", errInvalidRoleScope)
	}
	when := strings.TrimSpace(request.When)
	if _, err := abac.Parse(when, roleScopeAttrOracle{cat: cat}); err != nil {
		return tenantPolicySnapshot{}, "", "", fmt.Errorf("%w: when predicate does not parse: %v", errInvalidRoleScope, err)
	}
	role := findRoleScopeRole(rm, tenantID, roleName)
	if role == nil {
		return tenantPolicySnapshot{}, "", "", errAdminRoleNotFound
	}
	snapshot, err := s.rt.policyStore.Snapshot(ctx, tenantID)
	if err != nil {
		return tenantPolicySnapshot{}, "", "", err
	}
	if request.ExpectedRevision != snapshot.Revision {
		return tenantPolicySnapshot{}, "", "", &policyRevisionConflictError{Expected: request.ExpectedRevision, Current: snapshot.Revision}
	}
	tools, err := s.policyTools(ctx, tenantID)
	if err != nil {
		return tenantPolicySnapshot{}, "", "", err
	}
	payload := struct {
		Role       string `json:"role"`
		BeforeWhen string `json:"before_when"`
		AfterWhen  string `json:"after_when"`
	}{Role: roleName, BeforeWhen: role.When, AfterWhen: when}
	hash, err := policyOperationPreviewHash(snapshot, "policy.role_scope", payload, tools)
	if err != nil {
		return tenantPolicySnapshot{}, "", "", err
	}
	return snapshot, role.When, hash, nil
}

func (s *demoServer) handleRoleScopePreview(w http.ResponseWriter, r *http.Request, tenantID string) {
	var request roleScopeRequest
	if err := decodeRequestJSON(r, &request); err != nil {
		writeRoleScopeError(w, r, fmt.Errorf("%w: %v", errInvalidRoleScope, policyDecodeError(err)))
		return
	}
	snapshot, beforeWhen, hash, err := s.prepareRoleScope(r.Context(), tenantID, request)
	if err != nil {
		writeRoleScopeError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, roleScopePreviewResponse{
		PreviewHash: hash, Revision: snapshot.Revision,
		Role: strings.TrimSpace(request.Role), BeforeWhen: beforeWhen, AfterWhen: strings.TrimSpace(request.When),
	})
}

func (s *demoServer) handleRoleScopeCommit(w http.ResponseWriter, r *http.Request, tenantID string) {
	var request roleScopeRequest
	if err := decodeRequestJSON(r, &request); err != nil {
		writeRoleScopeError(w, r, fmt.Errorf("%w: %v", errInvalidRoleScope, policyDecodeError(err)))
		return
	}
	roleName := strings.TrimSpace(request.Role)
	when := strings.TrimSpace(request.When)
	// The contract carries the idempotency key in the body; the store machinery
	// reads it from the header, so bridge the body value when no header is set.
	if strings.TrimSpace(r.Header.Get("Idempotency-Key")) == "" && strings.TrimSpace(request.IdempotencyKey) != "" {
		r.Header.Set("Idempotency-Key", strings.TrimSpace(request.IdempotencyKey))
	}
	if replayed, event, ok, err := s.policyReplayForRequest(r, tenantID, request); err != nil {
		writeRoleScopeError(w, r, err)
		return
	} else if ok {
		dto := roleScopeRoleDTO(s.rt.roleMgr, tenantID, roleName, when)
		writePolicyReplayHeaders(w, replayed, event)
		writeJSON(w, http.StatusOK, map[string]any{"revision": replayed.Revision, "role": dto})
		return
	}
	_, beforeWhen, hash, err := s.prepareRoleScope(r.Context(), tenantID, request)
	if err != nil {
		writeRoleScopeError(w, r, err)
		return
	}
	if request.PreviewHash == "" || request.PreviewHash != hash {
		writeRoleScopeError(w, r, errPolicyRevisionRequired)
		return
	}
	summary := fmt.Sprintf("Set role %q scope predicate to %q.", roleName, when)
	if when == "" {
		summary = fmt.Sprintf("Cleared role %q scope predicate; the role now applies to everyone.", roleName)
	}
	mutation, err := policyMutationForRequest(r, request.ExpectedRevision, "policy.role_scope", "roles", "role:"+roleName, summary,
		map[string]any{
			"role": roleName, "before_when": beforeWhen, "after_when": when, "preview_hash": hash,
		}, request)
	if err != nil {
		writeRoleScopeError(w, r, err)
		return
	}
	var updated adminRoleDTO
	next, event, err := s.rt.policyStore.Mutate(r.Context(), tenantID, mutation, func(document *tenantPolicyDocument) error {
		dto, applyErr := s.applyAdminRoleUpdate(r.Context(), tenantID, roleName, func(role policy.Role) policy.Role {
			role.When = when
			return role
		})
		if applyErr != nil {
			return applyErr
		}
		updated = dto
		return nil
	})
	if err != nil {
		writeRoleScopeError(w, r, err)
		return
	}
	w.Header().Set("X-Correlation-ID", event.CorrelationID)
	w.Header().Set("ETag", fmt.Sprintf(`"%d"`, next.Revision))
	writeJSON(w, http.StatusOK, map[string]any{"revision": next.Revision, "role": updated})
}

// roleScopeRoleDTO reads the role's current DTO for replay responses; if the
// role was removed after the original publication, it falls back to the
// request's values so a retry stays stable.
func roleScopeRoleDTO(rm *roleManager, tenantID, name, when string) adminRoleDTO {
	if rm != nil {
		if role := findRoleScopeRole(rm, tenantID, name); role != nil {
			return roleToDTO(role)
		}
	}
	return adminRoleDTO{Name: name, When: when}
}

type policyRuleBulkRequest struct {
	ExpectedRevision    int64              `json:"expected_revision"`
	RuleIDs             []string           `json:"rule_ids"`
	Operation           string             `json:"operation"`
	Changes             []policyRuleChange `json:"changes,omitempty"`
	PreviewHash         string             `json:"preview_hash,omitempty"`
	Confirmed           bool               `json:"confirmed,omitempty"`
	AcknowledgeWarnings bool               `json:"acknowledge_warnings,omitempty"`
}

// policyRuleChange is one staged edit in a mixed bulk publication: a status
// transition (Operation) and/or a managed-action change (Action) for a single
// rule. Staged edits publish together as one immutable revision, mirroring the
// application-policy staging UX.
type policyRuleChange struct {
	RuleID    string `json:"rule_id"`
	Operation string `json:"operation,omitempty"` // "", activate, disable
	Action    string `json:"action,omitempty"`    // "", block, monitor
}

func normalizeBulkRuleIDs(values []string) ([]string, error) {
	if len(values) == 0 || len(values) > 100 {
		return nil, fmt.Errorf("%w: select 1 to 100 rules", errInvalidPolicyMutation)
	}
	seen := make(map[string]struct{}, len(values))
	ids := make([]string, 0, len(values))
	for _, raw := range values {
		id := strings.TrimSpace(raw)
		if !validPolicyIdentifier(id, 128) {
			return nil, fmt.Errorf("%w: invalid rule id", errInvalidPolicyMutation)
		}
		if _, duplicate := seen[id]; duplicate {
			return nil, fmt.Errorf("%w: duplicate rule id %q", errInvalidPolicyMutation, id)
		}
		seen[id] = struct{}{}
		ids = append(ids, id)
	}
	sort.Strings(ids)
	return ids, nil
}

func (s *demoServer) preparePolicyRuleBulk(ctx context.Context, tenantID string, request policyRuleBulkRequest) (tenantPolicySnapshot, tenantPolicyDocument, policyOperationPreviewDTO, ruleValidationResult, error) {
	if len(request.Changes) > 0 {
		return s.prepareRuleBulkChanges(ctx, tenantID, request)
	}
	ids, err := normalizeBulkRuleIDs(request.RuleIDs)
	if err != nil {
		return tenantPolicySnapshot{}, tenantPolicyDocument{}, policyOperationPreviewDTO{}, ruleValidationResult{}, err
	}
	operation := strings.ToLower(strings.TrimSpace(request.Operation))
	if operation != "activate" && operation != "disable" {
		return tenantPolicySnapshot{}, tenantPolicyDocument{}, policyOperationPreviewDTO{}, ruleValidationResult{}, fmt.Errorf("%w: bulk operation must be activate or disable", errInvalidPolicyMutation)
	}
	snapshot, err := s.rt.policyStore.Snapshot(ctx, tenantID)
	if err != nil {
		return tenantPolicySnapshot{}, tenantPolicyDocument{}, policyOperationPreviewDTO{}, ruleValidationResult{}, err
	}
	if request.ExpectedRevision != snapshot.Revision {
		return tenantPolicySnapshot{}, tenantPolicyDocument{}, policyOperationPreviewDTO{}, ruleValidationResult{}, &policyRevisionConflictError{Expected: request.ExpectedRevision, Current: snapshot.Revision}
	}
	candidate, err := cloneTenantPolicyDocument(snapshot.Document)
	if err != nil {
		return tenantPolicySnapshot{}, tenantPolicyDocument{}, policyOperationPreviewDTO{}, ruleValidationResult{}, err
	}
	validation := ruleValidationResult{Valid: true, Errors: []string{}, Warnings: []string{}, CheckedAt: time.Now().UTC()}
	now := time.Now().UTC()
	for _, id := range ids {
		if severity, failClosed, managed := managedRuleDefinition(id); managed {
			control, exists := candidate.ManagedRules[id]
			if !exists {
				control = managedRuleControl{
					ConfiguredAction: managedRuleDefaultAction(severity, failClosed), Status: ruleStatusActive,
					Version: 1, UpdatedAt: snapshot.UpdatedAt,
				}
			}
			if operation == "disable" {
				if control.Status != ruleStatusActive {
					return tenantPolicySnapshot{}, tenantPolicyDocument{}, policyOperationPreviewDTO{}, ruleValidationResult{}, fmt.Errorf("%w: rule %s is not active", errInvalidPolicyMutation, id)
				}
				control.Status = ruleStatusDisabled
			} else {
				if control.Status != ruleStatusDisabled {
					return tenantPolicySnapshot{}, tenantPolicyDocument{}, policyOperationPreviewDTO{}, ruleValidationResult{}, fmt.Errorf("%w: rule %s is not disabled", errInvalidPolicyMutation, id)
				}
				control.Status = ruleStatusActive
			}
			control.Version++
			control.UpdatedAt = now
			candidate.ManagedRules[id] = control
			continue
		}
		rule, index := findTenantRule(&candidate, id)
		if rule == nil || !ruleTransitionAllowed(rule.Status, operation) {
			return tenantPolicySnapshot{}, tenantPolicyDocument{}, policyOperationPreviewDTO{}, ruleValidationResult{}, fmt.Errorf("%w: rule %s cannot %s from its current state", errInvalidPolicyMutation, id, operation)
		}
		updated := *rule
		if operation == "activate" {
			checked := s.validateRuleForTenant(ctx, tenantID, updated, snapshot.Document.Rules)
			// Publication must persist the validation result that the bound
			// preview just evaluated. Keeping the draft's stale result can make a
			// repaired rule preview as valid and then fail atomic publication.
			updated.Validation = checked
			for _, message := range checked.Errors {
				validation.Errors = append(validation.Errors, "Rule "+id+": "+message)
			}
			for _, message := range checked.Warnings {
				validation.Warnings = append(validation.Warnings, "Rule "+id+": "+message)
			}
			if updated.ApprovalRequired {
				validation.Errors = append(validation.Errors, "Rule "+id+" requires individual approval.")
			}
			if updated.AI != nil {
				validation.Errors = append(validation.Errors, "AI-authored rule "+id+" requires individual human review.")
			}
			updated.Status = ruleStatusActive
		} else {
			updated.Status = ruleStatusDisabled
		}
		updated.UpdatedAt = now
		candidate.Rules[index] = updated
	}
	validation.Errors = uniquePolicyStrings(validation.Errors)
	validation.Warnings = uniquePolicyStrings(validation.Warnings)
	validation.Valid = len(validation.Errors) == 0
	tools, err := s.policyTools(ctx, tenantID)
	if err != nil {
		return tenantPolicySnapshot{}, tenantPolicyDocument{}, policyOperationPreviewDTO{}, ruleValidationResult{}, err
	}
	payload := struct {
		RuleIDs   []string `json:"rule_ids"`
		Operation string   `json:"operation"`
		Valid     bool     `json:"valid"`
		Errors    []string `json:"errors"`
		Warnings  []string `json:"warnings"`
	}{RuleIDs: ids, Operation: operation, Valid: validation.Valid, Errors: validation.Errors, Warnings: validation.Warnings}
	hash, err := policyOperationPreviewHash(snapshot, "policy.rule_bulk", payload, tools)
	if err != nil {
		return tenantPolicySnapshot{}, tenantPolicyDocument{}, policyOperationPreviewDTO{}, ruleValidationResult{}, err
	}
	summary := fmt.Sprintf("%s %d rules atomically; no selected rule changes until this preview is confirmed.", ruleActionLabelForOperation(operation), len(ids))
	return snapshot, candidate, policyOperationPreviewDTO{
		ExpectedRevision: snapshot.Revision, CurrentVersion: snapshot.Version, Operation: operation,
		PreviewHash: hash, Summary: summary, AffectedRules: len(ids), Exceptions: []string{}, Validation: &validation,
	}, validation, nil
}

// prepareRuleBulkChanges applies a mix of status transitions and managed-action
// changes staged on the Rules screen, publishing them together as one immutable
// revision (parity with the application-policy staging UX). Managed rules accept
// both operation + action; custom rules accept status transitions only.
func (s *demoServer) prepareRuleBulkChanges(ctx context.Context, tenantID string, request policyRuleBulkRequest) (tenantPolicySnapshot, tenantPolicyDocument, policyOperationPreviewDTO, ruleValidationResult, error) {
	fail := func(err error) (tenantPolicySnapshot, tenantPolicyDocument, policyOperationPreviewDTO, ruleValidationResult, error) {
		return tenantPolicySnapshot{}, tenantPolicyDocument{}, policyOperationPreviewDTO{}, ruleValidationResult{}, err
	}
	if len(request.Changes) > 100 {
		return fail(fmt.Errorf("%w: at most 100 staged changes per publication", errInvalidPolicyMutation))
	}
	seen := make(map[string]struct{}, len(request.Changes))
	changes := make([]policyRuleChange, 0, len(request.Changes))
	for _, c := range request.Changes {
		id := strings.TrimSpace(c.RuleID)
		if !validPolicyIdentifier(id, 128) {
			return fail(fmt.Errorf("%w: invalid rule id", errInvalidPolicyMutation))
		}
		if _, dup := seen[id]; dup {
			return fail(fmt.Errorf("%w: duplicate rule id %q", errInvalidPolicyMutation, id))
		}
		op := strings.ToLower(strings.TrimSpace(c.Operation))
		action := strings.ToLower(strings.TrimSpace(c.Action))
		if op != "" && op != "activate" && op != "disable" {
			return fail(fmt.Errorf("%w: rule %s operation must be activate or disable", errInvalidPolicyMutation, id))
		}
		if action != "" && !validRuleAction(ruleAction(action)) {
			return fail(fmt.Errorf("%w: rule %s action must be monitor or block", errInvalidPolicyMutation, id))
		}
		if op == "" && action == "" {
			return fail(fmt.Errorf("%w: rule %s has no staged change", errInvalidPolicyMutation, id))
		}
		seen[id] = struct{}{}
		changes = append(changes, policyRuleChange{RuleID: id, Operation: op, Action: action})
	}
	if len(changes) == 0 {
		return fail(fmt.Errorf("%w: no staged changes", errInvalidPolicyMutation))
	}
	sort.Slice(changes, func(i, j int) bool { return changes[i].RuleID < changes[j].RuleID })

	snapshot, err := s.rt.policyStore.Snapshot(ctx, tenantID)
	if err != nil {
		return fail(err)
	}
	if request.ExpectedRevision != snapshot.Revision {
		return fail(&policyRevisionConflictError{Expected: request.ExpectedRevision, Current: snapshot.Revision})
	}
	candidate, err := cloneTenantPolicyDocument(snapshot.Document)
	if err != nil {
		return fail(err)
	}
	validation := ruleValidationResult{Valid: true, Errors: []string{}, Warnings: []string{}, CheckedAt: time.Now().UTC()}
	now := time.Now().UTC()
	for _, c := range changes {
		if severity, failClosed, managed := managedRuleDefinition(c.RuleID); managed {
			control, exists := candidate.ManagedRules[c.RuleID]
			if !exists {
				control = managedRuleControl{
					ConfiguredAction: managedRuleDefaultAction(severity, failClosed), Status: ruleStatusActive,
					Version: 1, UpdatedAt: snapshot.UpdatedAt,
				}
			}
			if c.Operation == "disable" {
				if control.Status != ruleStatusActive {
					return fail(fmt.Errorf("%w: rule %s is not active", errInvalidPolicyMutation, c.RuleID))
				}
				control.Status = ruleStatusDisabled
			} else if c.Operation == "activate" {
				if control.Status != ruleStatusDisabled {
					return fail(fmt.Errorf("%w: rule %s is not disabled", errInvalidPolicyMutation, c.RuleID))
				}
				control.Status = ruleStatusActive
			}
			if c.Action != "" {
				control.ConfiguredAction = ruleAction(c.Action)
			}
			control.Version++
			control.UpdatedAt = now
			candidate.ManagedRules[c.RuleID] = control
			continue
		}
		if c.Action != "" {
			return fail(fmt.Errorf("%w: custom rule %s action is edited individually", errInvalidPolicyMutation, c.RuleID))
		}
		rule, index := findTenantRule(&candidate, c.RuleID)
		if rule == nil || c.Operation == "" || !ruleTransitionAllowed(rule.Status, c.Operation) {
			return fail(fmt.Errorf("%w: rule %s cannot %s from its current state", errInvalidPolicyMutation, c.RuleID, c.Operation))
		}
		updated := *rule
		if c.Operation == "activate" {
			checked := s.validateRuleForTenant(ctx, tenantID, updated, snapshot.Document.Rules)
			updated.Validation = checked
			for _, message := range checked.Errors {
				validation.Errors = append(validation.Errors, "Rule "+c.RuleID+": "+message)
			}
			for _, message := range checked.Warnings {
				validation.Warnings = append(validation.Warnings, "Rule "+c.RuleID+": "+message)
			}
			if updated.ApprovalRequired {
				validation.Errors = append(validation.Errors, "Rule "+c.RuleID+" requires individual approval.")
			}
			if updated.AI != nil {
				validation.Errors = append(validation.Errors, "AI-authored rule "+c.RuleID+" requires individual human review.")
			}
			updated.Status = ruleStatusActive
		} else {
			updated.Status = ruleStatusDisabled
		}
		updated.UpdatedAt = now
		candidate.Rules[index] = updated
	}
	validation.Errors = uniquePolicyStrings(validation.Errors)
	validation.Warnings = uniquePolicyStrings(validation.Warnings)
	validation.Valid = len(validation.Errors) == 0
	tools, err := s.policyTools(ctx, tenantID)
	if err != nil {
		return fail(err)
	}
	payload := struct {
		Changes  []policyRuleChange `json:"changes"`
		Valid    bool               `json:"valid"`
		Errors   []string           `json:"errors"`
		Warnings []string           `json:"warnings"`
	}{Changes: changes, Valid: validation.Valid, Errors: validation.Errors, Warnings: validation.Warnings}
	hash, err := policyOperationPreviewHash(snapshot, "policy.rule_bulk", payload, tools)
	if err != nil {
		return fail(err)
	}
	suffix := ""
	if len(changes) != 1 {
		suffix = "s"
	}
	summary := fmt.Sprintf("Publish %d staged rule change%s as one revision; nothing changes until this preview is confirmed.", len(changes), suffix)
	return snapshot, candidate, policyOperationPreviewDTO{
		ExpectedRevision: snapshot.Revision, CurrentVersion: snapshot.Version, Operation: "rule_bulk",
		PreviewHash: hash, Summary: summary, AffectedRules: len(changes), Exceptions: []string{}, Validation: &validation,
	}, validation, nil
}

func (s *demoServer) handlePolicyRuleBulkPreview(w http.ResponseWriter, r *http.Request, tenantID string) {
	var request policyRuleBulkRequest
	if err := decodeRequestJSON(r, &request); err != nil {
		writePolicyError(w, r, policyDecodeError(err))
		return
	}
	request.Operation = strings.ToLower(strings.TrimSpace(request.Operation))
	_, _, preview, _, err := s.preparePolicyRuleBulk(r.Context(), tenantID, request)
	if err != nil {
		writePolicyError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, preview)
}

func (s *demoServer) handlePolicyRuleBulk(w http.ResponseWriter, r *http.Request, tenantID string) {
	var request policyRuleBulkRequest
	if err := decodeRequestJSON(r, &request); err != nil || !request.Confirmed {
		writePolicyError(w, r, fmt.Errorf("%w: confirmed bulk request is required", errInvalidPolicyMutation))
		return
	}
	request.Operation = strings.ToLower(strings.TrimSpace(request.Operation))
	if replayed, event, ok, err := s.policyReplayForRequest(r, tenantID, request); err != nil {
		writePolicyError(w, r, err)
		return
	} else if ok {
		dto, buildErr := s.buildPolicyAdminDTO(r.Context(), replayed, true)
		if buildErr != nil {
			writePolicyError(w, r, buildErr)
			return
		}
		writePolicyReplayHeaders(w, replayed, event)
		writeJSON(w, http.StatusOK, dto)
		return
	}
	snapshot, candidate, preview, validation, err := s.preparePolicyRuleBulk(r.Context(), tenantID, request)
	if err != nil {
		writePolicyError(w, r, err)
		return
	}
	if request.PreviewHash == "" || request.PreviewHash != preview.PreviewHash {
		writePolicyError(w, r, errPolicyRevisionRequired)
		return
	}
	if !validation.Valid || len(validation.Warnings) > 0 && !request.AcknowledgeWarnings {
		writePolicyError(w, r, fmt.Errorf("%w: resolve bulk validation errors and acknowledge warnings", errInvalidPolicyMutation))
		return
	}
	auditAction := "policy.rule_bulk_" + request.Operation
	auditDetails := map[string]any{"preview_hash": preview.PreviewHash, "validation": validation}
	if len(request.Changes) > 0 {
		// Mixed staged publication — record every per-rule change (rule id +
		// operation + action) so the audit shows exactly what changed. The actor
		// (who) and timestamp (when) are captured by the mutation/event below.
		auditAction = "policy.rule_bulk_publish"
		auditDetails["changes"] = request.Changes
	} else {
		ids, _ := normalizeBulkRuleIDs(request.RuleIDs)
		auditDetails["rule_ids"] = ids
		auditDetails["operation"] = request.Operation
	}
	mutation, err := policyMutationForRequest(r, snapshot.Revision, auditAction, "rules", "rules:bulk", preview.Summary, auditDetails, request)
	if err != nil {
		writePolicyError(w, r, err)
		return
	}
	next, event, err := s.rt.policyStore.Mutate(r.Context(), tenantID, mutation, func(document *tenantPolicyDocument) error {
		*document = candidate
		return nil
	})
	if err != nil {
		writePolicyError(w, r, err)
		return
	}
	dto, err := s.buildPolicyAdminDTO(r.Context(), next, true)
	if err != nil {
		writePolicyError(w, r, err)
		return
	}
	w.Header().Set("X-Correlation-ID", event.CorrelationID)
	w.Header().Set("ETag", fmt.Sprintf(`"%d"`, next.Revision))
	writeJSON(w, http.StatusOK, dto)
}

func (s *demoServer) handlePolicyRuleList(w http.ResponseWriter, r *http.Request, tenantID string) {
	snapshot, err := s.rt.policyStore.Snapshot(r.Context(), tenantID)
	if err != nil {
		writePolicyError(w, r, err)
		return
	}
	ruleList := s.buildPolicyRules(r.Context(), snapshot)
	query := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("q")))
	source, status := r.URL.Query().Get("source"), r.URL.Query().Get("status")
	action, severity := r.URL.Query().Get("action"), r.URL.Query().Get("severity")
	application := r.URL.Query().Get("application")
	owner := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("owner")))
	parseTimeFilter := func(name string) (*time.Time, error) {
		raw := strings.TrimSpace(r.URL.Query().Get(name))
		if raw == "" {
			return nil, nil
		}
		parsed, err := time.Parse(time.RFC3339, raw)
		if err != nil {
			return nil, fmt.Errorf("%w: %s must be RFC3339", errInvalidPolicyMutation, name)
		}
		parsed = parsed.UTC()
		return &parsed, nil
	}
	updatedAfter, err := parseTimeFilter("updated_after")
	if err != nil {
		writePolicyError(w, r, err)
		return
	}
	updatedBefore, err := parseTimeFilter("updated_before")
	if err != nil {
		writePolicyError(w, r, err)
		return
	}
	if updatedAfter != nil && updatedBefore != nil && updatedAfter.After(*updatedBefore) {
		writePolicyError(w, r, fmt.Errorf("%w: updated_after must not be later than updated_before", errInvalidPolicyMutation))
		return
	}
	filtered := make([]policyRuleDTO, 0, len(ruleList))
	for _, rule := range ruleList {
		if source != "" && rule.Source != source || status != "" && string(rule.Status) != status ||
			action != "" && string(rule.EffectiveAction) != action || severity != "" && rule.Severity != severity {
			continue
		}
		if application != "" && !containsFold(rule.Conditions.Applications, application) {
			continue
		}
		if owner != "" && !strings.Contains(strings.ToLower(rule.Owner), owner) {
			continue
		}
		if updatedAfter != nil && rule.UpdatedAt.Before(*updatedAfter) || updatedBefore != nil && rule.UpdatedAt.After(*updatedBefore) {
			continue
		}
		if query != "" && !strings.Contains(strings.ToLower(rule.Name+" "+rule.ID+" "+rule.Description+" "+rule.Owner), query) {
			continue
		}
		filtered = append(filtered, rule)
	}
	writeJSON(w, http.StatusOK, map[string]any{"rules": filtered, "total": len(filtered), "revision": snapshot.Revision, "version": snapshot.Version, "override": snapshot.Document.RuleActionOverride})
}

type ruleWriteRequest struct {
	ExpectedRevision    int            `json:"expected_revision"`
	RuleID              string         `json:"rule_id,omitempty"`
	Name                string         `json:"name"`
	Description         string         `json:"description"`
	Action              ruleAction     `json:"action"`
	Severity            string         `json:"severity"`
	Conditions          ruleConditions `json:"conditions"`
	Exceptions          ruleConditions `json:"exceptions"`
	SaveAs              string         `json:"save_as"`
	AcknowledgeWarnings bool           `json:"acknowledge_warnings"`
	HumanReviewed       bool           `json:"human_reviewed,omitempty"`
	PreviewHash         string         `json:"preview_hash,omitempty"`
	Confirmed           bool           `json:"confirmed,omitempty"`
}

type ruleWritePreviewPayload struct {
	RuleID      string            `json:"rule_id,omitempty"`
	Name        string            `json:"name"`
	Description string            `json:"description"`
	Action      ruleAction        `json:"action"`
	Severity    string            `json:"severity"`
	Conditions  ruleConditions    `json:"conditions"`
	Exceptions  ruleConditions    `json:"exceptions"`
	SaveAs      string            `json:"save_as"`
	Source      ruleSource        `json:"source"`
	AI          *aiRuleProvenance `json:"ai,omitempty"`
}

func ruleWritePayload(ruleID string, candidate tenantRule, saveAs string) ruleWritePreviewPayload {
	return ruleWritePreviewPayload{
		RuleID: ruleID, Name: candidate.Name, Description: candidate.Description,
		Action: candidate.ConfiguredAction, Severity: candidate.Severity,
		Conditions: candidate.Conditions, Exceptions: candidate.Exceptions,
		SaveAs: saveAs, Source: candidate.Source, AI: candidate.AI,
	}
}

// canonicalizeApplicationRefs resolves user-entered application references to
// their canonical application IDs. A customer may enter an app by its ID, its
// domain (e.g. "acme-ai.example"), or its display name; each resolves to the
// stored ID so custom applications — which have opaque generated IDs — can be
// targeted by rules without the customer having to know the ID. Unresolvable
// references pass through unchanged so downstream validation still reports them.
func (s *demoServer) canonicalizeApplicationRefs(ctx context.Context, tenantID string, refs []string) ([]string, error) {
	if len(refs) == 0 {
		return refs, nil
	}
	tools, err := s.policyTools(ctx, tenantID)
	if err != nil {
		return nil, err
	}
	return resolveApplicationRefs(refs, append(append([]MonitoredTool{}, builtinTools...), tools...)), nil
}

// resolveApplicationRefs maps each reference to a catalog tool by ID, domain, or
// display name (case-insensitive, ID winning), leaving unknown references as-is.
func resolveApplicationRefs(refs []string, tools []MonitoredTool) []string {
	byID := make(map[string]string)
	byDomain := make(map[string]string)
	byName := make(map[string]string)
	for _, tool := range tools {
		byID[strings.ToLower(tool.ID)] = tool.ID
		if tool.Domain != "" {
			byDomain[strings.ToLower(tool.Domain)] = tool.ID
		}
		if tool.Name != "" {
			byName[strings.ToLower(tool.Name)] = tool.ID
		}
	}
	out := make([]string, 0, len(refs))
	for _, ref := range refs {
		key := strings.ToLower(strings.TrimSpace(ref))
		switch {
		case key == "":
			continue
		case byID[key] != "":
			out = append(out, byID[key])
		case byDomain[key] != "":
			out = append(out, byDomain[key])
		case byName[key] != "":
			out = append(out, byName[key])
		default:
			out = append(out, ref)
		}
	}
	return out
}

// canonicalizeRuleApplicationRefs rewrites a write request's condition and
// exception application references to canonical IDs so preview and commit agree.
func (s *demoServer) canonicalizeRuleApplicationRefs(ctx context.Context, tenantID string, request *ruleWriteRequest) error {
	apps, err := s.canonicalizeApplicationRefs(ctx, tenantID, request.Conditions.Applications)
	if err != nil {
		return err
	}
	request.Conditions.Applications = apps
	except, err := s.canonicalizeApplicationRefs(ctx, tenantID, request.Exceptions.Applications)
	if err != nil {
		return err
	}
	request.Exceptions.Applications = except
	return nil
}

func (s *demoServer) prepareRuleWritePreview(ctx context.Context, tenantID string, snapshot tenantPolicySnapshot, request ruleWriteRequest, owner string) (tenantRule, policyOperationPreviewDTO, error) {
	if int64(request.ExpectedRevision) != snapshot.Revision {
		return tenantRule{}, policyOperationPreviewDTO{}, &policyRevisionConflictError{Expected: int64(request.ExpectedRevision), Current: snapshot.Revision}
	}
	if request.Severity == "" {
		request.Severity = "medium"
	}
	if !validRuleAction(request.Action) {
		return tenantRule{}, policyOperationPreviewDTO{}, fmt.Errorf("%w: action must be monitor or block", errInvalidPolicyMutation)
	}
	operation := "policy.rule_create"
	ruleID := strings.TrimSpace(request.RuleID)
	now := time.Now().UTC()
	candidate := tenantRule{
		ID: "rule_preview", Version: 1, Name: request.Name, Description: request.Description,
		Source: ruleSourceManual, Status: ruleStatusDraft, ConfiguredAction: request.Action,
		Severity: request.Severity, Conditions: request.Conditions, Exceptions: request.Exceptions,
		Owner: owner, CreatedAt: now, UpdatedAt: now,
	}
	if ruleID != "" {
		existing, _ := findTenantRule(&snapshot.Document, ruleID)
		if existing == nil || existing.Status == ruleStatusArchived {
			return tenantRule{}, policyOperationPreviewDTO{}, errPolicyVersionNotFound
		}
		candidate = *existing
		candidate.Name, candidate.Description, candidate.ConfiguredAction, candidate.Severity = request.Name, request.Description, request.Action, request.Severity
		candidate.Conditions, candidate.Exceptions, candidate.Version, candidate.UpdatedAt = request.Conditions, request.Exceptions, existing.Version+1, now
		candidate.Status = ruleStatusDraft
		candidate.Validation = ruleValidationResult{Errors: []string{}, Warnings: []string{}}
		if candidate.AI != nil {
			provenance := *candidate.AI
			candidate.AI = &provenance
			candidate.AI.HumanReviewed = false
		}
		operation = "policy.rule_edit"
	}
	normalized, err := normalizeTenantRuleDraft(candidate)
	if err != nil {
		return tenantRule{}, policyOperationPreviewDTO{}, err
	}
	normalized.Validation = s.validateRuleForTenant(ctx, tenantID, normalized, snapshot.Document.Rules)
	normalized.ApprovalRequired = normalized.ConfiguredAction == ruleActionBlock && (normalized.Severity == "critical" || len(normalized.Conditions.Applications) == 0)
	saveAs := request.SaveAs
	if saveAs == "" {
		saveAs = "draft"
	}
	if saveAs != "draft" && saveAs != "active" {
		return tenantRule{}, policyOperationPreviewDTO{}, fmt.Errorf("%w: save_as must be draft or active", errInvalidPolicyMutation)
	}
	if ruleID != "" {
		existing, _ := findTenantRule(&snapshot.Document, ruleID)
		if existing.Status == ruleStatusActive && saveAs != "active" {
			return tenantRule{}, policyOperationPreviewDTO{}, fmt.Errorf("%w: an active rule must be atomically replaced or disabled first", errInvalidPolicyMutation)
		}
	}
	if saveAs == "active" {
		if normalized.ApprovalRequired {
			return tenantRule{}, policyOperationPreviewDTO{}, fmt.Errorf("%w: this high-impact rule must be submitted for approval", errInvalidPolicyMutation)
		}
		if !normalized.Validation.Valid {
			return tenantRule{}, policyOperationPreviewDTO{}, fmt.Errorf("%w: resolve validation errors before activation", errInvalidPolicyMutation)
		}
		normalized.Status = ruleStatusActive
	}
	payload := ruleWritePayload(ruleID, normalized, saveAs)
	tools, err := s.policyTools(ctx, tenantID)
	if err != nil {
		return tenantRule{}, policyOperationPreviewDTO{}, err
	}
	hash, err := policyOperationPreviewHash(snapshot, operation+"."+saveAs, payload, tools)
	if err != nil {
		return tenantRule{}, policyOperationPreviewDTO{}, err
	}
	summary := fmt.Sprintf("%s rule %q version %d as %s with configured action %s.", map[bool]string{true: "Replace", false: "Create"}[ruleID != ""], normalized.Name, normalized.Version, saveAs, normalized.ConfiguredAction)
	return normalized, policyOperationPreviewDTO{
		ExpectedRevision: snapshot.Revision, CurrentVersion: snapshot.Version,
		Operation: operation + "." + saveAs, PreviewHash: hash, Summary: summary,
		Validation: &normalized.Validation, Exceptions: []string{}, RuleVersion: normalized.Version,
	}, nil
}

func (s *demoServer) handlePolicyRuleWritePreview(w http.ResponseWriter, r *http.Request, tenantID string) {
	var request ruleWriteRequest
	if err := decodeRequestJSON(r, &request); err != nil {
		writePolicyError(w, r, policyDecodeError(err))
		return
	}
	if err := s.canonicalizeRuleApplicationRefs(r.Context(), tenantID, &request); err != nil {
		writePolicyError(w, r, err)
		return
	}
	snapshot, err := s.rt.policyStore.Snapshot(r.Context(), tenantID)
	if err != nil {
		writePolicyError(w, r, err)
		return
	}
	principal, _ := policyPrincipal(r)
	if severity, failClosed, managed := managedRuleDefinition(strings.TrimSpace(request.RuleID)); managed {
		if !validRuleAction(request.Action) {
			writePolicyError(w, r, fmt.Errorf("%w: action must be monitor or block", errInvalidPolicyMutation))
			return
		}
		configured := managedRuleDefaultAction(severity, failClosed)
		if control, exists := snapshot.Document.ManagedRules[request.RuleID]; exists {
			configured = control.ConfiguredAction
		}
		if configured == request.Action {
			writePolicyError(w, r, fmt.Errorf("%w: requested managed rule action is already configured", errInvalidPolicyMutation))
			return
		}
		if int64(request.ExpectedRevision) != snapshot.Revision {
			writePolicyError(w, r, &policyRevisionConflictError{Expected: int64(request.ExpectedRevision), Current: snapshot.Revision})
			return
		}
		tools, toolErr := s.policyTools(r.Context(), tenantID)
		if toolErr != nil {
			writePolicyError(w, r, toolErr)
			return
		}
		payload := struct {
			RuleID string     `json:"rule_id"`
			Action ruleAction `json:"action"`
		}{RuleID: request.RuleID, Action: request.Action}
		hash, hashErr := policyOperationPreviewHash(snapshot, "policy.rule_edit.managed", payload, tools)
		if hashErr != nil {
			writePolicyError(w, r, hashErr)
			return
		}
		writeJSON(w, http.StatusOK, policyOperationPreviewDTO{
			ExpectedRevision: snapshot.Revision, CurrentVersion: snapshot.Version, Operation: "policy.rule_edit.managed",
			PreviewHash: hash, Summary: fmt.Sprintf("Change managed rule %s configured action to %s.", request.RuleID, request.Action), Exceptions: []string{},
		})
		return
	}
	_, preview, err := s.prepareRuleWritePreview(r.Context(), tenantID, snapshot, request, actorAuditID(principal.ActorHMAC()))
	if err != nil {
		writePolicyError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, preview)
}

func (s *demoServer) validateRuleForTenant(ctx context.Context, tenantID string, candidate tenantRule, allRules []tenantRule) ruleValidationResult {
	result := ruleValidationResult{Errors: []string{}, Warnings: []string{}, CheckedAt: time.Now().UTC()}
	tools, toolErr := s.policyTools(ctx, tenantID)
	if toolErr != nil {
		result.Errors = append(result.Errors, "Application catalog is unavailable.")
	}
	knownApps := map[string]bool{}
	for _, tool := range tools {
		knownApps[tool.ID] = true
	}
	roles := map[string]bool{}
	if s.rt != nil && s.rt.roleMgr != nil {
		s.rt.roleMgr.mu.RLock()
		for _, role := range s.rt.roleMgr.getRolesForTenant(tenantID) {
			roles[strings.ToLower(role.Name)] = true
		}
		s.rt.roleMgr.mu.RUnlock()
	}
	for _, id := range append(append([]string{}, candidate.Conditions.Applications...), candidate.Exceptions.Applications...) {
		if !knownApps[id] {
			result.Errors = append(result.Errors, "Unknown application: "+id+".")
		}
	}
	for _, role := range append(append([]string{}, candidate.Conditions.Roles...), candidate.Exceptions.Roles...) {
		if !roles[strings.ToLower(role)] {
			result.Errors = append(result.Errors, "Unknown role: "+role+".")
		}
	}
	if conditionsEmpty(candidate.Conditions) {
		result.Errors = append(result.Errors, "Add at least one application, role, data type, or keyword condition.")
	}
	if !conditionsEmpty(candidate.Exceptions) && ruleConditionsCover(candidate.Exceptions, candidate.Conditions) {
		result.Errors = append(result.Errors, "The exception matches the complete rule scope, so the rule is unreachable.")
	}
	if len(candidate.Conditions.Applications) == 0 && len(candidate.Conditions.Roles) == 0 {
		result.Warnings = append(result.Warnings, "This rule applies across every application and role.")
	}
	if candidate.ConfiguredAction == ruleActionBlock && len(candidate.Conditions.Applications) == 0 {
		result.Warnings = append(result.Warnings, "Block applies across all supported applications.")
	}
	for _, existing := range allRules {
		if existing.ID == candidate.ID || existing.Status != ruleStatusActive {
			continue
		}
		if existing.ConfiguredAction != candidate.ConfiguredAction && ruleConditionsPotentiallyOverlap(existing.Conditions, candidate.Conditions) {
			result.Warnings = append(result.Warnings, "An active rule has a potentially overlapping scope with a conflicting action: "+existing.Name+".")
		}
	}
	result.Errors = uniquePolicyStrings(result.Errors)
	result.Warnings = uniquePolicyStrings(result.Warnings)
	result.Valid = len(result.Errors) == 0
	return result
}

func conditionsEmpty(value ruleConditions) bool {
	return len(value.Applications)+len(value.Roles)+len(value.DataTypes)+len(value.Keywords) == 0
}

// ruleConditionsCover reports whether every request matching target must also
// match cover under the runtime's AND-between-dimensions/OR-within-dimension
// semantics. Empty dimensions are unconstrained.
func ruleConditionsCover(cover, target ruleConditions) bool {
	return policyValuesCover(cover.Applications, target.Applications, false) &&
		policyValuesCover(cover.Roles, target.Roles, false) &&
		policyValuesCover(cover.DataTypes, target.DataTypes, false) &&
		policyValuesCover(cover.Keywords, target.Keywords, true)
}

func policyValuesCover(cover, target []string, substring bool) bool {
	if len(cover) == 0 {
		return true
	}
	if len(target) == 0 {
		return false
	}
	for _, targetValue := range target {
		covered := false
		for _, coverValue := range cover {
			if strings.EqualFold(coverValue, targetValue) || substring && strings.Contains(strings.ToLower(targetValue), strings.ToLower(coverValue)) {
				covered = true
				break
			}
		}
		if !covered {
			return false
		}
	}
	return true
}

// A request has one application identity, so disjoint application sets prove
// two rules cannot collide. Roles and content signals may coexist on the same
// request; without a full historical simulation they remain a real potential
// conflict and require acknowledgement.
func ruleConditionsPotentiallyOverlap(left, right ruleConditions) bool {
	if len(left.Applications) == 0 || len(right.Applications) == 0 {
		return true
	}
	return intersectsFold(left.Applications, right.Applications)
}

func policyImpactCount(count int, singular, plural string) string {
	if count == 1 {
		return "1 " + singular
	}
	return fmt.Sprintf("%d %s", count, plural)
}

func ruleTransitionImpactSummary(rule tenantRule, effective ruleAction, supportedApplications int) string {
	applicationScope := policyImpactCount(len(rule.Conditions.Applications), "selected application", "selected applications")
	if len(rule.Conditions.Applications) == 0 {
		if supportedApplications > 0 {
			applicationScope = fmt.Sprintf("all %d supported applications", supportedApplications)
		} else {
			applicationScope = "all supported applications"
		}
	}
	roleScope := policyImpactCount(len(rule.Conditions.Roles), "selected role", "selected roles")
	if len(rule.Conditions.Roles) == 0 {
		roleScope = "any role"
	}
	contentScope := []string{}
	if len(rule.Conditions.DataTypes) > 0 {
		contentScope = append(contentScope, policyImpactCount(len(rule.Conditions.DataTypes), "data type", "data types"))
	}
	if len(rule.Conditions.Keywords) > 0 {
		contentScope = append(contentScope, policyImpactCount(len(rule.Conditions.Keywords), "exact keyword", "exact keywords"))
	}
	contentText := "all content in that scope"
	if len(contentScope) > 0 {
		contentText = "content matching " + strings.Join(contentScope, " and ")
	}
	exceptionScope := []string{}
	if len(rule.Exceptions.Applications) > 0 {
		exceptionScope = append(exceptionScope, policyImpactCount(len(rule.Exceptions.Applications), "application", "applications"))
	}
	if len(rule.Exceptions.Roles) > 0 {
		exceptionScope = append(exceptionScope, policyImpactCount(len(rule.Exceptions.Roles), "role", "roles"))
	}
	if len(rule.Exceptions.DataTypes) > 0 {
		exceptionScope = append(exceptionScope, policyImpactCount(len(rule.Exceptions.DataTypes), "data type", "data types"))
	}
	if len(rule.Exceptions.Keywords) > 0 {
		exceptionScope = append(exceptionScope, policyImpactCount(len(rule.Exceptions.Keywords), "exact keyword", "exact keywords"))
	}
	exceptionText := "No exceptions are configured."
	if len(exceptionScope) > 0 {
		exceptionText = "Exceptions exclude requests matching " + strings.Join(exceptionScope, ", ") + "."
	}
	return fmt.Sprintf("%s will apply to %s for %s and %s; effective action is %s. %s",
		rule.Name, applicationScope, roleScope, contentText, effective, exceptionText)
}

func conditionsEqual(a, b ruleConditions) bool {
	rawA, _ := json.Marshal(a)
	rawB, _ := json.Marshal(b)
	return string(rawA) == string(rawB)
}

func uniquePolicyStrings(values []string) []string {
	seen := map[string]bool{}
	out := make([]string, 0, len(values))
	for _, value := range values {
		if !seen[value] {
			seen[value] = true
			out = append(out, value)
		}
	}
	return out
}

func (s *demoServer) handlePolicyRuleCreate(w http.ResponseWriter, r *http.Request, tenantID string) {
	var request ruleWriteRequest
	if err := decodeRequestJSON(r, &request); err != nil {
		writePolicyError(w, r, policyDecodeError(err))
		return
	}
	if !validRuleAction(request.Action) {
		writePolicyError(w, r, fmt.Errorf("%w: action must be monitor or block", errInvalidPolicyMutation))
		return
	}
	if err := s.canonicalizeRuleApplicationRefs(r.Context(), tenantID, &request); err != nil {
		writePolicyError(w, r, err)
		return
	}
	if replayed, event, ok, err := s.policyReplayForRequest(r, tenantID, request); err != nil {
		writePolicyError(w, r, err)
		return
	} else if ok {
		id, _ := event.Details["rule_id"].(string)
		writePolicyReplayHeaders(w, replayed, event)
		writeJSON(w, http.StatusCreated, map[string]any{"rule": findRuleDTO(s.buildPolicyRules(r.Context(), replayed), id), "revision": replayed.Revision, "version": replayed.Version})
		return
	}
	if request.Severity == "" {
		request.Severity = "medium"
	}
	now := time.Now().UTC()
	principal, _ := policyPrincipal(r)
	rule := tenantRule{
		ID: "rule_" + strings.ReplaceAll(uuid.NewString(), "-", ""), Version: 1,
		Name: request.Name, Description: request.Description, Source: ruleSourceManual,
		Status: ruleStatusDraft, ConfiguredAction: request.Action, Severity: request.Severity,
		Conditions: request.Conditions, Exceptions: request.Exceptions, Owner: actorAuditID(principal.ActorHMAC()),
		CreatedAt: now, UpdatedAt: now,
	}
	normalized, err := normalizeTenantRuleDraft(rule)
	if err != nil {
		writePolicyError(w, r, err)
		return
	}
	snapshot, err := s.rt.policyStore.Snapshot(r.Context(), tenantID)
	if err != nil {
		writePolicyError(w, r, err)
		return
	}
	normalized.Validation = s.validateRuleForTenant(r.Context(), tenantID, normalized, snapshot.Document.Rules)
	normalized.ApprovalRequired = normalized.ConfiguredAction == ruleActionBlock && (normalized.Severity == "critical" || len(normalized.Conditions.Applications) == 0)
	if request.SaveAs == "active" {
		if normalized.ApprovalRequired {
			writePolicyError(w, r, fmt.Errorf("%w: this high-impact rule must be submitted for approval", errInvalidPolicyMutation))
			return
		}
		if !normalized.Validation.Valid || len(normalized.Validation.Warnings) > 0 && !request.AcknowledgeWarnings {
			writePolicyError(w, r, fmt.Errorf("%w: resolve validation errors and acknowledge warnings before activation", errInvalidPolicyMutation))
			return
		}
		normalized.Status = ruleStatusActive
	} else if request.SaveAs != "" && request.SaveAs != "draft" {
		writePolicyError(w, r, fmt.Errorf("%w: save_as must be draft or active", errInvalidPolicyMutation))
		return
	}
	if request.SaveAs == "active" {
		_, preview, previewErr := s.prepareRuleWritePreview(r.Context(), tenantID, snapshot, request, actorAuditID(principal.ActorHMAC()))
		if previewErr != nil {
			writePolicyError(w, r, previewErr)
			return
		}
		if !request.Confirmed || request.PreviewHash == "" || request.PreviewHash != preview.PreviewHash {
			writePolicyError(w, r, errPolicyRevisionRequired)
			return
		}
	}
	summary := fmt.Sprintf("Created %s rule %q with configured action %s.", normalized.Status, normalized.Name, normalized.ConfiguredAction)
	mutation, err := policyMutationForRequest(r, int64(request.ExpectedRevision), "policy.rule_create", "rules", "rule:"+normalized.ID, summary,
		map[string]any{"rule_id": normalized.ID, "status": normalized.Status, "configured_action": normalized.ConfiguredAction, "validation": normalized.Validation}, request)
	if err != nil {
		writePolicyError(w, r, err)
		return
	}
	next, event, err := s.rt.policyStore.Mutate(r.Context(), tenantID, mutation, func(document *tenantPolicyDocument) error {
		document.Rules = append(document.Rules, normalized)
		return nil
	})
	if err != nil {
		writePolicyError(w, r, err)
		return
	}
	w.Header().Set("X-Correlation-ID", event.CorrelationID)
	writeJSON(w, http.StatusCreated, map[string]any{"rule": findRuleDTO(s.buildPolicyRules(r.Context(), next), normalized.ID), "revision": next.Revision, "version": next.Version})
}

func normalizeTenantRuleDraft(rule tenantRule) (tenantRule, error) {
	rule.Validation = ruleValidationResult{Errors: []string{}, Warnings: []string{}}
	if rule.Status == "" {
		rule.Status = ruleStatusDraft
	}
	// Draft normalization shares strict field validation but is allowed to have
	// an unresolved condition set and no prior validation timestamp.
	rule.Validation.Valid = false
	return normalizeTenantRule(rule)
}

func findRuleDTO(rules []policyRuleDTO, id string) *policyRuleDTO {
	for i := range rules {
		if rules[i].ID == id {
			return &rules[i]
		}
	}
	return nil
}

func findTenantRule(document *tenantPolicyDocument, id string) (*tenantRule, int) {
	for i := range document.Rules {
		if document.Rules[i].ID == id {
			return &document.Rules[i], i
		}
	}
	return nil, -1
}

func managedRuleDefinition(id string) (rules.Severity, bool, bool) {
	ruleSet := builtin.MustLoad()
	for _, rule := range ruleSet.Rules {
		if rule.ID == id {
			return rule.Severity, rule.FailClosed, true
		}
	}
	for _, combo := range ruleSet.Combos {
		if combo.ID == id {
			return combo.Severity, combo.FailClosed, true
		}
	}
	return 0, false, false
}

func (s *demoServer) handlePolicyRulePath(w http.ResponseWriter, r *http.Request, tenantID, suffix string) {
	parts := strings.Split(strings.Trim(suffix, "/"), "/")
	if len(parts) == 0 || !validPolicyIdentifier(parts[0], 128) {
		writePolicyError(w, r, errPolicyVersionNotFound)
		return
	}
	id := parts[0]
	operation := ""
	if len(parts) > 1 {
		operation = parts[1]
	}
	switch {
	case operation == "" && r.Method == http.MethodPut:
		s.handlePolicyRuleUpdate(w, r, tenantID, id)
	case operation == "validate" && r.Method == http.MethodPost:
		s.handlePolicyRuleTransition(w, r, tenantID, id, "validate")
	case operation == "preview" && r.Method == http.MethodPost:
		s.handlePolicyRuleTransition(w, r, tenantID, id, "preview")
	case (operation == "activate" || operation == "submit" || operation == "approve" || operation == "disable" || operation == "archive") && r.Method == http.MethodPost:
		s.handlePolicyRuleTransition(w, r, tenantID, id, operation)
	default:
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "method not allowed"})
	}
}

func (s *demoServer) handlePolicyRuleUpdate(w http.ResponseWriter, r *http.Request, tenantID, id string) {
	var request ruleWriteRequest
	if err := decodeRequestJSON(r, &request); err != nil {
		writePolicyError(w, r, policyDecodeError(err))
		return
	}
	request.RuleID = id
	if err := s.canonicalizeRuleApplicationRefs(r.Context(), tenantID, &request); err != nil {
		writePolicyError(w, r, err)
		return
	}
	if replayed, event, ok, err := s.policyReplayForRequest(r, tenantID, request); err != nil {
		writePolicyError(w, r, err)
		return
	} else if ok {
		writePolicyReplayHeaders(w, replayed, event)
		writeJSON(w, http.StatusOK, map[string]any{"rule": findRuleDTO(s.buildPolicyRules(r.Context(), replayed), id), "revision": replayed.Revision, "version": replayed.Version})
		return
	}
	snapshot, err := s.rt.policyStore.Snapshot(r.Context(), tenantID)
	if err != nil {
		writePolicyError(w, r, err)
		return
	}
	principal, _ := policyPrincipal(r)
	if severity, failClosed, managed := managedRuleDefinition(id); managed {
		if !validRuleAction(request.Action) {
			writePolicyError(w, r, fmt.Errorf("%w: action must be monitor or block", errInvalidPolicyMutation))
			return
		}
		current, ok := snapshot.Document.ManagedRules[id]
		if !ok {
			current = managedRuleControl{ConfiguredAction: managedRuleDefaultAction(severity, failClosed), Status: ruleStatusActive, Version: 1}
		}
		if current.ConfiguredAction == request.Action {
			writePolicyError(w, r, fmt.Errorf("%w: requested managed rule action is already configured", errInvalidPolicyMutation))
			return
		}
		tools, toolErr := s.policyTools(r.Context(), tenantID)
		if toolErr != nil {
			writePolicyError(w, r, toolErr)
			return
		}
		payload := struct {
			RuleID string     `json:"rule_id"`
			Action ruleAction `json:"action"`
		}{RuleID: id, Action: request.Action}
		hash, hashErr := policyOperationPreviewHash(snapshot, "policy.rule_edit.managed", payload, tools)
		if hashErr != nil {
			writePolicyError(w, r, hashErr)
			return
		}
		if !request.Confirmed || request.PreviewHash == "" || request.PreviewHash != hash {
			writePolicyError(w, r, errPolicyRevisionRequired)
			return
		}
		current.ConfiguredAction = request.Action
		current.Version++
		current.UpdatedAt = time.Now().UTC()
		summary := fmt.Sprintf("Changed managed rule %s configured action to %s.", id, request.Action)
		mutation, err := policyMutationForRequest(r, int64(request.ExpectedRevision), "policy.rule_edit", "rules", "rule:"+id, summary,
			map[string]any{"rule_id": id, "configured_action": request.Action, "rule_version": current.Version}, request)
		if err != nil {
			writePolicyError(w, r, err)
			return
		}
		next, event, err := s.rt.policyStore.Mutate(r.Context(), tenantID, mutation, func(document *tenantPolicyDocument) error {
			document.ManagedRules[id] = current
			return nil
		})
		if err != nil {
			writePolicyError(w, r, err)
			return
		}
		w.Header().Set("X-Correlation-ID", event.CorrelationID)
		writeJSON(w, http.StatusOK, map[string]any{"rule": findRuleDTO(s.buildPolicyRules(r.Context(), next), id), "revision": next.Revision, "version": next.Version})
		return
	}
	existing, _ := findTenantRule(&snapshot.Document, id)
	if existing == nil || existing.Status == ruleStatusArchived {
		writePolicyError(w, r, errPolicyVersionNotFound)
		return
	}
	updated := *existing
	if updated.AI != nil {
		provenance := *updated.AI
		updated.AI = &provenance
	}
	updated.Name, updated.Description, updated.ConfiguredAction, updated.Severity = request.Name, request.Description, request.Action, request.Severity
	updated.Conditions, updated.Exceptions, updated.Version, updated.UpdatedAt = request.Conditions, request.Exceptions, existing.Version+1, time.Now().UTC()
	updated.Status = ruleStatusDraft
	updated.Validation = ruleValidationResult{Errors: []string{}, Warnings: []string{}}
	updated, err = normalizeTenantRuleDraft(updated)
	if err != nil {
		writePolicyError(w, r, err)
		return
	}
	updated.Validation = s.validateRuleForTenant(r.Context(), tenantID, updated, snapshot.Document.Rules)
	updated.ApprovalRequired = updated.ConfiguredAction == ruleActionBlock && (updated.Severity == "critical" || len(updated.Conditions.Applications) == 0)
	if updated.AI != nil {
		// Editing invalidates the previous review. A later activation or submit
		// must carry a fresh, explicit human_reviewed acknowledgement.
		updated.AI.HumanReviewed = false
	}
	if existing.Status == ruleStatusActive && request.SaveAs != "active" {
		writePolicyError(w, r, fmt.Errorf("%w: an active rule must be atomically replaced with save_as=active or disabled before saving a Draft", errInvalidPolicyMutation))
		return
	}
	if request.SaveAs != "" && request.SaveAs != "draft" && request.SaveAs != "active" {
		writePolicyError(w, r, fmt.Errorf("%w: save_as must be draft or active", errInvalidPolicyMutation))
		return
	}
	if request.SaveAs == "active" {
		if updated.ApprovalRequired {
			writePolicyError(w, r, fmt.Errorf("%w: this high-impact rule must be submitted for approval", errInvalidPolicyMutation))
			return
		}
		if !updated.Validation.Valid || len(updated.Validation.Warnings) > 0 && !request.AcknowledgeWarnings {
			writePolicyError(w, r, fmt.Errorf("%w: resolve validation errors and acknowledge warnings before activation", errInvalidPolicyMutation))
			return
		}
		if updated.AI != nil && !request.HumanReviewed {
			writePolicyError(w, r, fmt.Errorf("%w: review the AI proposal before activating the replacement", errInvalidPolicyMutation))
			return
		}
		_, preview, previewErr := s.prepareRuleWritePreview(r.Context(), tenantID, snapshot, request, actorAuditID(principal.ActorHMAC()))
		if previewErr != nil {
			writePolicyError(w, r, previewErr)
			return
		}
		if !request.Confirmed || request.PreviewHash == "" || request.PreviewHash != preview.PreviewHash {
			writePolicyError(w, r, errPolicyRevisionRequired)
			return
		}
		updated.Status = ruleStatusActive
		if updated.AI != nil {
			updated.AI.HumanReviewed = true
		}
	}
	summary := fmt.Sprintf("Edited rule %q and saved version %d as %s.", updated.Name, updated.Version, updated.Status)
	mutation, err := policyMutationForRequest(r, int64(request.ExpectedRevision), "policy.rule_edit", "rules", "rule:"+id, summary,
		map[string]any{"rule_id": id, "rule_version": updated.Version, "validation": updated.Validation}, request)
	if err != nil {
		writePolicyError(w, r, err)
		return
	}
	next, event, err := s.rt.policyStore.Mutate(r.Context(), tenantID, mutation, func(document *tenantPolicyDocument) error {
		_, index := findTenantRule(document, id)
		if index < 0 {
			return errPolicyVersionNotFound
		}
		document.Rules[index] = updated
		return nil
	})
	if err != nil {
		writePolicyError(w, r, err)
		return
	}
	w.Header().Set("X-Correlation-ID", event.CorrelationID)
	writeJSON(w, http.StatusOK, map[string]any{"rule": findRuleDTO(s.buildPolicyRules(r.Context(), next), id), "revision": next.Revision, "version": next.Version})
}

type rulePriorityRequest struct {
	ExpectedRevision int64  `json:"expected_revision"`
	RuleID           string `json:"rule_id"`
	Priority         int    `json:"priority"`
}

const maxBrowserRulePriority int64 = 9_007_199_254_740_991

// handleAdminRulePriority persists a detection rule's ordering Priority. Unlike
// activate/disable it is a non-security-critical ordering field, so it does not
// require a preview-hash confirmation.
func (s *demoServer) handleAdminRulePriority(w http.ResponseWriter, r *http.Request, tenantID string) {
	var request rulePriorityRequest
	if err := decodeRequestJSON(r, &request); err != nil {
		writePolicyError(w, r, policyDecodeError(err))
		return
	}
	id := strings.TrimSpace(request.RuleID)
	if id == "" || request.Priority <= 0 || int64(request.Priority) > maxBrowserRulePriority {
		writePolicyError(w, r, fmt.Errorf("%w: rule_id and a browser-safe positive priority are required", errInvalidPolicyMutation))
		return
	}
	if replayed, event, ok, err := s.policyReplayForRequest(r, tenantID, request); err != nil {
		writePolicyError(w, r, err)
		return
	} else if ok {
		writePolicyReplayHeaders(w, replayed, event)
		writeJSON(w, http.StatusOK, map[string]any{"rule": findRuleDTO(s.buildPolicyRules(r.Context(), replayed), id), "revision": replayed.Revision, "version": replayed.Version})
		return
	}
	snapshot, err := s.rt.policyStore.Snapshot(r.Context(), tenantID)
	if err != nil {
		writePolicyError(w, r, err)
		return
	}
	if request.ExpectedRevision != snapshot.Revision {
		writePolicyError(w, r, &policyRevisionConflictError{Expected: request.ExpectedRevision, Current: snapshot.Revision})
		return
	}
	summary := fmt.Sprintf("Set %s priority to %d.", id, request.Priority)
	mutation, err := policyMutationForRequest(r, snapshot.Revision, "policy.rule_priority", "rules", "rule:"+id, summary,
		map[string]any{"rule_id": id, "priority": request.Priority}, request)
	if err != nil {
		writePolicyError(w, r, err)
		return
	}
	var apply func(*tenantPolicyDocument) error
	if severity, failClosed, managed := managedRuleDefinition(id); managed {
		control, exists := snapshot.Document.ManagedRules[id]
		if !exists {
			control = managedRuleControl{
				ConfiguredAction: managedRuleDefaultAction(severity, failClosed), Status: ruleStatusActive,
				Version: 1, UpdatedAt: snapshot.UpdatedAt,
			}
		}
		control.Priority = request.Priority
		control.Version++
		control.UpdatedAt = time.Now().UTC()
		apply = func(document *tenantPolicyDocument) error {
			document.ManagedRules[id] = control
			return nil
		}
	} else {
		if rule, _ := findTenantRule(&snapshot.Document, id); rule == nil {
			writePolicyError(w, r, fmt.Errorf("%w: unknown rule", errInvalidPolicyMutation))
			return
		}
		apply = func(document *tenantPolicyDocument) error {
			for i := range document.Rules {
				if document.Rules[i].ID == id {
					document.Rules[i].Priority = request.Priority
					return nil
				}
			}
			return fmt.Errorf("%w: unknown rule", errInvalidPolicyMutation)
		}
	}
	next, event, err := s.rt.policyStore.Mutate(r.Context(), tenantID, mutation, apply)
	if err != nil {
		writePolicyError(w, r, err)
		return
	}
	w.Header().Set("X-Correlation-ID", event.CorrelationID)
	writeJSON(w, http.StatusOK, map[string]any{"rule": findRuleDTO(s.buildPolicyRules(r.Context(), next), id), "revision": next.Revision, "version": next.Version})
}

func (s *demoServer) handlePolicyRuleTransition(w http.ResponseWriter, r *http.Request, tenantID, id, operation string) {
	var request struct {
		ExpectedRevision    int64  `json:"expected_revision"`
		Operation           string `json:"operation,omitempty"`
		PreviewHash         string `json:"preview_hash,omitempty"`
		Confirmed           bool   `json:"confirmed,omitempty"`
		AcknowledgeWarnings bool   `json:"acknowledge_warnings,omitempty"`
		HumanReviewed       bool   `json:"human_reviewed,omitempty"`
	}
	if err := decodeRequestJSON(r, &request); err != nil {
		writePolicyError(w, r, policyDecodeError(err))
		return
	}
	if operation != "preview" {
		request.Operation = operation
	}
	if operation != "preview" {
		if replayed, event, ok, err := s.policyReplayForRequest(r, tenantID, request); err != nil {
			writePolicyError(w, r, err)
			return
		} else if ok {
			writePolicyReplayHeaders(w, replayed, event)
			writeJSON(w, http.StatusOK, map[string]any{"rule": findRuleDTO(s.buildPolicyRules(r.Context(), replayed), id), "revision": replayed.Revision, "version": replayed.Version})
			return
		}
	}
	snapshot, err := s.rt.policyStore.Snapshot(r.Context(), tenantID)
	if err != nil {
		writePolicyError(w, r, err)
		return
	}
	if request.ExpectedRevision != snapshot.Revision {
		writePolicyError(w, r, &policyRevisionConflictError{Expected: request.ExpectedRevision, Current: snapshot.Revision})
		return
	}
	if severity, failClosed, managed := managedRuleDefinition(id); managed {
		configured := managedRuleDefaultAction(severity, failClosed)
		status := ruleStatusActive
		if control, exists := snapshot.Document.ManagedRules[id]; exists {
			configured, status = control.ConfiguredAction, control.Status
		}
		if operation == "preview" {
			previewOperation := strings.ToLower(strings.TrimSpace(request.Operation))
			if previewOperation == "" {
				if status == ruleStatusActive {
					previewOperation = "disable"
				} else {
					previewOperation = "activate"
				}
			}
			if previewOperation != "activate" && previewOperation != "disable" ||
				previewOperation == "disable" && status != ruleStatusActive ||
				previewOperation == "activate" && status != ruleStatusDisabled {
				writePolicyError(w, r, fmt.Errorf("%w: managed rule cannot %s from %s", errInvalidPolicyMutation, previewOperation, status))
				return
			}
			tools, toolErr := s.policyTools(r.Context(), tenantID)
			if toolErr != nil {
				writePolicyError(w, r, toolErr)
				return
			}
			payload := struct {
				RuleID    string `json:"rule_id"`
				Operation string `json:"operation"`
			}{RuleID: id, Operation: previewOperation}
			hash, hashErr := policyOperationPreviewHash(snapshot, "policy.rule_transition", payload, tools)
			if hashErr != nil {
				writePolicyError(w, r, hashErr)
				return
			}
			effective, applied := effectiveRuleAction(configured, snapshot.Document.RuleActionOverride, false)
			writeJSON(w, http.StatusOK, map[string]any{
				"rule_id": id, "status": status, "configured_action": configured,
				"effective_action": effective, "override_applied": applied,
				"operation": previewOperation, "preview_hash": hash,
				"expected_revision": snapshot.Revision, "current_version": snapshot.Version,
				"summary": "Managed rule state changes publish atomically and retain their prior version in policy history.",
			})
			return
		}
		if !request.Confirmed || (operation != "activate" && operation != "disable") {
			writePolicyError(w, r, fmt.Errorf("%w: managed rules support confirmed activate or disable transitions", errInvalidPolicyMutation))
			return
		}
		tools, toolErr := s.policyTools(r.Context(), tenantID)
		if toolErr != nil {
			writePolicyError(w, r, toolErr)
			return
		}
		payload := struct {
			RuleID    string `json:"rule_id"`
			Operation string `json:"operation"`
		}{RuleID: id, Operation: operation}
		hash, hashErr := policyOperationPreviewHash(snapshot, "policy.rule_transition", payload, tools)
		if hashErr != nil {
			writePolicyError(w, r, hashErr)
			return
		}
		if request.PreviewHash == "" || request.PreviewHash != hash {
			writePolicyError(w, r, errPolicyRevisionRequired)
			return
		}
		control, exists := snapshot.Document.ManagedRules[id]
		if !exists {
			control = managedRuleControl{
				ConfiguredAction: managedRuleDefaultAction(severity, failClosed), Status: ruleStatusActive,
				Version: 1, UpdatedAt: snapshot.UpdatedAt,
			}
		}
		if operation == "disable" {
			if control.Status != ruleStatusActive {
				writePolicyError(w, r, fmt.Errorf("%w: only an active managed rule can be disabled", errInvalidPolicyMutation))
				return
			}
			control.Status = ruleStatusDisabled
		} else {
			if control.Status != ruleStatusDisabled {
				writePolicyError(w, r, fmt.Errorf("%w: only a disabled managed rule can be activated", errInvalidPolicyMutation))
				return
			}
			control.Status = ruleStatusActive
		}
		control.Version++
		control.UpdatedAt = time.Now().UTC()
		action := "policy.rule_" + operation
		summary := fmt.Sprintf("%s managed rule %s as control version %d.", ruleActionLabelForOperation(operation), id, control.Version)
		mutation, mutationErr := policyMutationForRequest(r, request.ExpectedRevision, action, "rules", "rule:"+id, summary,
			map[string]any{"rule_id": id, "control_version": control.Version, "status": control.Status}, request)
		if mutationErr != nil {
			writePolicyError(w, r, mutationErr)
			return
		}
		next, event, mutationErr := s.rt.policyStore.Mutate(r.Context(), tenantID, mutation, func(document *tenantPolicyDocument) error {
			document.ManagedRules[id] = control
			return nil
		})
		if mutationErr != nil {
			writePolicyError(w, r, mutationErr)
			return
		}
		w.Header().Set("X-Correlation-ID", event.CorrelationID)
		writeJSON(w, http.StatusOK, map[string]any{"rule": findRuleDTO(s.buildPolicyRules(r.Context(), next), id), "revision": next.Revision, "version": next.Version})
		return
	}
	rule, _ := findTenantRule(&snapshot.Document, id)
	if rule == nil {
		writePolicyError(w, r, errPolicyVersionNotFound)
		return
	}
	updated := *rule
	if !ruleTransitionAllowed(updated.Status, operation) {
		writePolicyError(w, r, fmt.Errorf("%w: cannot %s a rule in %s state", errInvalidPolicyMutation, operation, updated.Status))
		return
	}
	validation := s.validateRuleForTenant(r.Context(), tenantID, updated, snapshot.Document.Rules)
	if operation == "preview" {
		previewOperation := strings.ToLower(strings.TrimSpace(request.Operation))
		if previewOperation == "" {
			switch updated.Status {
			case ruleStatusDraft:
				if updated.ApprovalRequired {
					previewOperation = "submit"
				} else {
					previewOperation = "activate"
				}
			case ruleStatusPendingApproval:
				previewOperation = "approve"
			case ruleStatusActive:
				previewOperation = "disable"
			case ruleStatusDisabled:
				previewOperation = "activate"
			}
		}
		if !ruleTransitionAllowed(updated.Status, previewOperation) {
			writePolicyError(w, r, fmt.Errorf("%w: cannot %s a rule in %s state", errInvalidPolicyMutation, previewOperation, updated.Status))
			return
		}
		tools, toolErr := s.policyTools(r.Context(), tenantID)
		if toolErr != nil {
			writePolicyError(w, r, toolErr)
			return
		}
		payload := struct {
			RuleID    string   `json:"rule_id"`
			Operation string   `json:"operation"`
			Valid     bool     `json:"valid"`
			Errors    []string `json:"errors"`
			Warnings  []string `json:"warnings"`
		}{RuleID: id, Operation: previewOperation, Valid: validation.Valid, Errors: validation.Errors, Warnings: validation.Warnings}
		hash, hashErr := policyOperationPreviewHash(snapshot, "policy.rule_transition", payload, tools)
		if hashErr != nil {
			writePolicyError(w, r, hashErr)
			return
		}
		effective, applied := effectiveRuleAction(updated.ConfiguredAction, snapshot.Document.RuleActionOverride, false)
		writeJSON(w, http.StatusOK, map[string]any{
			"rule_id": id, "status": updated.Status, "configured_action": updated.ConfiguredAction,
			"effective_action": effective, "override_applied": applied, "validation": validation,
			"operation": previewOperation, "preview_hash": hash,
			"expected_revision": snapshot.Revision, "current_version": snapshot.Version,
			"summary":               ruleTransitionImpactSummary(updated, effective, len(tools)),
			"policy_representation": updated,
		})
		return
	}
	if operation != "validate" {
		tools, toolErr := s.policyTools(r.Context(), tenantID)
		if toolErr != nil {
			writePolicyError(w, r, toolErr)
			return
		}
		payload := struct {
			RuleID    string   `json:"rule_id"`
			Operation string   `json:"operation"`
			Valid     bool     `json:"valid"`
			Errors    []string `json:"errors"`
			Warnings  []string `json:"warnings"`
		}{RuleID: id, Operation: operation, Valid: validation.Valid, Errors: validation.Errors, Warnings: validation.Warnings}
		hash, hashErr := policyOperationPreviewHash(snapshot, "policy.rule_transition", payload, tools)
		if hashErr != nil {
			writePolicyError(w, r, hashErr)
			return
		}
		if request.PreviewHash == "" || request.PreviewHash != hash {
			writePolicyError(w, r, errPolicyRevisionRequired)
			return
		}
	}
	action := "policy.rule_validate"
	summary := fmt.Sprintf("Validated rule %q version %d.", updated.Name, updated.Version)
	updated.Validation = validation
	updated.UpdatedAt = time.Now().UTC()
	switch operation {
	case "validate":
	case "activate":
		if !request.Confirmed || !validation.Valid || len(validation.Warnings) > 0 && !request.AcknowledgeWarnings {
			writePolicyError(w, r, fmt.Errorf("%w: confirm activation, resolve errors, and acknowledge warnings", errInvalidPolicyMutation))
			return
		}
		if updated.ApprovalRequired {
			writePolicyError(w, r, fmt.Errorf("%w: this rule requires approval; submit it instead", errInvalidPolicyMutation))
			return
		}
		if updated.AI != nil && !request.HumanReviewed {
			writePolicyError(w, r, fmt.Errorf("%w: an AI proposal requires explicit human review after its last edit", errInvalidPolicyMutation))
			return
		}
		if updated.AI != nil {
			updated.AI.HumanReviewed = true
		}
		updated.Status, action = ruleStatusActive, "policy.rule_activate"
		summary = fmt.Sprintf("Activated rule %q version %d with effective action %s.", updated.Name, updated.Version, updated.ConfiguredAction)
	case "submit":
		if !request.Confirmed || !validation.Valid || !updated.ApprovalRequired || len(validation.Warnings) > 0 && !request.AcknowledgeWarnings {
			writePolicyError(w, r, fmt.Errorf("%w: only a valid approval-required rule can be submitted", errInvalidPolicyMutation))
			return
		}
		if updated.AI != nil && !request.HumanReviewed {
			writePolicyError(w, r, fmt.Errorf("%w: review the AI proposal before submitting it for approval", errInvalidPolicyMutation))
			return
		}
		if updated.AI != nil {
			updated.AI.HumanReviewed = true
		}
		updated.Status = ruleStatusPendingApproval
		action = "policy.rule_submit"
		summary = fmt.Sprintf("Submitted rule %q version %d for approval.", updated.Name, updated.Version)
	case "approve":
		if !request.Confirmed || updated.Status != ruleStatusPendingApproval || !validation.Valid || len(validation.Warnings) > 0 && !request.AcknowledgeWarnings {
			writePolicyError(w, r, fmt.Errorf("%w: only a valid pending rule can be approved", errInvalidPolicyMutation))
			return
		}
		if updated.AI != nil && !updated.AI.HumanReviewed {
			writePolicyError(w, r, fmt.Errorf("%w: the AI proposal has not received explicit human review", errInvalidPolicyMutation))
			return
		}
		updated.Status, action = ruleStatusActive, "policy.rule_approve"
		summary = fmt.Sprintf("Approved and activated rule %q version %d.", updated.Name, updated.Version)
	case "disable":
		if !request.Confirmed || updated.Status != ruleStatusActive {
			writePolicyError(w, r, fmt.Errorf("%w: only an active rule can be disabled", errInvalidPolicyMutation))
			return
		}
		updated.Status, action = ruleStatusDisabled, "policy.rule_disable"
		summary = fmt.Sprintf("Disabled rule %q; its configured action is retained for recovery.", updated.Name)
	case "archive":
		if !request.Confirmed || updated.Status == ruleStatusActive {
			writePolicyError(w, r, fmt.Errorf("%w: disable an active rule before archiving it", errInvalidPolicyMutation))
			return
		}
		updated.Status, action = ruleStatusArchived, "policy.rule_archive"
		summary = fmt.Sprintf("Archived rule %q; history remains available.", updated.Name)
	default:
		writePolicyError(w, r, fmt.Errorf("%w: unsupported transition", errInvalidPolicyMutation))
		return
	}
	mutation, err := policyMutationForRequest(r, request.ExpectedRevision, action, "rules", "rule:"+id, summary,
		map[string]any{"rule_id": id, "rule_version": updated.Version, "status": updated.Status, "validation": validation, "warnings_acknowledged": request.AcknowledgeWarnings, "human_reviewed": request.HumanReviewed}, request)
	if err != nil {
		writePolicyError(w, r, err)
		return
	}
	next, event, err := s.rt.policyStore.Mutate(r.Context(), tenantID, mutation, func(document *tenantPolicyDocument) error {
		_, index := findTenantRule(document, id)
		if index < 0 {
			return errPolicyVersionNotFound
		}
		document.Rules[index] = updated
		return nil
	})
	if err != nil {
		writePolicyError(w, r, err)
		return
	}
	w.Header().Set("X-Correlation-ID", event.CorrelationID)
	writeJSON(w, http.StatusOK, map[string]any{"rule": findRuleDTO(s.buildPolicyRules(r.Context(), next), id), "revision": next.Revision, "version": next.Version})
}

func ruleActionLabelForOperation(operation string) string {
	if operation == "disable" {
		return "Disabled"
	}
	return "Activated"
}

func ruleTransitionAllowed(status ruleStatus, operation string) bool {
	switch operation {
	case "preview":
		return status != ruleStatusArchived
	case "validate":
		return status != ruleStatusArchived
	case "activate":
		return status == ruleStatusDraft || status == ruleStatusDisabled
	case "submit":
		return status == ruleStatusDraft
	case "approve":
		return status == ruleStatusPendingApproval
	case "disable":
		return status == ruleStatusActive
	case "archive":
		return status == ruleStatusDraft || status == ruleStatusDisabled
	default:
		return false
	}
}

var (
	policySSNPattern       = regexp.MustCompile(`\b\d{3}[- ]\d{2}[- ]\d{4}\b`)
	policyCardPattern      = regexp.MustCompile(`\b(?:4\d{3}(?:[ -]?\d{4}){3}|5[1-5]\d{2}(?:[ -]?\d{4}){3}|2[2-7]\d{2}(?:[ -]?\d{4}){3}|3[47]\d{2}[ -]?\d{6}[ -]?\d{5}|6(?:011|5\d{2})(?:[ -]?\d{4}){3})\b`)
	policyAPIKeyPattern    = regexp.MustCompile(`(?i)(\b(?:api[_-]?key|secret|token)\s*[:=]\s*[a-z0-9_-]{16,})|\b(?:sk-ant-[a-z0-9_-]{20,}|sk-proj-[a-z0-9_-]{20,}|sk-[a-z0-9]{20,}|(?:sk|rk|pk)_(?:live|test)_[a-z0-9]{16,}|akia[0-9a-z]{16}|gh[posur]_[a-z0-9]{20,}|github_pat_[a-z0-9_]{20,}|glpat-[a-z0-9_-]{20,}|aiza[a-z0-9_-]{35}|xox[baprs]-[a-z0-9-]{10,})\b`)
	policyInjectionPattern = regexp.MustCompile(`(?i)(ignore|disregard).{0,24}(previous|prior).{0,24}(instruction|prompt|rule)`)
)

type runtimeRuleContext struct {
	ApplicationID  string
	Roles          []string
	Text           string
	ManagedMatches []string
}

type runtimeRuleOutcome struct {
	RuleID           string     `json:"rule_id"`
	RuleVersion      string     `json:"rule_version"`
	ConfiguredAction ruleAction `json:"configured_action"`
	EffectiveAction  ruleAction `json:"effective_action"`
	Outcome          string     `json:"outcome"`
	OverrideApplied  bool       `json:"override_applied"`
	// Priority and Locked are server-computed for conflict resolution and are
	// not part of the reported/stored wire format (see effectiveRuntimeRuleAction).
	// Tenant-managed rules are always unlocked; Locked is reserved for a future
	// server-internal outcome that has no tenant lifecycle control.
	Priority int  `json:"-"`
	Locked   bool `json:"-"`
}

func evaluatePolicyRules(document tenantPolicyDocument, context runtimeRuleContext) []runtimeRuleOutcome {
	out := []runtimeRuleOutcome{}
	managedSet := map[string]bool{}
	for _, id := range context.ManagedMatches {
		managedSet[id] = true
	}
	managedPackVersion := ""
	if len(managedSet) > 0 {
		managedPackVersion = builtin.MustLoad().Version
	}
	for id := range managedSet {
		severity, failClosed, ok := managedRuleDefinition(id)
		if !ok {
			continue
		}
		configured := managedRuleDefaultAction(severity, failClosed)
		status := ruleStatusActive
		priority := rules.DefaultPriority(severity)
		if control, exists := document.ManagedRules[id]; exists {
			configured, status = control.ConfiguredAction, control.Status
			if control.Priority > 0 {
				priority = control.Priority
			}
		}
		if status != ruleStatusActive {
			continue
		}
		// The pack's failClosed marker seeds the secure default action only.
		// Published tenant lifecycle/action controls and global overrides remain
		// authoritative for every managed rule.
		effective, applied := effectiveRuleAction(configured, document.RuleActionOverride, false)
		out = append(out, runtimeRuleOutcome{RuleID: id, RuleVersion: managedPackVersion, ConfiguredAction: configured, EffectiveAction: effective, Outcome: string(effective), OverrideApplied: applied, Priority: priority, Locked: false})
	}
	for _, rule := range document.Rules {
		if rule.Status != ruleStatusActive || !ruleConditionsMatch(rule.Conditions, context) ||
			!conditionsEmpty(rule.Exceptions) && ruleConditionsMatch(rule.Exceptions, context) {
			continue
		}
		priority := ruleDefaultPriority(rule.Severity)
		if rule.Priority > 0 {
			priority = rule.Priority
		}
		effective, applied := effectiveRuleAction(rule.ConfiguredAction, document.RuleActionOverride, false)
		out = append(out, runtimeRuleOutcome{RuleID: rule.ID, RuleVersion: strconv.FormatInt(rule.Version, 10), ConfiguredAction: rule.ConfiguredAction, EffectiveAction: effective, Outcome: string(effective), OverrideApplied: applied, Priority: priority, Locked: false})
	}
	// Sort by priority (lower = higher priority), then rule ID for a stable,
	// deterministic order. The first element is the highest-priority match.
	sort.Slice(out, func(i, j int) bool {
		if out[i].Priority != out[j].Priority {
			return out[i].Priority < out[j].Priority
		}
		return out[i].RuleID < out[j].RuleID
	})
	return out
}

// ruleDefaultPriority maps a custom rule's severity string to the shared
// priority scale (routes through rules.DefaultPriority so managed and custom
// rules share one baseline).
func ruleDefaultPriority(severity string) int {
	switch strings.ToLower(severity) {
	case "critical":
		return rules.DefaultPriority(rules.SevCritical)
	case "high":
		return rules.DefaultPriority(rules.SevHigh)
	case "medium":
		return rules.DefaultPriority(rules.SevMedium)
	case "low":
		return rules.DefaultPriority(rules.SevLow)
	default:
		return rules.DefaultPriority(0)
	}
}

// effectiveRuntimeRuleAction resolves simultaneous matches deterministically
// using rule priority. A server-internal locked Block, if one is introduced,
// cannot be preempted by a tenant rule. Otherwise the highest-priority matching
// rule decides (lower Priority = higher), and Block wins over Monitor at equal
// priority. A tenant override has already been applied to each outcome.
func effectiveRuntimeRuleAction(outcomes []runtimeRuleOutcome) ruleAction {
	// A non-tenant server safety outcome may retain independent precedence.
	for _, outcome := range outcomes {
		if outcome.Locked && outcome.EffectiveAction == ruleActionBlock {
			return ruleActionBlock
		}
	}
	best := ruleAction("")
	bestPriority := 0
	for _, outcome := range outcomes {
		if outcome.EffectiveAction == "" {
			continue
		}
		switch {
		case best == "":
		case outcome.Priority < bestPriority:
		case outcome.Priority == bestPriority && outcome.EffectiveAction == ruleActionBlock:
		default:
			continue
		}
		best = outcome.EffectiveAction
		bestPriority = outcome.Priority
	}
	return best
}

func ruleConditionsMatch(conditions ruleConditions, context runtimeRuleContext) bool {
	if len(conditions.Applications) > 0 && !containsFold(conditions.Applications, context.ApplicationID) {
		return false
	}
	if len(conditions.Roles) > 0 && !intersectsFold(conditions.Roles, context.Roles) {
		return false
	}
	if len(conditions.DataTypes) > 0 {
		matched := false
		for _, dataType := range conditions.DataTypes {
			switch dataType {
			case "api_key":
				matched = matched || policyAPIKeyPattern.MatchString(context.Text)
			case "ssn":
				matched = matched || policySSNPattern.MatchString(context.Text)
			case "credit_card":
				matched = matched || policyCardPattern.MatchString(context.Text)
			case "prompt_injection":
				matched = matched || policyInjectionPattern.MatchString(context.Text)
			}
		}
		if !matched {
			return false
		}
	}
	if len(conditions.Keywords) > 0 {
		lower := strings.ToLower(context.Text)
		matched := false
		for _, keyword := range conditions.Keywords {
			matched = matched || strings.Contains(lower, strings.ToLower(keyword))
		}
		if !matched {
			return false
		}
	}
	return !conditionsEmpty(conditions)
}

func containsFold(values []string, wanted string) bool {
	for _, value := range values {
		if strings.EqualFold(value, wanted) {
			return true
		}
	}
	return false
}

func intersectsFold(left, right []string) bool {
	for _, a := range left {
		if containsFold(right, a) {
			return true
		}
	}
	return false
}

func (s *demoServer) handlePolicyRuleTest(w http.ResponseWriter, r *http.Request, tenantID string) {
	var request struct {
		RuleID        string   `json:"rule_id"`
		ApplicationID string   `json:"application_id"`
		Roles         []string `json:"roles"`
		Sample        string   `json:"sample"`
	}
	if err := decodeRequestJSON(r, &request); err != nil || len(request.Sample) > 4096 || !validPolicyIdentifier(request.RuleID, 128) {
		writePolicyError(w, r, fmt.Errorf("%w: safe sample must be at most 4096 bytes", errInvalidPolicyMutation))
		return
	}
	snapshot, err := s.rt.policyStore.Snapshot(r.Context(), tenantID)
	if err != nil {
		writePolicyError(w, r, err)
		return
	}
	copy, err := cloneTenantPolicyDocument(snapshot.Document)
	if err != nil {
		writePolicyError(w, r, err)
		return
	}
	managedMatches := []string{}
	if _, _, managed := managedRuleDefinition(request.RuleID); managed {
		if managedRuleMatchesSample(request.RuleID, request.Sample) {
			managedMatches = append(managedMatches, request.RuleID)
		}
	} else {
		candidate, _ := findTenantRule(&copy, request.RuleID)
		if candidate == nil {
			writePolicyError(w, r, errPolicyVersionNotFound)
			return
		}
		if !candidate.Validation.Valid {
			writePolicyError(w, r, fmt.Errorf("%w: validate the Draft before testing it", errInvalidPolicyMutation))
			return
		}
		for i := range copy.Rules {
			if copy.Rules[i].ID != request.RuleID {
				copy.Rules[i].Status = ruleStatusDisabled
			} else {
				copy.Rules[i].Status = ruleStatusActive
			}
		}
	}
	outcomes := evaluatePolicyRules(copy, runtimeRuleContext{ApplicationID: request.ApplicationID, Roles: request.Roles, Text: request.Sample, ManagedMatches: managedMatches})
	writeJSON(w, http.StatusOK, map[string]any{
		"matched": len(outcomes) > 0, "outcomes": outcomes,
		"effective_action": effectiveRuntimeRuleAction(outcomes),
		"notice":           "The sample was evaluated locally and was not retained or sent to an AI provider.",
	})
}

func managedRuleMatchesSample(id, sample string) bool {
	normalized, _, err := normalizer.Normalize(context.Background(), []byte(sample))
	if err != nil {
		return false
	}
	for _, match := range rules.NewEngine(builtin.MustLoad()).Match(context.Background(), normalized) {
		if match.RuleID == id {
			return true
		}
	}
	return false
}

func quotedKeywords(value string) []string {
	pattern := regexp.MustCompile(`["']([^"'\r\n]{2,128})["']`)
	matches := pattern.FindAllStringSubmatch(value, 20)
	out := make([]string, 0, len(matches))
	for _, match := range matches {
		out = append(out, match[1])
	}
	return uniquePolicyStrings(out)
}

type aiProposalResult struct {
	Rules          []tenantRule `json:"rules"`
	Interpretation string       `json:"interpretation"`
	Assumptions    []string     `json:"assumptions"`
	Clarifications []string     `json:"clarifications"`
}

func containsNaturalLanguagePhrase(text, phrase string) bool {
	phrase = strings.TrimSpace(strings.ReplaceAll(strings.ToLower(phrase), "_", " "))
	if phrase == "" {
		return false
	}
	pattern := `(?:^|[^a-z0-9])` + regexp.QuoteMeta(phrase) + `(?:$|[^a-z0-9])`
	return regexp.MustCompile(pattern).MatchString(strings.ToLower(text))
}

func containsPolicyRolePhrase(text, role string) bool {
	normalized := strings.TrimSpace(strings.ReplaceAll(strings.ToLower(role), "_", " "))
	if len([]rune(normalized)) > 2 {
		return containsNaturalLanguagePhrase(text, normalized)
	}
	// Short role names such as "it" and "hr" collide with ordinary prose.
	// Require an adjacent identity qualifier before treating them as scope.
	pattern := `(?:^|[^a-z0-9])` + regexp.QuoteMeta(normalized) + `\s+(?:users?|teams?|departments?|groups?|staff|employees?|roles?)(?:$|[^a-z0-9])`
	return regexp.MustCompile(pattern).MatchString(strings.ToLower(text))
}

func (s *demoServer) proposeRulesDeterministically(ctx context.Context, tenantID, instruction, owner, lang string) (aiProposalResult, error) {
	lower := strings.ToLower(instruction)
	positiveInstruction, exceptionInstruction := instruction, ""
	if location := regexp.MustCompile(`(?i)\bexcept\s+for\b`).FindStringIndex(instruction); location != nil {
		positiveInstruction = instruction[:location[0]]
		exceptionInstruction = instruction[location[1]:]
	}
	positiveLower := strings.ToLower(positiveInstruction)
	exceptionLower := strings.ToLower(exceptionInstruction)
	result := aiProposalResult{Assumptions: []string{}, Clarifications: []string{}}
	if policyAuthoringNegatesAction(positiveInstruction) {
		result.Clarifications = append(result.Clarifications, localizedPolicyAIClarification(lang, "State the intended positive Monitor or Block action; negated actions are not inferred."))
		return result, nil
	}
	actions := []ruleAction{}
	if policyAuthoringHasAnyPhrase(positiveInstruction, "monitor", "observe") {
		actions = append(actions, ruleActionMonitor)
	}
	if policyAuthoringHasAnyPhrase(positiveInstruction, "block", "deny", "stop") {
		actions = append(actions, ruleActionBlock)
	}
	if len(actions) == 0 {
		result.Clarifications = append(result.Clarifications, localizedPolicyAIClarification(lang, "Should matching requests be monitored or blocked?"))
		return result, nil
	}
	tools, err := s.policyTools(ctx, tenantID)
	if err != nil {
		return result, err
	}
	applications := []string{}
	if strings.Contains(positiveLower, "unapproved") || strings.Contains(positiveLower, "unsanctioned") {
		for _, tool := range tools {
			if tool.Category != "sanctioned" {
				applications = append(applications, tool.ID)
			}
		}
		result.Assumptions = append(result.Assumptions, localizedPolicyAIText(lang, "Unapproved services means every application currently classified as unsanctioned or blocked."))
	}
	for _, tool := range tools {
		if containsNaturalLanguagePhrase(positiveLower, tool.ID) || containsNaturalLanguagePhrase(positiveLower, tool.Name) ||
			containsNaturalLanguagePhrase(positiveLower, tool.Domain) {
			applications = append(applications, tool.ID)
		}
	}
	applications = uniquePolicyStrings(applications)
	mentionsApplicationScope := regexp.MustCompile(`(?i)\b(?:applications?|apps?|services?)\b`).MatchString(positiveInstruction)
	if mentionsApplicationScope && len(applications) == 0 {
		result.Clarifications = append(result.Clarifications, localizedPolicyAIClarification(lang, "Which configured application should represent the named service?"))
		return result, nil
	}
	roleNames := []string{}
	knownRoles := []string{}
	if s.rt != nil && s.rt.roleMgr != nil {
		s.rt.roleMgr.mu.RLock()
		for _, role := range s.rt.roleMgr.getRolesForTenant(tenantID) {
			knownRoles = append(knownRoles, role.Name)
			if containsPolicyRolePhrase(positiveLower, role.Name) {
				roleNames = append(roleNames, role.Name)
			}
		}
		s.rt.roleMgr.mu.RUnlock()
	}
	identityPhrase := regexp.MustCompile(`(?i)\b(?:by|for)\s+([a-z][a-z0-9 _-]{0,48}?)\s+(?:users?|teams?|departments?|groups?|staff|employees?)\b`).FindStringSubmatch(positiveInstruction)
	if len(identityPhrase) > 1 && len(roleNames) == 0 {
		identity := strings.ToLower(strings.TrimSpace(identityPhrase[1]))
		if identity != "all" && identity != "any" && identity != "every" {
			result.Clarifications = append(result.Clarifications, localizedPolicyAIClarification(lang, "Which configured role should represent the named users?"))
			return result, nil
		}
	}
	dataTypes := aiDataTypes(positiveLower)
	keywords := quotedKeywords(positiveInstruction)
	for _, keyword := range keywords {
		if !policyAuthoringTextIsSafe(keyword) {
			return result, fmt.Errorf("%w: quoted keywords must describe a pattern and cannot contain a real credential or identifier", errInvalidPolicyMutation)
		}
	}
	if len(applications)+len(roleNames)+len(dataTypes)+len(keywords) == 0 {
		result.Clarifications = append(result.Clarifications, localizedPolicyAIClarification(lang, "Which applications, roles, data types, or exact keywords should the rule match?"))
		return result, nil
	}
	if strings.Contains(lower, "except") && !strings.Contains(lower, "except for") {
		result.Clarifications = append(result.Clarifications, localizedPolicyAIClarification(lang, "Describe the exception as a role, application, data type, or exact quoted keyword."))
		return result, nil
	}
	if exceptionInstruction == "" && regexp.MustCompile(`(?i)\b(?:unless|excluding|other\s+than)\b`).MatchString(instruction) {
		result.Clarifications = append(result.Clarifications, localizedPolicyAIClarification(lang, "Describe the exception using 'except for' followed by a configured role, application, data type, or exact quoted keyword."))
		return result, nil
	}
	exceptions := ruleConditions{}
	if exceptionInstruction != "" {
		for _, tool := range tools {
			if containsNaturalLanguagePhrase(exceptionLower, tool.ID) || containsNaturalLanguagePhrase(exceptionLower, tool.Name) ||
				containsNaturalLanguagePhrase(exceptionLower, tool.Domain) {
				exceptions.Applications = append(exceptions.Applications, tool.ID)
			}
		}
		for _, role := range knownRoles {
			if containsPolicyRolePhrase(exceptionLower, role) {
				exceptions.Roles = append(exceptions.Roles, role)
			}
		}
		exceptionIdentity := regexp.MustCompile(`(?i)\b(?:by|for)?\s*([a-z][a-z0-9 _-]{0,48}?)\s+(?:users?|teams?|departments?|groups?|staff|employees?)\b`).FindStringSubmatch(exceptionInstruction)
		if len(exceptionIdentity) > 1 && len(exceptions.Roles) == 0 {
			identity := strings.ToLower(strings.TrimSpace(exceptionIdentity[1]))
			if identity != "all" && identity != "any" && identity != "every" {
				result.Clarifications = append(result.Clarifications, localizedPolicyAIClarification(lang, "Which configured role should be excluded?"))
				return result, nil
			}
		}
		if regexp.MustCompile(`(?i)\b(?:applications?|apps?|services?)\b`).MatchString(exceptionInstruction) && len(exceptions.Applications) == 0 {
			result.Clarifications = append(result.Clarifications, localizedPolicyAIClarification(lang, "Which configured application should be excluded?"))
			return result, nil
		}
		exceptions.DataTypes = aiDataTypes(exceptionLower)
		exceptions.Keywords = quotedKeywords(exceptionInstruction)
		for _, keyword := range exceptions.Keywords {
			if !policyAuthoringTextIsSafe(keyword) {
				return result, fmt.Errorf("%w: quoted exception keywords cannot contain a real credential or identifier", errInvalidPolicyMutation)
			}
		}
		if conditionsEmpty(exceptions) {
			result.Clarifications = append(result.Clarifications, localizedPolicyAIClarification(lang, "Which configured role, application, data type, or exact quoted keyword should be excluded?"))
			return result, nil
		}
	}
	if len(actions) == 2 && (!policyAuthoringHasCoordinatedActionShape(instruction) || len(dataTypes) == 0) {
		result.Clarifications = append(result.Clarifications, localizedPolicyAIClarification(lang, "Describe one shared Monitor scope and a narrower condition using 'Block the request if ...'."))
		return result, nil
	}
	now := time.Now().UTC()
	instructionHash := sha256.Sum256([]byte(instruction))
	createRule := func(action ruleAction, conditions ruleConditions, suffix string) tenantRule {
		name := aiRuleName(action, conditions, lang)
		if suffix != "" {
			name += " - " + localizedPolicyAIText(lang, suffix)
		}
		rule := tenantRule{
			ID: "rule_" + strings.ReplaceAll(uuid.NewString(), "-", ""), Version: 1,
			Name: name, Description: localizedPolicyAIText(lang, "AI-assisted proposal generated from the administrator's requirement."),
			Source: ruleSourceAI, Status: ruleStatusDraft, ConfiguredAction: action, Severity: "high",
			Conditions: conditions, Exceptions: exceptions, Owner: owner, CreatedAt: now, UpdatedAt: now,
		}
		rawRule, _ := json.Marshal(rule)
		ruleHash := sha256.Sum256(rawRule)
		rule.AI = &aiRuleProvenance{
			ProposalID:  "proposal_" + strings.ReplaceAll(uuid.NewString(), "-", ""),
			Instruction: "", InstructionHash: hex.EncodeToString(instructionHash[:]),
			Interpretation: fmt.Sprintf(localizedPolicyAIText(lang, "%s matching requests for the selected scope."), localizedPolicyAIText(lang, ruleActionLabel(action))),
			Assumptions:    append([]string(nil), result.Assumptions...), Clarifications: []string{},
			Generator: "wcf-constrained-authoring-v1", Model: "deterministic-phrase-parser", ProposalVersion: 1,
			OriginalRuleHash: hex.EncodeToString(ruleHash[:]),
		}
		return rule
	}
	baseConditions := ruleConditions{Applications: applications, Roles: roleNames, Keywords: keywords}
	if len(actions) == 2 && len(dataTypes) > 0 {
		result.Rules = append(result.Rules, createRule(ruleActionMonitor, baseConditions, "monitor scope"))
		blockConditions := baseConditions
		blockConditions.DataTypes = dataTypes
		result.Rules = append(result.Rules, createRule(ruleActionBlock, blockConditions, "block sensitive data"))
		result.Interpretation = localizedPolicyAIText(lang, "Create a coordinated Monitor rule for the requested scope and a narrower Block rule when the selected sensitive data is present. Block takes precedence when both match.")
	} else {
		baseConditions.DataTypes = dataTypes
		result.Rules = append(result.Rules, createRule(actions[len(actions)-1], baseConditions, ""))
		result.Interpretation = fmt.Sprintf(localizedPolicyAIText(lang, "Create one Draft rule that will %s matching requests after human review and activation."), localizedPolicyAIText(lang, string(actions[len(actions)-1])))
	}
	return result, nil
}

func aiDataTypes(lower string) []string {
	values := []string{}
	for _, item := range []struct{ value, label string }{
		{"api key", "api_key"}, {"api keys", "api_key"}, {"secret", "api_key"}, {"secrets", "api_key"},
		{"social security", "ssn"}, {"ssn", "ssn"}, {"ssns", "ssn"},
		{"credit card", "credit_card"}, {"credit cards", "credit_card"},
		{"prompt injection", "prompt_injection"}, {"prompt injections", "prompt_injection"},
	} {
		if containsNaturalLanguagePhrase(lower, item.value) {
			values = append(values, item.label)
		}
	}
	return uniquePolicyStrings(values)
}

func ruleActionLabel(action ruleAction) string {
	if action == ruleActionBlock {
		return "Block"
	}
	return "Monitor"
}

func aiRuleName(action ruleAction, conditions ruleConditions, lang string) string {
	name := localizedPolicyAIText(lang, ruleActionLabel(action)) + localizedPolicyAIText(lang, " matching AI requests")
	if len(conditions.DataTypes) > 0 {
		name = localizedPolicyAIText(lang, ruleActionLabel(action)) + " " + localizedPolicyAIText(lang, strings.ReplaceAll(conditions.DataTypes[0], "_", " "))
	}
	if len(conditions.Applications) == 1 {
		name += localizedPolicyAIText(lang, " on ") + conditions.Applications[0]
	} else if len(conditions.Applications) > 1 {
		name += localizedPolicyAIText(lang, " on selected applications")
	}
	if len(conditions.Roles) == 1 {
		name += localizedPolicyAIText(lang, " for ") + conditions.Roles[0]
	} else if len(conditions.Roles) > 1 {
		name += localizedPolicyAIText(lang, " for selected roles")
	}
	if len([]rune(name)) > 96 {
		name = string([]rune(name)[:96])
	}
	return name
}

func (s *demoServer) handlePolicyAIProposal(w http.ResponseWriter, r *http.Request, tenantID string) {
	r.Body = http.MaxBytesReader(w, r.Body, policyAuthoringMaxRequestBytes)
	var request struct {
		ExpectedRevision int64  `json:"expected_revision"`
		Instruction      string `json:"instruction"`
		Language         string `json:"lang,omitempty"`
	}
	if err := decodeRequestJSON(r, &request); err != nil || strings.TrimSpace(request.Instruction) == "" || len(request.Instruction) > 16<<10 {
		writePolicyError(w, r, fmt.Errorf("%w: instruction must contain 1 to 16384 bytes", errInvalidPolicyMutation), request.Language)
		return
	}
	if request.Language != "" && !supportedLanguage(request.Language) {
		writePolicyError(w, r, fmt.Errorf("%w: lang must be en, ru, es, or ar", errInvalidPolicyMutation))
		return
	}
	if request.Language == "en" {
		request.Language = ""
	}
	if replayed, event, ok, err := s.policyReplayForRequest(r, tenantID, request); err != nil {
		writePolicyError(w, r, err, request.Language)
		return
	} else if ok {
		ids, valid := policyAuditDetailStrings(event.Details["rule_ids"])
		if !valid {
			writePolicyError(w, r, errors.New("invalid AI proposal replay metadata"), request.Language)
			return
		}
		created := make([]*policyRuleDTO, 0, len(ids))
		all := s.buildPolicyRules(r.Context(), replayed)
		for _, id := range ids {
			rule := findRuleDTO(all, id)
			if rule == nil {
				writePolicyError(w, r, errors.New("AI proposal replay references a missing rule"), request.Language)
				return
			}
			created = append(created, rule)
		}
		writePolicyReplayHeaders(w, replayed, event)
		writeJSON(w, http.StatusCreated, map[string]any{
			"status": "proposal_created", "label": localizedPolicyAIText(request.Language, "AI-generated proposal - human review required"),
			"interpretation": event.Details["interpretation"], "assumptions": event.Details["assumptions"],
			"proposal_hash": event.Details["proposal_hash"], "generator": event.Details["generator"], "model": event.Details["model"],
			"rules": created, "revision": replayed.Revision, "version": replayed.Version,
		})
		return
	}
	principal, err := policyPrincipal(r)
	if err != nil {
		writePolicyError(w, r, err, request.Language)
		return
	}
	if request.ExpectedRevision < 1 || strings.TrimSpace(r.Header.Get("Idempotency-Key")) == "" {
		writePolicyError(w, r, errPolicyRevisionRequired, request.Language)
		return
	}
	key := strings.TrimSpace(r.Header.Get("Idempotency-Key"))
	if len(key) < 8 || len(key) > 128 || hasUnicodeControl(key) {
		writePolicyError(w, r, fmt.Errorf("%w: invalid idempotency key", errInvalidPolicyMutation), request.Language)
		return
	}
	snapshot, err := s.rt.policyStore.Snapshot(r.Context(), tenantID)
	if err != nil {
		writePolicyError(w, r, err, request.Language)
		return
	}
	if request.ExpectedRevision != snapshot.Revision {
		writePolicyError(w, r, &policyRevisionConflictError{Expected: request.ExpectedRevision, Current: snapshot.Revision}, request.Language)
		return
	}
	proposal, err := s.proposeRulesFromInstructionAt(r.Context(), tenantID, request.Instruction, actorAuditID(principal.ActorHMAC()), remoteIPOf(r), request.Language)
	if err != nil {
		writePolicyError(w, r, err, request.Language)
		return
	}
	if len(proposal.Clarifications) > 0 {
		writeJSON(w, http.StatusOK, map[string]any{
			"status": "clarification_required", "clarifications": proposal.Clarifications,
			"assumptions": proposal.Assumptions, "proposal": []any{},
		})
		return
	}
	retainedInstruction, instructionTruncated, err := retainPolicyAuthoringInstruction(
		request.Instruction,
		snapshot.Document.AIInstructionRetention,
	)
	if err != nil {
		writePolicyError(w, r, err, request.Language)
		return
	}
	instructionHash := sha256.Sum256([]byte(request.Instruction))
	for i := range proposal.Rules {
		if proposal.Rules[i].AI == nil {
			writePolicyError(w, r, fmt.Errorf("%w: AI proposal is missing provenance", errInvalidPolicyMutation), request.Language)
			return
		}
		proposal.Rules[i].AI.Instruction = retainedInstruction
		proposal.Rules[i].AI.InstructionHash = hex.EncodeToString(instructionHash[:])
		proposal.Rules[i].AI.InstructionRetention = snapshot.Document.AIInstructionRetention
		proposal.Rules[i].AI.InstructionTruncated = instructionTruncated
		normalized, normalizeErr := normalizeTenantRuleDraft(proposal.Rules[i])
		if normalizeErr != nil {
			writePolicyError(w, r, normalizeErr, request.Language)
			return
		}
		normalized.Validation = s.validateRuleForTenant(r.Context(), tenantID, normalized, append(snapshot.Document.Rules, proposal.Rules...))
		normalized.ApprovalRequired = normalized.ConfiguredAction == ruleActionBlock && (normalized.Severity == "critical" || len(normalized.Conditions.Applications) == 0)
		proposal.Rules[i] = normalized
	}
	proposalHash := hashPolicyAIProposal(proposal)
	ruleIDs := make([]string, 0, len(proposal.Rules))
	for _, rule := range proposal.Rules {
		ruleIDs = append(ruleIDs, rule.ID)
	}
	summary := fmt.Sprintf("Created %d AI-assisted rule proposal(s) as Draft for human review.", len(proposal.Rules))
	auditDetails := map[string]any{
		"instruction_hash":      hex.EncodeToString(instructionHash[:]),
		"instruction_retention": snapshot.Document.AIInstructionRetention,
		"instruction_truncated": instructionTruncated,
		"proposal_count":        len(proposal.Rules),
		"rule_ids":              ruleIDs,
		"interpretation":        proposal.Interpretation,
		"assumptions":           proposal.Assumptions,
		"proposal_hash":         proposalHash,
		"generator":             proposalGenerator(proposal),
		"model":                 proposalModel(proposal),
	}
	if retainedInstruction != "" {
		auditDetails["instruction"] = retainedInstruction
	}
	mutation, err := policyMutationForRequest(r, request.ExpectedRevision, "policy.ai_propose", "rules", "ai_rule_proposal", summary,
		auditDetails, request)
	if err != nil {
		writePolicyError(w, r, err, request.Language)
		return
	}
	next, event, err := s.rt.policyStore.Mutate(r.Context(), tenantID, mutation, func(document *tenantPolicyDocument) error {
		document.Rules = append(document.Rules, proposal.Rules...)
		return nil
	})
	if err != nil {
		writePolicyError(w, r, err, request.Language)
		return
	}
	created := make([]*policyRuleDTO, 0, len(proposal.Rules))
	allDTOs := s.buildPolicyRules(r.Context(), next)
	for _, rule := range proposal.Rules {
		created = append(created, findRuleDTO(allDTOs, rule.ID))
	}
	w.Header().Set("X-Correlation-ID", event.CorrelationID)
	writeJSON(w, http.StatusCreated, map[string]any{
		"status": "proposal_created", "label": localizedPolicyAIText(request.Language, "AI-generated proposal - human review required"),
		"interpretation": proposal.Interpretation, "assumptions": proposal.Assumptions,
		"proposal_hash": proposalHash, "generator": proposalGenerator(proposal), "model": proposalModel(proposal),
		"rules": created, "revision": next.Revision, "version": next.Version,
	})
}

func policyAuditDetailStrings(value any) ([]string, bool) {
	switch values := value.(type) {
	case []string:
		return append([]string(nil), values...), true
	case []any:
		out := make([]string, 0, len(values))
		for _, value := range values {
			text, ok := value.(string)
			if !ok {
				return nil, false
			}
			out = append(out, text)
		}
		return out, true
	default:
		return nil, false
	}
}
