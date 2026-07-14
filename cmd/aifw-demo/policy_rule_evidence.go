package main

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"
)

const gatewayPolicyEvidenceTrust = "gateway_evaluated_policy"

type durableRuleEvidencePage struct {
	Events      []UsageEvent
	Total       int
	WindowStart time.Time
}

func queryDurableRuleEvidence(ctx context.Context, db *sql.DB, tenantID, ruleID string, limit, offset int) (durableRuleEvidencePage, error) {
	if db == nil {
		return durableRuleEvidencePage{}, errors.New("durable rule evidence store is unavailable")
	}
	windowStart := time.Now().UTC().Add(-ruleTelemetryWindow)
	queryCtx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	tx, err := db.BeginTx(queryCtx, &sql.TxOptions{Isolation: sql.LevelRepeatableRead, ReadOnly: true})
	if err != nil {
		return durableRuleEvidencePage{}, fmt.Errorf("begin durable rule evidence snapshot: %w", err)
	}
	defer func() { _ = tx.Rollback() }()

	const uniqueEvidence = `WITH unique_evidence AS (
		SELECT DISTINCT ON (source, request_id, rule_id)
		       source, request_id, device_id, policy_version, catalog_version, bundle_version,
		       rule_id, rule_version, configured_action, effective_action,
		       outcome, override_applied, evidence_trust, observed_at, model
		FROM demo.durable_policy_rule_evidence
		WHERE tenant_id = $1 AND rule_id = $2 AND observed_at >= $3
		ORDER BY source, request_id, rule_id, observed_at DESC
	)`
	var total int
	if err := tx.QueryRowContext(queryCtx, uniqueEvidence+` SELECT count(*) FROM unique_evidence`, tenantID, ruleID, windowStart).Scan(&total); err != nil {
		return durableRuleEvidencePage{}, fmt.Errorf("count durable rule evidence: %w", err)
	}
	rows, err := tx.QueryContext(queryCtx, uniqueEvidence+`
		SELECT source, request_id::text, device_id, policy_version, catalog_version, bundle_version,
		       rule_id, rule_version, configured_action, effective_action,
		       outcome, override_applied, evidence_trust, observed_at, model
		FROM unique_evidence
		ORDER BY observed_at DESC, source, request_id
		LIMIT $4 OFFSET $5`, tenantID, ruleID, windowStart, limit, offset)
	if err != nil {
		return durableRuleEvidencePage{}, fmt.Errorf("query durable rule evidence: %w", err)
	}
	defer rows.Close()

	events := make([]UsageEvent, 0, min(limit, total))
	for rows.Next() {
		var (
			source, requestID, policyVersion, evidenceRuleID        string
			ruleVersion, configuredAction, effectiveAction, outcome string
			evidenceTrust                                           string
			deviceID, catalogVersion, bundleVersion, model          sql.NullString
			overrideApplied                                         bool
			observedAt                                              time.Time
		)
		if err := rows.Scan(
			&source, &requestID, &deviceID, &policyVersion, &catalogVersion, &bundleVersion,
			&evidenceRuleID, &ruleVersion, &configuredAction, &effectiveAction,
			&outcome, &overrideApplied, &evidenceTrust, &observedAt, &model,
		); err != nil {
			return durableRuleEvidencePage{}, fmt.Errorf("scan durable rule evidence: %w", err)
		}
		if evidenceTrust != gatewayPolicyEvidenceTrust && evidenceTrust != verifiedPolicyEvidenceTrust {
			return durableRuleEvidencePage{}, fmt.Errorf("unsupported durable rule evidence trust %q", evidenceTrust)
		}
		events = append(events, UsageEvent{
			RequestID: requestID, DeviceID: deviceID.String, TenantID: tenantID,
			Timestamp: observedAt.UTC(), Provider: ruleEvidenceProvider(source, bundleVersion.String),
			Model: model.String, Verdict: outcome, Detection: source,
			MatchedRules: []string{evidenceRuleID}, PolicyVersion: policyVersion,
			CatalogVersion: catalogVersion.String, BundleVersion: bundleVersion.String,
			RuleOutcomes: []runtimeRuleOutcome{{
				RuleID: evidenceRuleID, RuleVersion: ruleVersion,
				ConfiguredAction: ruleAction(configuredAction), EffectiveAction: ruleAction(effectiveAction),
				Outcome: outcome, OverrideApplied: overrideApplied,
			}},
			EvidenceTrust: evidenceTrust,
		})
	}
	if err := rows.Err(); err != nil {
		return durableRuleEvidencePage{}, fmt.Errorf("read durable rule evidence: %w", err)
	}
	if err := tx.Commit(); err != nil {
		return durableRuleEvidencePage{}, fmt.Errorf("commit durable rule evidence snapshot: %w", err)
	}
	return durableRuleEvidencePage{Events: events, Total: total, WindowStart: windowStart}, nil
}

func ruleEvidenceProvider(source, bundleVersion string) string {
	if source == "gateway" {
		return "Gateway"
	}
	if strings.HasPrefix(bundleVersion, evidenceSurfaceSB+"_") {
		return "Browser sensor"
	}
	return "Desktop client"
}

func (s *demoServer) handlePolicyRuleEvidence(w http.ResponseWriter, r *http.Request, tenantID string) {
	ruleID := strings.TrimSpace(r.URL.Query().Get("rule_id"))
	if !validPolicyIdentifier(ruleID, 128) {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "valid rule_id is required"})
		return
	}
	limit := 50
	if raw := r.URL.Query().Get("limit"); raw != "" {
		value, err := strconv.Atoi(raw)
		if err != nil || value < 1 || value > 500 {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "limit must be between 1 and 500"})
			return
		}
		limit = value
	}
	offset := 0
	if raw := r.URL.Query().Get("offset"); raw != "" {
		value, err := strconv.Atoi(raw)
		if err != nil || value < 0 {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "offset must be a non-negative integer"})
			return
		}
		offset = value
	}
	if s.rt == nil || s.rt.demoDB == nil || s.rt.demoDB.db == nil {
		writeJSON(w, http.StatusServiceUnavailable, map[string]string{
			"error": "durable policy evidence unavailable", "code": "policy_evidence_unavailable",
		})
		return
	}
	page, err := queryDurableRuleEvidence(r.Context(), s.rt.demoDB.db, tenantID, ruleID, limit, offset)
	if err != nil {
		s.logRuleTelemetryUnavailable(tenantID, err)
		writeJSON(w, http.StatusServiceUnavailable, map[string]string{
			"error": "durable policy evidence unavailable", "code": "policy_evidence_unavailable",
		})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"events": page.Events, "total": len(page.Events), "matched_total": page.Total, "all_total": page.Total,
		"history_scope": ruleTelemetryScope, "window_days": ruleTelemetryDays,
		"window_started_at": page.WindowStart, "rule_id": ruleID,
		"filters": map[string]any{
			"providers": []string{}, "models": []string{}, "users": []string{},
			"verdicts": []string{}, "rule_outcomes": []string{},
		},
	})
}
