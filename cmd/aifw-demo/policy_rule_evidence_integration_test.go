//go:build integration

package main

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/aifw/aifw/internal/store/migrate"
	"github.com/google/uuid"
)

func TestDurableRuleTelemetryAndDrilldownShareDeduplicatedWindow(t *testing.T) {
	store, db, tenantID := newPGPolicyLifecycleTestStore(t)
	snapshot, err := store.Snapshot(t.Context(), tenantID)
	if err != nil {
		t.Fatal(err)
	}
	const ruleID = "R-EN-PE-001"
	now := time.Now().UTC().Truncate(time.Microsecond)
	outcome := runtimeRuleOutcome{
		RuleID: ruleID, RuleVersion: "1", ConfiguredAction: ruleActionMonitor,
		EffectiveAction: ruleActionBlock, Outcome: "block", OverrideApplied: true,
	}
	outcomeJSON, err := json.Marshal([]runtimeRuleOutcome{outcome})
	if err != nil {
		t.Fatal(err)
	}
	insertGateway := func(observedAt time.Time) {
		t.Helper()
		if _, err := db.ExecContext(t.Context(), `INSERT INTO audit_records
			(id, ts, tenant, identity_hmac, auth_method, role, policy_version, catalog_version,
			 detection_verdict, detection_rules_matched, rule_outcomes, verdict, verdict_source,
			 verdict_reason_code, this_hash)
			VALUES ($1,$2,$3,$4,'api_key','analyst',$5,'pack-test','attack',$6,$7,'block','policy_rule','policy_rule_blocked',$8)`,
			uuid.NewString(), observedAt, tenantID, bytes.Repeat([]byte{1}, 32), snapshot.Version,
			[]string{ruleID}, outcomeJSON, bytes.Repeat([]byte{2}, 32)); err != nil {
			t.Fatal(err)
		}
	}
	insertGateway(now.Add(-2 * time.Hour))
	insertGateway(now.Add(-31 * 24 * time.Hour))
	clientRequestID := uuid.NewString()
	if _, err := db.ExecContext(t.Context(), `INSERT INTO demo.policy_rule_evidence
		(tenant_id, request_id, device_id, policy_version, bundle_version, rule_id, rule_version,
		 configured_action, effective_action, outcome, override_applied, evidence_trust, observed_at)
		VALUES ($1,$2,'device-evidence',$3,'pb_0123456789abcdef0123456789abcdef',$4,'1',
		        'monitor','block','block',true,'client_reported_policy_verified',$5)`,
		tenantID, clientRequestID, snapshot.Version, ruleID, now.Add(-time.Hour)); err != nil {
		t.Fatal(err)
	}

	server := &demoServer{rt: &demoRuntime{demoDB: &demoDB{db: db}}}
	telemetry := server.loadRuleTelemetry(t.Context(), tenantID)
	if !telemetry.Available {
		t.Fatalf("telemetry unavailable: %s", telemetry.Notice)
	}
	value := telemetry.Values[ruleID]
	if value.Count != 2 || value.Last == nil || !value.Last.Equal(now.Add(-time.Hour)) {
		t.Fatalf("deduplicated telemetry = %+v, want two recent durable sources", value)
	}
	zero := ruleTelemetryDTO(telemetry, telemetry.Values["R-EN-PI-002"])
	if !zero.Available || zero.MatchCount == nil || *zero.MatchCount != 0 || zero.EvidenceAvailable || zero.LastMatchAt != nil {
		t.Fatalf("reliable zero telemetry = %+v", zero)
	}

	page, err := queryDurableRuleEvidence(t.Context(), db, tenantID, ruleID, 50, 0)
	if err != nil {
		t.Fatal(err)
	}
	if page.Total != value.Count || len(page.Events) != value.Count {
		t.Fatalf("drilldown count = %d/%d, telemetry = %d", len(page.Events), page.Total, value.Count)
	}
	trust := map[string]bool{}
	for _, event := range page.Events {
		trust[event.EvidenceTrust] = true
		if len(event.RuleOutcomes) != 1 || event.RuleOutcomes[0] != outcome {
			t.Fatalf("drilldown outcome = %+v", event.RuleOutcomes)
		}
		if event.UserPrompt != "" || event.AIResponse != "" || event.Username != "" || event.Host != "" || event.Path != "" {
			t.Fatalf("durable rule evidence exposed content or user metadata: %+v", event)
		}
		switch event.EvidenceTrust {
		case gatewayPolicyEvidenceTrust:
			if event.CatalogVersion != "pack-test" || event.BundleVersion != "" {
				t.Fatalf("gateway evidence versions = catalog %q bundle %q", event.CatalogVersion, event.BundleVersion)
			}
		case verifiedPolicyEvidenceTrust:
			if event.CatalogVersion != "" || !strings.HasPrefix(event.BundleVersion, "pb_") {
				t.Fatalf("client evidence versions = catalog %q bundle %q", event.CatalogVersion, event.BundleVersion)
			}
		}
	}
	if !trust[gatewayPolicyEvidenceTrust] || !trust[verifiedPolicyEvidenceTrust] {
		t.Fatalf("drilldown evidence trust = %+v", trust)
	}
	if err := migrate.Down(t.Context(), db, 34); err == nil || !strings.Contains(err.Error(), "migration 35 downgrade refused") {
		t.Fatalf("migration downgrade error = %v", err)
	}
	version, err := migrate.CurrentVersion(t.Context(), db)
	if err != nil || version != 35 {
		t.Fatalf("version after refused downgrade = %d, %v", version, err)
	}
}
