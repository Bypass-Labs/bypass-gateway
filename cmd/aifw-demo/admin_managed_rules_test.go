package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/aifw/aifw/internal/detection/rules/builtin"
)

func TestAdminManagedRulesReturnsSafeCompleteCatalog(t *testing.T) {
	srv := newMinimalServer(t)
	res := httptest.NewRecorder()
	srv.handleAdminManagedRules(res, httptest.NewRequest(http.MethodGet, "/api/admin/managed-rules", nil))

	if res.Code != http.StatusOK {
		t.Fatalf("status=%d body=%s", res.Code, res.Body.String())
	}
	if res.Header().Get("Deprecation") != "true" || !strings.Contains(res.Header().Get("Link"), "/api/admin/policy") {
		t.Fatalf("legacy catalog does not identify authoritative tenant-policy API: %v", res.Header())
	}
	if strings.Contains(res.Body.String(), `"pattern"`) || strings.Contains(res.Body.String(), `"all"`) {
		t.Fatalf("managed-rule response exposes detector internals: %s", res.Body.String())
	}
	if strings.Contains(res.Body.String(), "Per-rule overrides are not supported") {
		t.Fatalf("managed-rule response describes the retired action model: %s", res.Body.String())
	}

	var got []managedRuleDTO
	if err := json.Unmarshal(res.Body.Bytes(), &got); err != nil {
		t.Fatal(err)
	}
	ruleSet := builtin.MustLoad()
	if want := len(ruleSet.Rules) + len(ruleSet.Combos); len(got) != want {
		t.Fatalf("rules=%d want=%d", len(got), want)
	}

	seen := make(map[string]managedRuleDTO, len(got))
	for _, rule := range got {
		if rule.ID == "" || rule.Name == "" || rule.CategoryName == "" || rule.Purpose == "" ||
			rule.Detection == "" || rule.Scope == "" || rule.Version == "" || rule.Severity == "" {
			t.Fatalf("incomplete catalog metadata: %+v", rule)
		}
		if rule.Status != "catalog_default_active" || rule.OverrideStatus != "tenant_policy_configurable" {
			t.Fatalf("misleading rule lifecycle metadata: %+v", rule)
		}
		if len(rule.Exclusions) == 0 || len(rule.Limitations) == 0 || len(rule.TrafficSurfaces) == 0 || len(rule.SurfaceBehavior) == 0 {
			t.Fatalf("missing scope metadata for %s: %+v", rule.ID, rule)
		}
		if rule.ActionModel == "" || rule.ActivationImpact == "" || !strings.Contains(rule.ActionModel, "/api/admin/policy") {
			t.Fatalf("missing action metadata for %s: %+v", rule.ID, rule)
		}
		if rule.Telemetry.Available || rule.Telemetry.MatchCount != nil || rule.Telemetry.LastMatchAt != nil ||
			rule.Telemetry.EvidenceAvailable || !strings.Contains(rule.Telemetry.Notice, "/api/admin/policy") {
			t.Fatalf("catalog fabricated telemetry for %s: %+v", rule.ID, rule.Telemetry)
		}
		if rule.ReleaseNotes == nil || rule.ReleaseNotesNotice == "" {
			t.Fatalf("release metadata is ambiguous for %s: %+v", rule.ID, rule)
		}
		if _, duplicate := seen[rule.ID]; duplicate {
			t.Fatalf("duplicate rule id %q", rule.ID)
		}
		seen[rule.ID] = rule
	}

	if combo := seen["R-EN-COMBO-001"]; combo.Kind != "multi-signal" {
		t.Fatalf("combo rule missing from catalog: %+v", combo)
	}
	if failClosed := seen["R-EN-PI-001"]; !failClosed.FailClosed || failClosed.DefaultAction != "block" ||
		strings.Join(failClosed.SupportedActions, ",") != "monitor,block" || failClosed.OverrideStatus != "tenant_policy_configurable" ||
		!strings.Contains(failClosed.ActionModel, "not override locks") {
		t.Fatalf("fail-closed action metadata is incorrect: %+v", failClosed)
	}
	if evaluated := seen["R-EN-PE-001"]; evaluated.FailClosed || evaluated.DefaultAction != "block" ||
		strings.Join(evaluated.SupportedActions, ",") != "monitor,block" || evaluated.OverrideStatus != "tenant_policy_configurable" {
		t.Fatalf("evaluated action metadata is incorrect: %+v", evaluated)
	}
}

func TestAdminManagedRulesRejectsMutationMethods(t *testing.T) {
	srv := newMinimalServer(t)
	res := httptest.NewRecorder()
	srv.handleAdminManagedRules(res, httptest.NewRequest(http.MethodPost, "/api/admin/managed-rules", strings.NewReader(`{}`)))
	if res.Code != http.StatusMethodNotAllowed {
		t.Fatalf("status=%d want=%d", res.Code, http.StatusMethodNotAllowed)
	}
}
