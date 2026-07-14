package main

import (
	"io"
	"net/http"
	"sort"
	"strings"
	"sync"

	"github.com/aifw/aifw/internal/controlplane"
)

type policyStatusWriter struct {
	http.ResponseWriter
	status int
}

func (w *policyStatusWriter) WriteHeader(status int) {
	if w.status == 0 {
		w.status = status
	}
	w.ResponseWriter.WriteHeader(status)
}

func (w *policyStatusWriter) Write(body []byte) (int, error) {
	if w.status == 0 {
		w.status = http.StatusOK
	}
	return w.ResponseWriter.Write(body)
}

func (w *policyStatusWriter) ReadFrom(reader io.Reader) (int64, error) {
	if w.status == 0 {
		w.status = http.StatusOK
	}
	return io.Copy(w.ResponseWriter, reader)
}

// operationalMetrics is a bounded, process-local metric sink for the product
// workflows that need presentation and operator visibility. Labels are fixed
// enums; tenant IDs are keys in the protected snapshot API, never metric
// labels, so one tenant cannot enumerate another tenant's activity.
type operationalMetrics struct {
	mu sync.RWMutex

	enrollmentFailures map[string]uint64
	byTenant           map[string]*tenantOperationalMetrics
}

type tenantOperationalMetrics struct {
	PolicyPublicationFailures map[string]uint64 `json:"policy_publication_failures"`
	RuleMatches               map[string]uint64 `json:"rule_matches"`
	OverrideUsage             map[string]uint64 `json:"override_usage"`
}

type operationalMetricsSnapshot struct {
	Scope                     string            `json:"scope"`
	TenantID                  string            `json:"tenant_id"`
	EnrollmentFailures        map[string]uint64 `json:"enrollment_failures"`
	PolicyPublicationFailures map[string]uint64 `json:"policy_publication_failures"`
	RuleMatches               map[string]uint64 `json:"rule_matches"`
	OverrideUsage             map[string]uint64 `json:"override_usage"`
}

func newOperationalMetrics() *operationalMetrics {
	return &operationalMetrics{
		enrollmentFailures: map[string]uint64{},
		byTenant:           map[string]*tenantOperationalMetrics{},
	}
}

func (m *operationalMetrics) tenantLocked(tenantID string) *tenantOperationalMetrics {
	metrics := m.byTenant[tenantID]
	if metrics == nil {
		metrics = &tenantOperationalMetrics{
			PolicyPublicationFailures: map[string]uint64{},
			RuleMatches:               map[string]uint64{},
			OverrideUsage:             map[string]uint64{},
		}
		m.byTenant[tenantID] = metrics
	}
	return metrics
}

func (m *operationalMetrics) recordEnrollmentFailure(code string) {
	if m == nil {
		return
	}
	code = enrollmentMetricCode(code)
	m.mu.Lock()
	m.enrollmentFailures[code]++
	m.mu.Unlock()
}

func (m *operationalMetrics) recordPolicyPublicationFailure(tenantID string, status int) {
	if m == nil || tenantID == "" {
		return
	}
	code := policyPublicationMetricCode(status)
	m.mu.Lock()
	m.tenantLocked(tenantID).PolicyPublicationFailures[code]++
	m.mu.Unlock()
}

func (m *operationalMetrics) recordRuleOutcomes(tenantID string, outcomes []runtimeRuleOutcome) {
	if m == nil || tenantID == "" || len(outcomes) == 0 {
		return
	}
	m.mu.Lock()
	metrics := m.tenantLocked(tenantID)
	for _, outcome := range outcomes {
		switch outcome.Outcome {
		case string(ruleActionMonitor), string(ruleActionBlock):
			metrics.RuleMatches[outcome.Outcome]++
		}
	}
	m.mu.Unlock()
}

func (m *operationalMetrics) recordOverrideUsage(tenantID string, action ruleAction) {
	if m == nil || tenantID == "" {
		return
	}
	label := "removed"
	if action == ruleActionMonitor || action == ruleActionBlock {
		label = string(action)
	}
	m.mu.Lock()
	m.tenantLocked(tenantID).OverrideUsage[label]++
	m.mu.Unlock()
}

func (m *operationalMetrics) snapshot(tenantID string) operationalMetricsSnapshot {
	out := operationalMetricsSnapshot{
		Scope: "current_gateway_process", TenantID: tenantID,
		EnrollmentFailures:        map[string]uint64{},
		PolicyPublicationFailures: map[string]uint64{},
		RuleMatches:               map[string]uint64{"monitor": 0, "block": 0},
		OverrideUsage:             map[string]uint64{"monitor": 0, "block": 0, "removed": 0},
	}
	if m == nil {
		return out
	}
	m.mu.RLock()
	defer m.mu.RUnlock()
	copyMetricMap(out.EnrollmentFailures, m.enrollmentFailures)
	if tenant := m.byTenant[tenantID]; tenant != nil {
		copyMetricMap(out.PolicyPublicationFailures, tenant.PolicyPublicationFailures)
		copyMetricMap(out.RuleMatches, tenant.RuleMatches)
		copyMetricMap(out.OverrideUsage, tenant.OverrideUsage)
	}
	return out
}

func copyMetricMap(destination, source map[string]uint64) {
	for key, value := range source {
		destination[key] = value
	}
}

func enrollmentMetricCode(code string) string {
	switch strings.TrimSpace(code) {
	case "invalid_json", "invalid_request", "invalid_app_id", "invalid_device_id", "rate_limited",
		"unknown_app_id", "expired_invitation", "tenant_mismatch", "unsupported_client_version", "device_revoked", "registration_failed",
		"token_issue_failed", "enrollment_unavailable", "method_not_allowed":
		return strings.TrimSpace(code)
	default:
		return "other"
	}
}

func policyPublicationMetricCode(status int) string {
	switch status {
	case http.StatusConflict:
		return "conflict"
	case http.StatusPreconditionRequired:
		return "precondition"
	case http.StatusUnprocessableEntity, http.StatusBadRequest:
		return "validation"
	case http.StatusUnauthorized, http.StatusForbidden:
		return "authorization"
	case http.StatusServiceUnavailable, http.StatusGatewayTimeout:
		return "unavailable"
	default:
		if status >= 500 {
			return "internal"
		}
		return "other"
	}
}

func policyRequestPublishes(method, path string) bool {
	if method != http.MethodPost && method != http.MethodPut && method != http.MethodDelete {
		return false
	}
	path = strings.Trim(strings.TrimPrefix(path, "/api/admin/policy"), "/")
	if path == "" || path == "preview" || path == "rollback/preview" || path == "override/preview" ||
		path == "rules/preview" || path == "rules/bulk-preview" || path == "test" || strings.HasSuffix(path, "/preview") {
		return false
	}
	return true
}

func (r *demoRuntime) operationalMetrics() *operationalMetrics {
	if r == nil {
		return nil
	}
	r.metricsOnce.Do(func() {
		if r.metrics == nil {
			r.metrics = newOperationalMetrics()
		}
	})
	return r.metrics
}

func (s *demoServer) handleAdminOperationalMetrics(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "method not allowed"})
		return
	}
	principal, ok := controlplane.PrincipalFromContext(r.Context())
	if !ok || !principal.HasAnyRole("admin", "policy_admin") {
		writeJSON(w, http.StatusForbidden, map[string]string{"error": "administrator role required"})
		return
	}
	tenantID, err := policyTenantFromRequest(r)
	if err != nil {
		writePolicyError(w, r, err)
		return
	}
	if !principal.AllowsTenant(tenantID) {
		writeJSON(w, http.StatusForbidden, map[string]string{"error": "tenant forbidden"})
		return
	}
	writeJSON(w, http.StatusOK, s.rt.operationalMetrics().snapshot(tenantID))
}

// sortedMetricKeys is kept small and deterministic for contract tests and any
// future text exporter.
func sortedMetricKeys(values map[string]uint64) []string {
	keys := make([]string, 0, len(values))
	for key := range values {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	return keys
}
