package main

import (
	"net/http"
	"testing"
)

// createCustomRuleForPriority creates and activates a custom tenant rule at the
// starting revision and returns its id and the new head revision.
func createCustomRuleForPriority(t *testing.T, server *demoServer) (string, int64) {
	t.Helper()
	request := ruleWriteRequest{
		ExpectedRevision: 1, Name: "Monitor credentials", Action: ruleActionMonitor, Severity: "high",
		Conditions: ruleConditions{Applications: []string{"chatgpt"}, DataTypes: []string{"api_key"}}, SaveAs: "active",
	}
	request = confirmRuleWrite(t, server, request)
	created := performPolicyRequest(t, server, http.MethodPost, "/api/admin/policy/rules?tenant_id=acme", request, "priority-rule-create-0001")
	if created.Code != http.StatusCreated {
		t.Fatalf("create custom rule status=%d body=%s", created.Code, created.Body.String())
	}
	body := decodePolicyResponse[struct {
		Rule     *policyRuleDTO `json:"rule"`
		Revision int64          `json:"revision"`
	}](t, created)
	if body.Rule == nil {
		t.Fatalf("create custom rule returned no rule: %s", created.Body.String())
	}
	return body.Rule.ID, body.Revision
}

func rulePriorityFromSnapshot(t *testing.T, server *demoServer, id string) int {
	t.Helper()
	snapshot, err := server.rt.policyStore.Snapshot(t.Context(), "acme")
	if err != nil {
		t.Fatalf("snapshot: %v", err)
	}
	rule := findRuleDTO(server.buildPolicyRules(t.Context(), snapshot), id)
	if rule == nil {
		t.Fatalf("rule %q not found after priority update", id)
	}
	return rule.Priority
}

func TestRulePriorityWrite_CustomRulePersists(t *testing.T) {
	server := newPolicyManagementTestServer()
	id, revision := createCustomRuleForPriority(t, server)

	res := performPolicyRequest(t, server, http.MethodPost, "/api/admin/policy/rule-priority?tenant_id=acme",
		rulePriorityRequest{ExpectedRevision: revision, RuleID: id, Priority: 42}, "priority-custom-0001")
	if res.Code != http.StatusOK {
		t.Fatalf("set custom priority status=%d body=%s", res.Code, res.Body.String())
	}
	body := decodePolicyResponse[struct {
		Rule *policyRuleDTO `json:"rule"`
	}](t, res)
	if body.Rule == nil || body.Rule.Priority != 42 {
		t.Fatalf("response priority not persisted: %+v", body.Rule)
	}
	if got := rulePriorityFromSnapshot(t, server, id); got != 42 {
		t.Fatalf("re-fetched custom rule priority = %d, want 42", got)
	}
}

func TestRulePriorityWrite_ManagedRulePersists(t *testing.T) {
	server := newPolicyManagementTestServer()
	const id = "R-EN-PI-001"

	res := performPolicyRequest(t, server, http.MethodPost, "/api/admin/policy/rule-priority?tenant_id=acme",
		rulePriorityRequest{ExpectedRevision: 1, RuleID: id, Priority: 7}, "priority-managed-0001")
	if res.Code != http.StatusOK {
		t.Fatalf("set managed priority status=%d body=%s", res.Code, res.Body.String())
	}
	body := decodePolicyResponse[struct {
		Rule *policyRuleDTO `json:"rule"`
	}](t, res)
	if body.Rule == nil || body.Rule.Priority != 7 {
		t.Fatalf("response priority not persisted: %+v", body.Rule)
	}

	snapshot, err := server.rt.policyStore.Snapshot(t.Context(), "acme")
	if err != nil {
		t.Fatalf("snapshot: %v", err)
	}
	control, ok := snapshot.Document.ManagedRules[id]
	if !ok || control.Priority != 7 {
		t.Fatalf("managed rule control priority not persisted: ok=%v control=%+v", ok, control)
	}
	if got := rulePriorityFromSnapshot(t, server, id); got != 7 {
		t.Fatalf("re-fetched managed rule priority = %d, want 7", got)
	}
}

func TestRulePriorityWrite_RevisionConflict(t *testing.T) {
	server := newPolicyManagementTestServer()
	res := performPolicyRequest(t, server, http.MethodPost, "/api/admin/policy/rule-priority?tenant_id=acme",
		rulePriorityRequest{ExpectedRevision: 99, RuleID: "R-EN-PI-001", Priority: 5}, "priority-conflict-0001")
	if res.Code != http.StatusConflict {
		t.Fatalf("revision conflict status=%d body=%s", res.Code, res.Body.String())
	}
}

func TestRulePriorityWrite_RejectsNonPositivePriority(t *testing.T) {
	server := newPolicyManagementTestServer()
	res := performPolicyRequest(t, server, http.MethodPost, "/api/admin/policy/rule-priority?tenant_id=acme",
		rulePriorityRequest{ExpectedRevision: 1, RuleID: "R-EN-PI-001", Priority: 0}, "priority-invalid-0001")
	if res.Code != http.StatusUnprocessableEntity {
		t.Fatalf("non-positive priority status=%d body=%s", res.Code, res.Body.String())
	}
}
