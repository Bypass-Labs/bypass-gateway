package main

import (
	"net/http"
	"strings"
	"testing"

	"github.com/aifw/aifw/internal/catalog"
)

// newRoleScopeTestServer mirrors newPolicyManagementTestServer but binds a
// catalog with identity attributes so ABAC scope predicates compile.
func newRoleScopeTestServer(t *testing.T) *demoServer {
	t.Helper()
	cat, err := catalog.Load(t.Context(), strings.NewReader(`
catalog_version: 1
tenant: acme
identity_attributes:
  - key: group
    type: enum
    values: [SG-AI-AllUsers, SG-AI-Eng-Developers]
  - key: department
    type: string
topics:
  - id: mnpi
    description: Material non-public information.
  - id: legal_strategy
    description: Legal strategy.
  - id: competitor_pricing
    description: Competitor pricing.
`))
	if err != nil {
		t.Fatalf("load catalog: %v", err)
	}
	return &demoServer{rt: &demoRuntime{
		policyStore: NewPolicyLifecycleStore(),
		toolsStore:  NewToolsStore(),
		roleMgr:     &roleManager{roles: defaultTenantRoles(), cat: cat},
	}}
}

func confirmRoleScope(t *testing.T, server *demoServer, request roleScopeRequest) roleScopeRequest {
	t.Helper()
	res := performPolicyRequest(t, server, http.MethodPost, "/api/admin/policy/role-scope/preview?tenant_id=acme", request, "")
	if res.Code != http.StatusOK {
		t.Fatalf("role-scope preview status=%d body=%s", res.Code, res.Body.String())
	}
	request.PreviewHash = decodePolicyResponse[roleScopePreviewResponse](t, res).PreviewHash
	return request
}

func roleScopeWhen(t *testing.T, server *demoServer, tenantID, name string) string {
	t.Helper()
	role := findRoleScopeRole(server.rt.roleMgr, tenantID, name)
	if role == nil {
		t.Fatalf("role %q not found", name)
	}
	return role.When
}

func TestRoleScopePreviewHappyPath(t *testing.T) {
	server := newRoleScopeTestServer(t)
	res := performPolicyRequest(t, server, http.MethodPost, "/api/admin/policy/role-scope/preview?tenant_id=acme",
		roleScopeRequest{Role: "finance", When: `identity.attributes.group == "SG-AI-AllUsers"`, ExpectedRevision: 1}, "")
	if res.Code != http.StatusOK {
		t.Fatalf("status=%d body=%s", res.Code, res.Body.String())
	}
	preview := decodePolicyResponse[roleScopePreviewResponse](t, res)
	if preview.PreviewHash == "" {
		t.Fatal("preview_hash is empty")
	}
	if preview.Revision != 1 || preview.Role != "finance" {
		t.Fatalf("unexpected preview identity: %+v", preview)
	}
	if preview.BeforeWhen != "" || preview.AfterWhen != `identity.attributes.group == "SG-AI-AllUsers"` {
		t.Fatalf("unexpected before/after: %+v", preview)
	}
}

func TestRoleScopePreviewInvalidPredicate(t *testing.T) {
	server := newRoleScopeTestServer(t)
	for name, when := range map[string]string{
		"truncated":         `identity.attributes.group ==`,
		"unknown attribute": `identity.attributes.cost_center == "cc-1"`,
		"not a predicate":   `hello world`,
	} {
		t.Run(name, func(t *testing.T) {
			res := performPolicyRequest(t, server, http.MethodPost, "/api/admin/policy/role-scope/preview?tenant_id=acme",
				roleScopeRequest{Role: "finance", When: when, ExpectedRevision: 1}, "")
			if res.Code != http.StatusBadRequest {
				t.Fatalf("status=%d body=%s", res.Code, res.Body.String())
			}
		})
	}
}

func TestRoleScopePreviewUnknownRole(t *testing.T) {
	server := newRoleScopeTestServer(t)
	res := performPolicyRequest(t, server, http.MethodPost, "/api/admin/policy/role-scope/preview?tenant_id=acme",
		roleScopeRequest{Role: "no_such_role", When: "", ExpectedRevision: 1}, "")
	if res.Code != http.StatusNotFound {
		t.Fatalf("status=%d body=%s", res.Code, res.Body.String())
	}
}

func TestRoleScopePreviewStaleRevision(t *testing.T) {
	server := newRoleScopeTestServer(t)
	res := performPolicyRequest(t, server, http.MethodPost, "/api/admin/policy/role-scope/preview?tenant_id=acme",
		roleScopeRequest{Role: "finance", When: "", ExpectedRevision: 99}, "")
	if res.Code != http.StatusConflict {
		t.Fatalf("status=%d body=%s", res.Code, res.Body.String())
	}
	body := decodePolicyResponse[map[string]any](t, res)
	if body["code"] != "policy_version_conflict" {
		t.Fatalf("unexpected conflict body: %v", body)
	}
}

func TestRoleScopeCommitRequiresPreviewHash(t *testing.T) {
	server := newRoleScopeTestServer(t)
	request := roleScopeRequest{
		Role: "finance", When: `identity.attributes.group == "SG-AI-AllUsers"`,
		ExpectedRevision: 1, IdempotencyKey: "role-scope-no-hash-01",
	}
	res := performPolicyRequest(t, server, http.MethodPut, "/api/admin/policy/role-scope?tenant_id=acme", request, "")
	if res.Code != http.StatusPreconditionRequired {
		t.Fatalf("missing hash status=%d body=%s", res.Code, res.Body.String())
	}
	request.PreviewHash = strings.Repeat("0", 64)
	res = performPolicyRequest(t, server, http.MethodPut, "/api/admin/policy/role-scope?tenant_id=acme", request, "")
	if res.Code != http.StatusPreconditionRequired {
		t.Fatalf("wrong hash status=%d body=%s", res.Code, res.Body.String())
	}
	if got := roleScopeWhen(t, server, "acme", "finance"); got != "" {
		t.Fatalf("rejected commits changed scope: %q", got)
	}
}

func TestRoleScopeCommitRequiresIdempotencyKey(t *testing.T) {
	server := newRoleScopeTestServer(t)
	request := confirmRoleScope(t, server, roleScopeRequest{
		Role: "finance", When: `identity.attributes.group == "SG-AI-AllUsers"`, ExpectedRevision: 1,
	})
	res := performPolicyRequest(t, server, http.MethodPut, "/api/admin/policy/role-scope?tenant_id=acme", request, "")
	if res.Code != http.StatusPreconditionRequired {
		t.Fatalf("status=%d body=%s", res.Code, res.Body.String())
	}
	body := decodePolicyResponse[map[string]any](t, res)
	if body["code"] != "policy_idempotency_key_required" {
		t.Fatalf("unexpected body: %v", body)
	}
}

func TestRoleScopeCommitHappyPath(t *testing.T) {
	server := newRoleScopeTestServer(t)
	request := confirmRoleScope(t, server, roleScopeRequest{
		Role: "finance", When: `identity.attributes.group == "SG-AI-AllUsers" || identity.sub == "a@b.c" && identity.sub != "x@y.z"`,
		ExpectedRevision: 1, IdempotencyKey: "role-scope-happy-0001",
	})
	res := performPolicyRequest(t, server, http.MethodPut, "/api/admin/policy/role-scope?tenant_id=acme", request, "")
	if res.Code != http.StatusOK {
		t.Fatalf("status=%d body=%s", res.Code, res.Body.String())
	}
	body := decodePolicyResponse[struct {
		Revision int64        `json:"revision"`
		Role     adminRoleDTO `json:"role"`
	}](t, res)
	if body.Revision != 2 {
		t.Fatalf("revision=%d, want 2", body.Revision)
	}
	if body.Role.Name != "finance" || body.Role.When != request.When {
		t.Fatalf("role dto mismatch: %+v", body.Role)
	}
	if got := roleScopeWhen(t, server, "acme", "finance"); got != request.When {
		t.Fatalf("stored when=%q, want %q", got, request.When)
	}
	events, err := server.rt.policyStore.History(t.Context(), "acme", 0, "")
	if err != nil {
		t.Fatal(err)
	}
	if len(events) != 2 {
		t.Fatalf("history events=%d, want 2 (initialize + role_scope)", len(events))
	}
	last := events[0]
	if last.Action != "policy.role_scope" || last.Target != "role:finance" {
		t.Fatalf("unexpected history event: %+v", last)
	}
	if last.Details["before_when"] != "" || last.Details["after_when"] != request.When || last.Details["preview_hash"] == "" {
		t.Fatalf("history details missing scope transition: %+v", last.Details)
	}
}

func TestRoleScopeCommitIdempotentReplay(t *testing.T) {
	server := newRoleScopeTestServer(t)
	request := confirmRoleScope(t, server, roleScopeRequest{
		Role: "finance", When: `identity.attributes.department == "sales"`,
		ExpectedRevision: 1, IdempotencyKey: "role-scope-replay-0001",
	})
	first := performPolicyRequest(t, server, http.MethodPut, "/api/admin/policy/role-scope?tenant_id=acme", request, "")
	if first.Code != http.StatusOK {
		t.Fatalf("first status=%d body=%s", first.Code, first.Body.String())
	}
	replay := performPolicyRequest(t, server, http.MethodPut, "/api/admin/policy/role-scope?tenant_id=acme", request, "")
	if replay.Code != http.StatusOK {
		t.Fatalf("replay status=%d body=%s", replay.Code, replay.Body.String())
	}
	if replay.Header().Get("Idempotency-Replayed") != "true" {
		t.Fatalf("replay missing Idempotency-Replayed header: %v", replay.Header())
	}
	firstBody := decodePolicyResponse[map[string]any](t, first)
	replayBody := decodePolicyResponse[map[string]any](t, replay)
	if firstBody["revision"] != replayBody["revision"] {
		t.Fatalf("replay revision %v != original %v", replayBody["revision"], firstBody["revision"])
	}
	events, err := server.rt.policyStore.History(t.Context(), "acme", 0, "")
	if err != nil {
		t.Fatal(err)
	}
	if len(events) != 2 {
		t.Fatalf("replay created a new revision: events=%d", len(events))
	}
}

func TestRoleScopeCommitEmptyWhenClearsScope(t *testing.T) {
	server := newRoleScopeTestServer(t)
	set := confirmRoleScope(t, server, roleScopeRequest{
		Role: "finance", When: `identity.attributes.group == "SG-AI-AllUsers"`,
		ExpectedRevision: 1, IdempotencyKey: "role-scope-set-000001",
	})
	if res := performPolicyRequest(t, server, http.MethodPut, "/api/admin/policy/role-scope?tenant_id=acme", set, ""); res.Code != http.StatusOK {
		t.Fatalf("set status=%d body=%s", res.Code, res.Body.String())
	}
	clearReq := confirmRoleScope(t, server, roleScopeRequest{
		Role: "finance", When: "", ExpectedRevision: 2, IdempotencyKey: "role-scope-clear-00001",
	})
	res := performPolicyRequest(t, server, http.MethodPut, "/api/admin/policy/role-scope?tenant_id=acme", clearReq, "")
	if res.Code != http.StatusOK {
		t.Fatalf("clear status=%d body=%s", res.Code, res.Body.String())
	}
	if got := roleScopeWhen(t, server, "acme", "finance"); got != "" {
		t.Fatalf("when=%q, want cleared", got)
	}
	body := decodePolicyResponse[struct {
		Revision int64        `json:"revision"`
		Role     adminRoleDTO `json:"role"`
	}](t, res)
	if body.Revision != 3 || body.Role.When != "" {
		t.Fatalf("unexpected clear response: %+v", body)
	}
}

func TestRoleScopeCommitStaleRevision(t *testing.T) {
	server := newRoleScopeTestServer(t)
	set := confirmRoleScope(t, server, roleScopeRequest{
		Role: "finance", When: `identity.attributes.group == "SG-AI-AllUsers"`,
		ExpectedRevision: 1, IdempotencyKey: "role-scope-stale-00001",
	})
	if res := performPolicyRequest(t, server, http.MethodPut, "/api/admin/policy/role-scope?tenant_id=acme", set, ""); res.Code != http.StatusOK {
		t.Fatalf("set status=%d body=%s", res.Code, res.Body.String())
	}
	// Head is now revision 2; a commit still pinned to revision 1 conflicts.
	stale := confirmRoleScopeStaleBody(t, server)
	res := performPolicyRequest(t, server, http.MethodPut, "/api/admin/policy/role-scope?tenant_id=acme", stale, "")
	if res.Code != http.StatusConflict {
		t.Fatalf("status=%d body=%s", res.Code, res.Body.String())
	}
}

// confirmRoleScopeStaleBody crafts a body pinned to an old revision. The
// preview hash is irrelevant: the revision conflict is checked first.
func confirmRoleScopeStaleBody(t *testing.T, server *demoServer) roleScopeRequest {
	t.Helper()
	return roleScopeRequest{
		Role: "finance", When: `identity.attributes.group == "SG-AI-Eng-Developers"`,
		ExpectedRevision: 1, PreviewHash: strings.Repeat("f", 64), IdempotencyKey: "role-scope-stale-00002",
	}
}

func TestRoleScopeViewerForbidden(t *testing.T) {
	server := newRoleScopeTestServer(t)
	request := roleScopeRequest{
		Role: "finance", When: "", ExpectedRevision: 1, IdempotencyKey: "role-scope-viewer-0001",
	}
	preview := performPolicyRequest(t, server, http.MethodPost, "/api/admin/policy/role-scope/preview?tenant_id=acme", request, "", "viewer")
	if preview.Code != http.StatusForbidden {
		t.Fatalf("viewer preview status=%d body=%s", preview.Code, preview.Body.String())
	}
	commit := performPolicyRequest(t, server, http.MethodPut, "/api/admin/policy/role-scope?tenant_id=acme", request, "", "viewer")
	if commit.Code != http.StatusForbidden {
		t.Fatalf("viewer commit status=%d body=%s", commit.Code, commit.Body.String())
	}
	body := decodePolicyResponse[map[string]any](t, commit)
	if body["code"] != "policy_role_required" {
		t.Fatalf("unexpected viewer body: %v", body)
	}
}

func TestRoleScopePolicyAdminAllowed(t *testing.T) {
	server := newRoleScopeTestServer(t)
	res := performPolicyRequest(t, server, http.MethodPost, "/api/admin/policy/role-scope/preview?tenant_id=acme",
		roleScopeRequest{Role: "finance", When: "", ExpectedRevision: 1}, "", "policy_admin")
	if res.Code != http.StatusOK {
		t.Fatalf("policy_admin preview status=%d body=%s", res.Code, res.Body.String())
	}
}
