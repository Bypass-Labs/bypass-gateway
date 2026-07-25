package main

import (
	"database/sql"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func newToolsHTTPTestServer(t *testing.T) (*demoServer, *OrgTokenSigner) {
	t.Helper()
	srv, signer := newControlPlaneTestServer(t)
	srv.rt.toolsStore = NewToolsStore()
	srv.rt.logger = slog.New(slog.NewTextHandler(io.Discard, nil))
	return srv, signer
}

func serveAdminTools(srv *demoServer, method, path, body, token string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(method, path, strings.NewReader(body))
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	if body != "" {
		req.Header.Set("Content-Type", "application/json")
	}
	res := httptest.NewRecorder()
	srv.http.Handler.ServeHTTP(res, req)
	return res
}

func TestAdminToolsAuthorizationValidationAndMutations(t *testing.T) {
	srv, signer := newToolsHTTPTestServer(t)
	admin := signControlPlaneToken(t, signer, "acme", "admin")
	viewer := signControlPlaneToken(t, signer, "acme", "viewer")

	for _, tc := range []struct {
		name  string
		path  string
		token string
		want  int
	}{
		{name: "unauthenticated", path: "/api/admin/tools?tenant_id=acme", want: http.StatusUnauthorized},
		// Viewers hold read (GET) access to their own tenant's admin state.
		{name: "viewer reads own tenant", path: "/api/admin/tools?tenant_id=acme", token: viewer, want: http.StatusOK},
		{name: "wrong tenant", path: "/api/admin/tools?tenant_id=globex", token: admin, want: http.StatusForbidden},
	} {
		t.Run(tc.name, func(t *testing.T) {
			res := serveAdminTools(srv, http.MethodGet, tc.path, "", tc.token)
			if res.Code != tc.want {
				t.Fatalf("status = %d, want %d: %s", res.Code, tc.want, res.Body.String())
			}
		})
	}

	create := serveAdminTools(srv, http.MethodPost, "/api/admin/tools?tenant_id=acme",
		`{"domain":" Example.COM. ","name":" Example   Assistant ","category":" SANCTIONED "}`, admin)
	if create.Code != http.StatusCreated {
		t.Fatalf("create status = %d: %s", create.Code, create.Body.String())
	}
	var created MonitoredTool
	if err := json.NewDecoder(create.Body).Decode(&created); err != nil {
		t.Fatal(err)
	}
	if created.Domain != "example.com" || created.Name != "Example Assistant" || created.Category != "sanctioned" ||
		created.AddedBy != "admin@example.com" || created.TenantID != "acme" || created.ID == "" {
		t.Fatalf("created tool = %+v", created)
	}

	list := serveAdminTools(srv, http.MethodGet, "/api/admin/tools?tenant_id=acme", "", admin)
	if list.Code != http.StatusOK {
		t.Fatalf("list status = %d: %s", list.Code, list.Body.String())
	}
	var listed struct {
		Tools []MonitoredTool `json:"tools"`
		Total int             `json:"total"`
	}
	if err := json.NewDecoder(list.Body).Decode(&listed); err != nil {
		t.Fatal(err)
	}
	if listed.Total != len(builtinTools)+1 || len(listed.Tools) != listed.Total {
		t.Fatalf("listed tools = %d/%d", len(listed.Tools), listed.Total)
	}

	for _, tc := range []struct {
		name string
		body string
		want int
	}{
		{name: "normalized duplicate", body: `{"domain":"EXAMPLE.COM","name":"duplicate"}`, want: http.StatusConflict},
		{name: "built-in duplicate", body: `{"domain":"chatgpt.com","name":"shadow"}`, want: http.StatusConflict},
		{name: "url not domain", body: `{"domain":"https://new.example/path"}`, want: http.StatusBadRequest},
		{name: "invalid category", body: `{"domain":"new.example","category":"trusted"}`, want: http.StatusBadRequest},
		{name: "unknown field", body: `{"domain":"new.example","typo":true}`, want: http.StatusBadRequest},
		{name: "trailing json", body: `{"domain":"new.example"}{"domain":"other.example"}`, want: http.StatusBadRequest},
	} {
		t.Run(tc.name, func(t *testing.T) {
			res := serveAdminTools(srv, http.MethodPost, "/api/admin/tools?tenant_id=acme", tc.body, admin)
			if res.Code != tc.want {
				t.Fatalf("status = %d, want %d: %s", res.Code, tc.want, res.Body.String())
			}
		})
	}

	overrideBuiltin := serveAdminTools(srv, http.MethodPut, "/api/admin/tools?tenant_id=acme",
		`{"id":"chatgpt","category":"blocked"}`, admin)
	if overrideBuiltin.Code != http.StatusOK {
		t.Fatalf("override built-in status = %d: %s", overrideBuiltin.Code, overrideBuiltin.Body.String())
	}
	var overridden MonitoredTool
	if err := json.NewDecoder(overrideBuiltin.Body).Decode(&overridden); err != nil {
		t.Fatal(err)
	}
	if overridden.ID != "chatgpt" || overridden.Domain != "chatgpt.com" || overridden.Name != "ChatGPT" ||
		overridden.Category != "blocked" || overridden.DefaultCategory != "sanctioned" || !overridden.IsOverridden {
		t.Fatalf("overridden built-in response = %+v", overridden)
	}
	otherTenant, err := srv.rt.toolsStore.List(t.Context(), "globex")
	if err != nil {
		t.Fatal(err)
	}
	if otherTenant[0].Category != "sanctioned" || otherTenant[0].IsOverridden {
		t.Fatalf("built-in override leaked into globex: %+v", otherTenant[0])
	}
	immutableBuiltin := serveAdminTools(srv, http.MethodPut, "/api/admin/tools?tenant_id=acme",
		`{"id":"chatgpt","name":"Renamed"}`, admin)
	if immutableBuiltin.Code != http.StatusConflict {
		t.Fatalf("rename built-in status = %d: %s", immutableBuiltin.Code, immutableBuiltin.Body.String())
	}
	deleteBuiltin := serveAdminTools(srv, http.MethodDelete, "/api/admin/tools?tenant_id=acme&id=chatgpt", "", admin)
	if deleteBuiltin.Code != http.StatusConflict {
		t.Fatalf("delete built-in status = %d: %s", deleteBuiltin.Code, deleteBuiltin.Body.String())
	}

	categoryOnly := serveAdminTools(srv, http.MethodPut, "/api/admin/tools?tenant_id=acme",
		`{"id":"`+created.ID+`","category":"unsanctioned"}`, admin)
	if categoryOnly.Code != http.StatusOK {
		t.Fatalf("category-only patch status = %d: %s", categoryOnly.Code, categoryOnly.Body.String())
	}
	var categoryPatched MonitoredTool
	if err := json.NewDecoder(categoryOnly.Body).Decode(&categoryPatched); err != nil {
		t.Fatal(err)
	}
	if categoryPatched.Domain != created.Domain || categoryPatched.Name != created.Name || categoryPatched.Category != "unsanctioned" {
		t.Fatalf("category-only patch changed unrelated fields: %+v", categoryPatched)
	}

	patch := serveAdminTools(srv, http.MethodPut, "/api/admin/tools?tenant_id=acme",
		`{"id":"`+created.ID+`","domain":" Updated.Example. ","name":" Updated   Assistant ","category":"blocked"}`, admin)
	if patch.Code != http.StatusOK {
		t.Fatalf("patch status = %d: %s", patch.Code, patch.Body.String())
	}
	var patched MonitoredTool
	if err := json.NewDecoder(patch.Body).Decode(&patched); err != nil {
		t.Fatal(err)
	}
	if patched.ID != created.ID || patched.Domain != "updated.example" || patched.Name != "Updated Assistant" ||
		patched.Category != "blocked" || patched.AddedBy != created.AddedBy || !patched.AddedAt.Equal(created.AddedAt) {
		t.Fatalf("patched tool = %+v", patched)
	}
	otherTenant, err = srv.rt.toolsStore.List(t.Context(), "globex")
	if err != nil {
		t.Fatal(err)
	}
	if len(otherTenant) != len(builtinTools) {
		t.Fatalf("acme custom tool leaked into globex: %+v", otherTenant)
	}

	occupied := serveAdminTools(srv, http.MethodPost, "/api/admin/tools?tenant_id=acme",
		`{"domain":"occupied.example","name":"Occupied"}`, admin)
	if occupied.Code != http.StatusCreated {
		t.Fatalf("create occupied status = %d: %s", occupied.Code, occupied.Body.String())
	}
	conflict := serveAdminTools(srv, http.MethodPut, "/api/admin/tools?tenant_id=acme",
		`{"id":"`+created.ID+`","domain":"OCCUPIED.EXAMPLE"}`, admin)
	if conflict.Code != http.StatusConflict {
		t.Fatalf("conflicting patch status = %d: %s", conflict.Code, conflict.Body.String())
	}
	for _, tc := range []struct {
		name string
		body string
	}{
		{name: "empty update", body: `{"id":"` + created.ID + `"}`},
		{name: "unknown update field", body: `{"id":"` + created.ID + `","typo":"blocked"}`},
		{name: "trailing update json", body: `{"id":"` + created.ID + `","category":"blocked"}{}`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			res := serveAdminTools(srv, http.MethodPut, "/api/admin/tools?tenant_id=acme", tc.body, admin)
			if res.Code != http.StatusBadRequest {
				t.Fatalf("status = %d, want %d: %s", res.Code, http.StatusBadRequest, res.Body.String())
			}
		})
	}
	resetBuiltin := serveAdminTools(srv, http.MethodPut, "/api/admin/tools?tenant_id=acme",
		`{"id":"chatgpt","category":"sanctioned"}`, admin)
	if resetBuiltin.Code != http.StatusOK {
		t.Fatalf("reset built-in status = %d: %s", resetBuiltin.Code, resetBuiltin.Body.String())
	}
	var reset MonitoredTool
	if err := json.NewDecoder(resetBuiltin.Body).Decode(&reset); err != nil {
		t.Fatal(err)
	}
	if reset.Category != "sanctioned" || reset.IsOverridden {
		t.Fatalf("reset built-in response = %+v", reset)
	}

	remove := serveAdminTools(srv, http.MethodDelete,
		"/api/admin/tools?tenant_id=acme&id="+created.ID, "", admin)
	if remove.Code != http.StatusOK {
		t.Fatalf("remove status = %d: %s", remove.Code, remove.Body.String())
	}
	removeAgain := serveAdminTools(srv, http.MethodDelete,
		"/api/admin/tools?tenant_id=acme&id="+created.ID, "", admin)
	if removeAgain.Code != http.StatusNotFound {
		t.Fatalf("second remove status = %d: %s", removeAgain.Code, removeAgain.Body.String())
	}
}

func TestAdminToolsReferencedApplicationAllowsIdempotentDomainUpdateOnly(t *testing.T) {
	srv, signer := newToolsHTTPTestServer(t)
	admin := signControlPlaneToken(t, signer, "acme", "admin")
	srv.rt.policyStore = NewPolicyLifecycleStore()

	createdResponse := serveAdminTools(srv, http.MethodPost, "/api/admin/tools?tenant_id=acme",
		`{"domain":"referenced.example","name":"Original","category":"sanctioned"}`, admin)
	if createdResponse.Code != http.StatusCreated {
		t.Fatalf("create status = %d: %s", createdResponse.Code, createdResponse.Body.String())
	}
	var created MonitoredTool
	if err := json.NewDecoder(createdResponse.Body).Decode(&created); err != nil {
		t.Fatal(err)
	}
	snapshot, err := srv.rt.policyStore.Snapshot(t.Context(), "acme")
	if err != nil {
		t.Fatal(err)
	}
	mutation := testPolicyMutation(snapshot.Revision, "referenced-tool-0001", "policy.application_change")
	_, _, err = srv.rt.policyStore.Mutate(t.Context(), "acme", mutation, func(document *tenantPolicyDocument) error {
		now := time.Now().UTC()
		document.Rules = append(document.Rules, tenantRule{
			ID: "rule_referencing_tool", Version: 1, Name: "Application-scoped rule",
			Source: ruleSourceManual, Status: ruleStatusDraft, ConfiguredAction: ruleActionMonitor,
			Severity: "medium", Conditions: ruleConditions{Applications: []string{created.ID}},
			Exceptions: ruleConditions{Applications: []string{created.ID}},
			CreatedAt:  now, UpdatedAt: now,
		})
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}

	idempotent := serveAdminTools(srv, http.MethodPut, "/api/admin/tools?tenant_id=acme",
		`{"id":"`+created.ID+`","domain":" Referenced.Example. ","name":"Renamed","category":"blocked"}`, admin)
	if idempotent.Code != http.StatusOK {
		t.Fatalf("idempotent domain status = %d: %s", idempotent.Code, idempotent.Body.String())
	}
	var updated MonitoredTool
	if err := json.NewDecoder(idempotent.Body).Decode(&updated); err != nil {
		t.Fatal(err)
	}
	if updated.Domain != "referenced.example" || updated.Name != "Renamed" || updated.Category != "blocked" {
		t.Fatalf("updated tool = %+v", updated)
	}

	changed := serveAdminTools(srv, http.MethodPut, "/api/admin/tools?tenant_id=acme",
		`{"id":"`+created.ID+`","domain":"changed.example"}`, admin)
	if changed.Code != http.StatusConflict || !strings.Contains(changed.Body.String(), "application_referenced_by_policy") {
		t.Fatalf("changed domain status = %d: %s", changed.Code, changed.Body.String())
	}
	removed := serveAdminTools(srv, http.MethodDelete,
		"/api/admin/tools?tenant_id=acme&id="+created.ID, "", admin)
	if removed.Code != http.StatusConflict || !strings.Contains(removed.Body.String(), "application_referenced_by_policy") {
		t.Fatalf("delete referenced application status = %d: %s", removed.Code, removed.Body.String())
	}
}

func TestAdminToolsSurfacesDatabaseFailures(t *testing.T) {
	srv, signer := newToolsHTTPTestServer(t)
	admin := signControlPlaneToken(t, signer, "acme", "admin")
	db, err := sql.Open("pgx", "postgres://unused")
	if err != nil {
		t.Fatal(err)
	}
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}
	srv.rt.toolsStore = NewPGToolsStore(db)

	for _, tc := range []struct {
		name   string
		method string
		path   string
		body   string
	}{
		{name: "list", method: http.MethodGet, path: "/api/admin/tools?tenant_id=acme"},
		{name: "add", method: http.MethodPost, path: "/api/admin/tools?tenant_id=acme", body: `{"domain":"new.example","name":"New"}`},
		{name: "update", method: http.MethodPut, path: "/api/admin/tools?tenant_id=acme", body: `{"id":"custom-id","category":"blocked"}`},
		{name: "remove", method: http.MethodDelete, path: "/api/admin/tools?tenant_id=acme&id=custom-id"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			res := serveAdminTools(srv, tc.method, tc.path, tc.body, admin)
			if res.Code != http.StatusInternalServerError {
				t.Fatalf("status = %d, want %d: %s", res.Code, http.StatusInternalServerError, res.Body.String())
			}
		})
	}
}
