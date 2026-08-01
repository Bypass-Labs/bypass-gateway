package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func newManualGroupTestServer(t *testing.T) *demoServer {
	t.Helper()
	registry := NewOrgRegistry()
	if err := registry.Create(&OrgRecord{
		TenantID: "acme", AppID: "app-acme", AdminEmail: "admin@acme.test",
		AdminAuthSource: authSourceNative, SSOProvider: "none", CreatedAt: time.Now(),
	}); err != nil {
		t.Fatal(err)
	}
	return &demoServer{rt: &demoRuntime{
		orgRegistry: registry, accounts: NewAccountStore(),
		individualProfiles: NewIndividualProfileStore(),
	}}
}

func manualGroupRequest(t *testing.T, server *demoServer, handler http.HandlerFunc, method, path, body string) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequest(method, path, strings.NewReader(body))
	if body != "" {
		req.Header.Set("Content-Type", "application/json")
	}
	response := httptest.NewRecorder()
	handler(response, req)
	return response
}

func TestManualGroupMembershipCanAssignAndRemoveOrganizationUsers(t *testing.T) {
	server := newManualGroupTestServer(t)
	created := manualGroupRequest(t, server, server.handleAdminGroups, http.MethodPost,
		"/api/admin/groups?tenant_id=acme", `{"name":"Risk Review","policy":"Monitored users"}`)
	if created.Code != http.StatusOK {
		t.Fatalf("create status = %d: %s", created.Code, created.Body.String())
	}
	var payload struct {
		Groups         []adminGroup     `json:"groups"`
		AvailableUsers []adminGroupUser `json:"available_users"`
	}
	if err := json.NewDecoder(created.Body).Decode(&payload); err != nil {
		t.Fatal(err)
	}
	if len(payload.Groups) != 1 || len(payload.AvailableUsers) != 1 || payload.AvailableUsers[0].Email != "admin@acme.test" {
		t.Fatalf("create payload = %+v", payload)
	}
	groupID := payload.Groups[0].ID

	assigned := manualGroupRequest(t, server, server.handleAdminGroupMembers, http.MethodPut,
		"/api/admin/groups/members?tenant_id=acme&id="+groupID,
		`{"members":["ADMIN@ACME.TEST","admin@acme.test"]}`)
	if assigned.Code != http.StatusOK {
		t.Fatalf("assign status = %d: %s", assigned.Code, assigned.Body.String())
	}
	payload = struct {
		Groups         []adminGroup     `json:"groups"`
		AvailableUsers []adminGroupUser `json:"available_users"`
	}{}
	if err := json.NewDecoder(assigned.Body).Decode(&payload); err != nil {
		t.Fatal(err)
	}
	if len(payload.Groups) != 1 || payload.Groups[0].Members != 1 ||
		len(payload.Groups[0].MemberEmails) != 1 || payload.Groups[0].MemberEmails[0] != "admin@acme.test" {
		t.Fatalf("assigned group = %+v", payload.Groups)
	}

	rejected := manualGroupRequest(t, server, server.handleAdminGroupMembers, http.MethodPut,
		"/api/admin/groups/members?tenant_id=acme&id="+groupID,
		`{"members":["outsider@example.test"]}`)
	if rejected.Code != http.StatusBadRequest {
		t.Fatalf("outsider status = %d, want 400: %s", rejected.Code, rejected.Body.String())
	}

	removed := manualGroupRequest(t, server, server.handleAdminGroupMembers, http.MethodPut,
		"/api/admin/groups/members?tenant_id=acme&id="+groupID, `{"members":[]}`)
	if removed.Code != http.StatusOK {
		t.Fatalf("remove status = %d: %s", removed.Code, removed.Body.String())
	}
	payload = struct {
		Groups         []adminGroup     `json:"groups"`
		AvailableUsers []adminGroupUser `json:"available_users"`
	}{}
	if err := json.NewDecoder(removed.Body).Decode(&payload); err != nil {
		t.Fatal(err)
	}
	if payload.Groups[0].Members != 0 || len(payload.Groups[0].MemberEmails) != 0 {
		t.Fatalf("removed membership = %+v", payload.Groups[0])
	}
}

func TestSSOGroupMembershipRemainsReadOnly(t *testing.T) {
	registry := NewOrgRegistry()
	if err := registry.Create(&OrgRecord{
		TenantID: "acme", AppID: "app-acme", AdminEmail: "admin@acme.test",
		AdminAuthSource: authSourceNative, SSOProvider: "entra", CreatedAt: time.Now(),
		Groups: []OrgGroup{{ID: "sso-finance", Name: "Finance", Count: 12}},
	}); err != nil {
		t.Fatal(err)
	}
	server := &demoServer{rt: &demoRuntime{orgRegistry: registry}}
	response := manualGroupRequest(t, server, server.handleAdminGroupMembers, http.MethodPut,
		"/api/admin/groups/members?tenant_id=acme&id=sso-finance", `{"members":["admin@acme.test"]}`)
	if response.Code != http.StatusNotFound {
		t.Fatalf("SSO group mutation status = %d, want 404: %s", response.Code, response.Body.String())
	}
}
