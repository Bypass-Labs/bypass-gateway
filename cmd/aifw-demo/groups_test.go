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
		roleMgr:            &roleManager{roles: defaultTenantRoles()},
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
		"/api/admin/groups?tenant_id=acme", `{"name":"Risk Review","policy":"finance"}`)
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

func TestManualGroupBindsManagedEndpointsToExistingPolicy(t *testing.T) {
	server := newManualGroupTestServer(t)
	server.rt.fleetStore = NewFleetStore()
	for _, device := range []*FleetDevice{
		{TenantID: "acme", AppID: "app-acme", DeviceID: "device-linux-1", Hostname: "qa-linux", Username: "webcook", OS: "linux", EnrolledAt: time.Now(), LastSeenAt: time.Now()},
		{TenantID: "acme", AppID: "app-acme", DeviceID: "device-mac-1", Hostname: "qa-mac", Username: "runner", OS: "macos", EnrolledAt: time.Now(), LastSeenAt: time.Now()},
	} {
		if err := server.rt.fleetStore.RegisterDevice(device); err != nil {
			t.Fatal(err)
		}
	}

	invalid := manualGroupRequest(t, server, server.handleAdminGroups, http.MethodPost,
		"/api/admin/groups?tenant_id=acme", `{"name":"Invalid","policy":"not-a-policy"}`)
	if invalid.Code != http.StatusBadRequest {
		t.Fatalf("invalid policy status = %d, want 400: %s", invalid.Code, invalid.Body.String())
	}

	created := manualGroupRequest(t, server, server.handleAdminGroups, http.MethodPost,
		"/api/admin/groups?tenant_id=acme", `{"name":"Linux QA","policy":"finance"}`)
	if created.Code != http.StatusOK {
		t.Fatalf("create status = %d: %s", created.Code, created.Body.String())
	}
	var payload struct {
		Groups            []adminGroup       `json:"groups"`
		AvailableDevices  []adminGroupDevice `json:"available_devices"`
		AvailablePolicies []adminGroupPolicy `json:"available_policies"`
	}
	if err := json.NewDecoder(created.Body).Decode(&payload); err != nil {
		t.Fatal(err)
	}
	if len(payload.Groups) != 1 || len(payload.AvailableDevices) != 2 || len(payload.AvailablePolicies) == 0 {
		t.Fatalf("created endpoint group payload = %+v", payload)
	}
	groupID := payload.Groups[0].ID
	duplicateBinding := manualGroupRequest(t, server, server.handleAdminGroups, http.MethodPost,
		"/api/admin/groups?tenant_id=acme", `{"name":"Finance duplicate","policy":"finance"}`)
	if duplicateBinding.Code != http.StatusBadRequest {
		t.Fatalf("duplicate policy binding status = %d, want 400: %s", duplicateBinding.Code, duplicateBinding.Body.String())
	}

	assigned := manualGroupRequest(t, server, server.handleAdminGroupDevices, http.MethodPut,
		"/api/admin/groups/devices?tenant_id=acme&id="+groupID, `{"device_ids":["device-linux-1"]}`)
	if assigned.Code != http.StatusOK {
		t.Fatalf("assign status = %d: %s", assigned.Code, assigned.Body.String())
	}
	payload = struct {
		Groups            []adminGroup       `json:"groups"`
		AvailableDevices  []adminGroupDevice `json:"available_devices"`
		AvailablePolicies []adminGroupPolicy `json:"available_policies"`
	}{}
	if err := json.NewDecoder(assigned.Body).Decode(&payload); err != nil {
		t.Fatal(err)
	}
	if payload.Groups[0].Members != 1 || len(payload.Groups[0].MemberDevices) != 1 ||
		payload.Groups[0].MemberDevices[0].Username != "webcook" ||
		server.rt.fleetStore.GetDeviceRole("acme", "device-linux-1") != "finance" {
		t.Fatalf("assigned endpoint group = %+v", payload.Groups[0])
	}

	rebound := manualGroupRequest(t, server, server.handleAdminGroups, http.MethodPut,
		"/api/admin/groups?tenant_id=acme&id="+groupID, `{"name":"Linux QA","policy":"engineering"}`)
	if rebound.Code != http.StatusOK || server.rt.fleetStore.GetDeviceRole("acme", "device-linux-1") != "engineering" {
		t.Fatalf("rebind status = %d role = %q body = %s", rebound.Code, server.rt.fleetStore.GetDeviceRole("acme", "device-linux-1"), rebound.Body.String())
	}

	removed := manualGroupRequest(t, server, server.handleAdminGroupDevices, http.MethodPut,
		"/api/admin/groups/devices?tenant_id=acme&id="+groupID, `{"device_ids":[]}`)
	if removed.Code != http.StatusOK || server.rt.fleetStore.GetDeviceRole("acme", "device-linux-1") != "" {
		t.Fatalf("remove status = %d role = %q body = %s", removed.Code, server.rt.fleetStore.GetDeviceRole("acme", "device-linux-1"), removed.Body.String())
	}
}
