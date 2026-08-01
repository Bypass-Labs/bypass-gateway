//go:build integration

package main

import (
	"context"
	"database/sql"
	"encoding/json"
	"net/http"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/aifw/aifw/internal/store/migrate"
	"github.com/google/uuid"
)

func newPGManualGroupTestServer(t *testing.T) (*demoServer, *sql.DB, string, string, string, string) {
	t.Helper()
	dsn := strings.TrimSpace(os.Getenv("TEST_DATABASE_URL"))
	if dsn == "" {
		t.Skip("TEST_DATABASE_URL is required for manual-group integration tests")
	}
	db, err := sql.Open("pgx", dsn)
	if err != nil {
		t.Fatal(err)
	}
	db.SetMaxOpenConns(8)
	t.Cleanup(func() { _ = db.Close() })
	if err := db.PingContext(context.Background()); err != nil {
		t.Fatal(err)
	}
	if err := migrate.Up(context.Background(), db, nil); err != nil {
		t.Fatal(err)
	}

	suffix := strings.ReplaceAll(uuid.NewString(), "-", "")[:12]
	tenantA, tenantB := "group-a-"+suffix, "group-b-"+suffix
	memberA, memberB := "member-a-"+suffix+"@example.test", "member-b-"+suffix+"@example.test"
	registry := NewPGOrgRegistry(db)
	for _, rec := range []*OrgRecord{
		{TenantID: tenantA, AppID: "app-a-" + suffix, AdminEmail: "admin-a-" + suffix + "@example.test", AdminAuthSource: authSourceNative, SSOProvider: "none", CreatedAt: time.Now()},
		{TenantID: tenantB, AppID: "app-b-" + suffix, AdminEmail: "admin-b-" + suffix + "@example.test", AdminAuthSource: authSourceNative, SSOProvider: "entra", CreatedAt: time.Now(), Groups: []OrgGroup{{ID: "sso-finance", Name: "Finance", Count: 12}}},
	} {
		if err := registry.Create(rec); err != nil {
			t.Fatal(err)
		}
	}

	accounts := NewPGAccountStore(db)
	profiles := NewPGIndividualProfileStore(db)
	for index, fixture := range []struct{ email, tenant string }{{memberA, tenantA}, {memberB, tenantB}} {
		if err := accounts.Create(t.Context(), fixture.email, []byte("test-password-hash")); err != nil {
			t.Fatal(err)
		}
		identityHash, _, err := individualProfileIdentity(fixture.email, authSourceNative)
		if err != nil {
			t.Fatal(err)
		}
		personalID := "personal-" + suffix + strings.Repeat(string(rune('a'+index)), 8)
		if _, err := db.ExecContext(t.Context(), `INSERT INTO demo.individual_profiles
			(email_hash, tenant_id, auth_source, state, revision, joined_tenant_id, joined_at)
			VALUES ($1, $2, $3, 'joined', 1, $4, now())`, identityHash, personalID, authSourceNative, fixture.tenant); err != nil {
			t.Fatal(err)
		}
		if _, err := db.ExecContext(t.Context(), `INSERT INTO demo.org_memberships
			(identity_hash, tenant_id, role, source) VALUES ($1, $2, 'member', 'app_id')`, identityHash, fixture.tenant); err != nil {
			t.Fatal(err)
		}
	}

	t.Cleanup(func() {
		_, _ = db.Exec(`DELETE FROM demo.manual_group_members WHERE tenant_id IN ($1, $2)`, tenantA, tenantB)
		_, _ = db.Exec(`DELETE FROM demo.manual_groups WHERE tenant_id IN ($1, $2)`, tenantA, tenantB)
		_, _ = db.Exec(`DELETE FROM demo.org_memberships WHERE tenant_id IN ($1, $2)`, tenantA, tenantB)
		_, _ = db.Exec(`DELETE FROM demo.individual_profiles WHERE joined_tenant_id IN ($1, $2)`, tenantA, tenantB)
		_, _ = db.Exec(`DELETE FROM demo.native_accounts WHERE email IN ($1, $2)`, memberA, memberB)
		_, _ = db.Exec(`DELETE FROM demo.org_registry WHERE tenant_id IN ($1, $2)`, tenantA, tenantB)
	})

	return &demoServer{rt: &demoRuntime{
		orgRegistry: registry, accounts: accounts, individualProfiles: profiles,
	}}, db, tenantA, tenantB, memberA, memberB
}

func decodeManualGroupResponse(t *testing.T, responseBody string) struct {
	Groups         []adminGroup     `json:"groups"`
	AvailableUsers []adminGroupUser `json:"available_users"`
} {
	t.Helper()
	var payload struct {
		Groups         []adminGroup     `json:"groups"`
		AvailableUsers []adminGroupUser `json:"available_users"`
	}
	if err := json.NewDecoder(strings.NewReader(responseBody)).Decode(&payload); err != nil {
		t.Fatal(err)
	}
	return payload
}

func TestPGManualGroupMembershipIsDurableAndTenantScoped(t *testing.T) {
	server, db, tenantA, tenantB, memberA, memberB := newPGManualGroupTestServer(t)
	created := manualGroupRequest(t, server, server.handleAdminGroups, http.MethodPost,
		"/api/admin/groups?tenant_id="+tenantA, `{"name":"Risk Review","policy":"Monitored users"}`)
	if created.Code != http.StatusOK {
		t.Fatalf("create status = %d: %s", created.Code, created.Body.String())
	}
	createdPayload := decodeManualGroupResponse(t, created.Body.String())
	if len(createdPayload.Groups) != 1 {
		t.Fatalf("created groups = %+v", createdPayload.Groups)
	}
	groupID := createdPayload.Groups[0].ID

	assigned := manualGroupRequest(t, server, server.handleAdminGroupMembers, http.MethodPut,
		"/api/admin/groups/members?tenant_id="+tenantA+"&id="+groupID,
		`{"members":["`+memberA+`"]}`)
	if assigned.Code != http.StatusOK {
		t.Fatalf("assign status = %d: %s", assigned.Code, assigned.Body.String())
	}
	rejected := manualGroupRequest(t, server, server.handleAdminGroupMembers, http.MethodPut,
		"/api/admin/groups/members?tenant_id="+tenantA+"&id="+groupID,
		`{"members":["`+memberB+`"]}`)
	if rejected.Code != http.StatusBadRequest {
		t.Fatalf("cross-tenant member status = %d, want 400: %s", rejected.Code, rejected.Body.String())
	}

	restarted := &demoServer{rt: &demoRuntime{
		orgRegistry: NewPGOrgRegistry(db), accounts: NewPGAccountStore(db),
		individualProfiles: NewPGIndividualProfileStore(db),
	}}
	reloaded := manualGroupRequest(t, restarted, restarted.handleAdminGroups, http.MethodGet,
		"/api/admin/groups?tenant_id="+tenantA, "")
	reloadedPayload := decodeManualGroupResponse(t, reloaded.Body.String())
	if len(reloadedPayload.Groups) != 1 || reloadedPayload.Groups[0].Members != 1 ||
		len(reloadedPayload.Groups[0].MemberEmails) != 1 || reloadedPayload.Groups[0].MemberEmails[0] != memberA {
		t.Fatalf("durable group = %+v", reloadedPayload.Groups)
	}
	for _, user := range reloadedPayload.AvailableUsers {
		if user.Email == memberB {
			t.Fatalf("tenant B user leaked into tenant A picker: %+v", reloadedPayload.AvailableUsers)
		}
	}

	tenantBResponse := manualGroupRequest(t, restarted, restarted.handleAdminGroups, http.MethodGet,
		"/api/admin/groups?tenant_id="+tenantB, "")
	tenantBPayload := decodeManualGroupResponse(t, tenantBResponse.Body.String())
	if len(tenantBPayload.Groups) != 1 || tenantBPayload.Groups[0].ID != "sso-finance" {
		t.Fatalf("tenant B groups = %+v", tenantBPayload.Groups)
	}
	immutable := manualGroupRequest(t, restarted, restarted.handleAdminGroupMembers, http.MethodPut,
		"/api/admin/groups/members?tenant_id="+tenantB+"&id=sso-finance", `{"members":[]}`)
	if immutable.Code != http.StatusNotFound {
		t.Fatalf("SSO group mutation status = %d, want 404: %s", immutable.Code, immutable.Body.String())
	}

	removed := manualGroupRequest(t, restarted, restarted.handleAdminGroupMembers, http.MethodPut,
		"/api/admin/groups/members?tenant_id="+tenantA+"&id="+groupID, `{"members":[]}`)
	if removed.Code != http.StatusOK {
		t.Fatalf("remove status = %d: %s", removed.Code, removed.Body.String())
	}
	verified := &demoRuntime{orgRegistry: NewPGOrgRegistry(db)}
	groups, err := verified.orgGroupsFor(t.Context(), tenantA)
	if err != nil || len(groups) != 1 || groups[0].Members != 0 || len(groups[0].MemberEmails) != 0 {
		t.Fatalf("durable removal groups=%+v err=%v", groups, err)
	}
}
