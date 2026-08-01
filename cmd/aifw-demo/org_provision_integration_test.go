//go:build integration

package main

import (
	"context"
	"database/sql"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync"
	"testing"

	"github.com/aifw/aifw/internal/store/migrate"
	"github.com/aifw/aifw/internal/tenant"
)

func newPGOrgProvisionTestDB(t *testing.T) *sql.DB {
	t.Helper()
	dsn := strings.TrimSpace(os.Getenv("TEST_DATABASE_URL"))
	if dsn == "" {
		t.Skip("TEST_DATABASE_URL is required for org provisioning integration tests")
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
	const resetOrgProvisionTables = `TRUNCATE demo.manual_group_members, demo.manual_groups,
		demo.onboarding_idempotency, demo.org_memberships, demo.org_invitations,
		demo.individual_profiles, demo.org_registry, demo.native_accounts`
	if _, err := db.Exec(resetOrgProvisionTables); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = db.Exec(resetOrgProvisionTables) })
	return db
}

func newPGOrgProvisionTestServer(t *testing.T, db *sql.DB) *demoServer {
	t.Helper()
	signer, err := NewOrgTokenSigner()
	if err != nil {
		t.Fatal(err)
	}
	tStore, err := tenant.NewMemoryStore(nil)
	if err != nil {
		t.Fatal(err)
	}
	return &demoServer{rt: &demoRuntime{
		tStore:       tStore,
		logger:       slog.New(slog.NewTextHandler(io.Discard, nil)),
		orgRegistry:  NewPGOrgRegistry(db),
		accounts:     NewPGAccountStore(db),
		nativeSignup: true,
		orgSigner:    signer,
		roleMgr:      &roleManager{},
	}}
}

func TestPGOrgProvisionAllocatesDistinctTenantIDsAcrossReplicaStyleRequests(t *testing.T) {
	db := newPGOrgProvisionTestDB(t)
	servers := []*demoServer{
		newPGOrgProvisionTestServer(t, db),
		newPGOrgProvisionTestServer(t, db),
	}
	emails := []string{"replica-one@example.test", "replica-two@example.test"}

	type result struct {
		status   int
		tenantID string
		body     string
		err      error
	}
	results := make(chan result, len(servers))
	start := make(chan struct{})
	var wg sync.WaitGroup
	for i, srv := range servers {
		i, srv := i, srv
		wg.Add(1)
		go func() {
			defer wg.Done()
			token, err := srv.rt.orgSigner.Sign(emails[i], "pending", []string{"user"})
			if err != nil {
				results <- result{err: err}
				return
			}
			req := httptest.NewRequest(http.MethodPost, "/api/org/provision",
				strings.NewReader(orgProvisionBodyForEmailAndSlug(emails[i], "Replica Collision Org")))
			req.Header.Set("Authorization", "Bearer "+token)
			res := httptest.NewRecorder()
			<-start
			srv.handleOrgProvision(res, req)
			var body map[string]any
			_ = json.Unmarshal(res.Body.Bytes(), &body)
			tenantID, _ := body["tenant_id"].(string)
			results <- result{status: res.Code, tenantID: tenantID, body: res.Body.String()}
		}()
	}
	close(start)
	wg.Wait()
	close(results)

	var tenantIDs []string
	for result := range results {
		if result.err != nil {
			t.Fatal(result.err)
		}
		if result.status != http.StatusOK {
			t.Fatalf("status = %d, want %d body=%s", result.status, http.StatusOK, result.body)
		}
		if result.tenantID == "" {
			t.Fatalf("missing tenant_id in body=%s", result.body)
		}
		tenantIDs = append(tenantIDs, result.tenantID)
	}
	if len(tenantIDs) != 2 || tenantIDs[0] == tenantIDs[1] {
		t.Fatalf("tenant allocations = %+v, want two distinct IDs", tenantIDs)
	}

	var count int
	if err := db.QueryRow(`SELECT count(*) FROM demo.org_registry`).Scan(&count); err != nil {
		t.Fatal(err)
	}
	if count != 2 {
		t.Fatalf("org registry rows = %d, want 2", count)
	}
}

func TestPGAuthRegisterThenOrgProvisionAllocatesDistinctTenantIDsAcrossReplicaStyleRequests(t *testing.T) {
	db := newPGOrgProvisionTestDB(t)
	servers := []*demoServer{
		newPGOrgProvisionTestServer(t, db),
		newPGOrgProvisionTestServer(t, db),
	}
	emails := []string{"signup-replica-one@example.test", "signup-replica-two@example.test"}
	password := "Qa-shared-password-A9!"

	type result struct {
		idx      int
		status   int
		token    string
		tenantID string
		body     string
		err      error
	}
	registerResults := make(chan result, len(servers))
	start := make(chan struct{})
	var wg sync.WaitGroup
	for i, srv := range servers {
		i, srv := i, srv
		wg.Add(1)
		go func() {
			defer wg.Done()
			req := httptest.NewRequest(http.MethodPost, "/api/auth/register",
				strings.NewReader(`{"email":"`+emails[i]+`","password":"`+password+`","organization_name":"Replica Collision Org"}`))
			res := httptest.NewRecorder()
			<-start
			srv.handleAuthRegister(res, req)
			var body map[string]any
			_ = json.Unmarshal(res.Body.Bytes(), &body)
			token, _ := body["token"].(string)
			registerResults <- result{idx: i, status: res.Code, token: token, body: res.Body.String()}
		}()
	}
	close(start)
	wg.Wait()
	close(registerResults)

	tokens := make([]string, len(servers))
	for result := range registerResults {
		if result.err != nil {
			t.Fatal(result.err)
		}
		if result.status != http.StatusCreated {
			t.Fatalf("status = %d, want %d body=%s", result.status, http.StatusCreated, result.body)
		}
		if result.token == "" {
			t.Fatalf("missing token in body=%s", result.body)
		}
		tokens[result.idx] = result.token
	}

	var preProvisionOrgCount int
	if err := db.QueryRow(`SELECT count(*) FROM demo.org_registry`).Scan(&preProvisionOrgCount); err != nil {
		t.Fatal(err)
	}
	if preProvisionOrgCount != 0 {
		t.Fatalf("org registry rows after signup = %d, want 0", preProvisionOrgCount)
	}

	provisionResults := make(chan result, len(servers))
	start = make(chan struct{})
	wg = sync.WaitGroup{}
	for i, srv := range servers {
		i, srv := i, srv
		wg.Add(1)
		go func() {
			defer wg.Done()
			req := httptest.NewRequest(http.MethodPost, "/api/org/provision",
				strings.NewReader(orgProvisionBodyForEmailAndSlug(emails[i], "Replica Collision Org")))
			req.Header.Set("Authorization", "Bearer "+tokens[i])
			res := httptest.NewRecorder()
			<-start
			srv.handleOrgProvision(res, req)
			var body map[string]any
			_ = json.Unmarshal(res.Body.Bytes(), &body)
			tenantID, _ := body["tenant_id"].(string)
			provisionResults <- result{status: res.Code, tenantID: tenantID, body: res.Body.String()}
		}()
	}
	close(start)
	wg.Wait()
	close(provisionResults)

	var tenantIDs []string
	for result := range provisionResults {
		if result.err != nil {
			t.Fatal(result.err)
		}
		if result.status != http.StatusOK {
			t.Fatalf("provision status = %d, want %d body=%s", result.status, http.StatusOK, result.body)
		}
		if result.tenantID == "" {
			t.Fatalf("missing tenant_id in body=%s", result.body)
		}
		tenantIDs = append(tenantIDs, result.tenantID)
	}
	if len(tenantIDs) != 2 || tenantIDs[0] == tenantIDs[1] {
		t.Fatalf("tenant allocations = %+v, want two distinct IDs", tenantIDs)
	}

	var orgCount int
	if err := db.QueryRow(`SELECT count(*) FROM demo.org_registry`).Scan(&orgCount); err != nil {
		t.Fatal(err)
	}
	if orgCount != 2 {
		t.Fatalf("org registry rows = %d, want 2", orgCount)
	}
	var accountCount int
	if err := db.QueryRow(`SELECT count(*) FROM demo.native_accounts`).Scan(&accountCount); err != nil {
		t.Fatal(err)
	}
	if accountCount != 2 {
		t.Fatalf("native account rows = %d, want 2", accountCount)
	}
}
