//go:build integration

package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"database/sql"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/aifw/aifw/internal/store/migrate"
	"github.com/aifw/aifw/internal/tenant"
	"github.com/google/uuid"
)

func newPGSuperAdminLifecycleTestServer(t *testing.T, now *time.Time) (*demoServer, *sql.DB, string) {
	t.Helper()
	dsn := strings.TrimSpace(os.Getenv("TEST_DATABASE_URL"))
	if dsn == "" {
		t.Skip("TEST_DATABASE_URL is required for super-admin lifecycle integration tests")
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

	tenantID := "super-admin-" + strings.ReplaceAll(uuid.NewString()[:12], "_", "-")
	adminEmail := tenantID + "@example.test"
	registry := NewPGOrgRegistry(db)
	rec := &OrgRecord{
		TenantID: tenantID, AppID: "app-" + uuid.NewString(), AdminEmail: adminEmail,
		AdminAuthSource: authSourceBuiltin, SSOProvider: "none", CreatedAt: now.UTC(),
	}
	if err := registry.Create(rec); err != nil {
		t.Fatal(err)
	}
	stored, err := registry.LookupByTenant(context.Background(), tenantID)
	if err != nil {
		t.Fatal(err)
	}
	tStore, err := tenant.NewMemoryStore([]*tenant.Tenant{buildTenantFromOrgRecord(stored)})
	if err != nil {
		t.Fatal(err)
	}
	signer, err := NewOrgTokenSigner()
	if err != nil {
		t.Fatal(err)
	}
	rt := &demoRuntime{
		orgRegistry: registry, orgSigner: signer, tStore: tStore,
		refreshStore: NewPGRefreshStore(db), fleetStore: NewPGFleetStore(db),
		individualProfiles: NewPGIndividualProfileStore(db),
		auditHMACKey:       bytes.Repeat([]byte{0x6a}, sha256.Size),
	}
	srv := &demoServer{rt: rt}
	cfg := superAdminTestConfig(t, func() time.Time { return *now })
	cfg.recoveryWindow = 30 * 24 * time.Hour
	srv.superAdmin = newSuperAdminService(srv, cfg)
	srv.http = &http.Server{Handler: withSecurityHeaders(withCORS(withRequestLimits(http.HandlerFunc(srv.handleSuperAdminAPI))))}

	t.Cleanup(func() {
		_, _ = db.Exec(`ALTER TABLE public.audit_admin DROP CONSTRAINT IF EXISTS audit_test_reject_super_admin_lifecycle`)
		_, _ = db.Exec(`DELETE FROM demo.gateway_budget_counters
			WHERE counter_key LIKE 'budget:rpm:' || $1 || ':%'
			   OR counter_key LIKE 'budget:tokens:' || $1 || ':%'
			   OR counter_key LIKE 'budget:rpm:' || $1 || '-neighbor:%'`, tenantID)
		_, _ = db.Exec(`DELETE FROM demo.org_invitations WHERE tenant_id = $1`, tenantID)
		_, _ = db.Exec(`DELETE FROM demo.refresh_tokens WHERE tenant_id = $1`, tenantID)
		_, _ = db.Exec(`DELETE FROM demo.fleet_devices WHERE tenant_id = $1`, tenantID)
		_, _ = db.Exec(`DELETE FROM public.audit_admin WHERE tenant_id = $1`, tenantID)
		_, _ = db.Exec(`DELETE FROM demo.org_registry WHERE tenant_id = $1`, tenantID)
	})
	return srv, db, tenantID
}

func TestPGSuperAdminTenantLifecycleIsAtomicAuditedAndRecoverable(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Second)
	srv, db, tenantID := newPGSuperAdminLifecycleTestServer(t, &now)
	cookie, csrf := loginSuperAdminForTest(t, srv, false)
	rec, err := srv.rt.orgRegistry.LookupByTenant(context.Background(), tenantID)
	if err != nil {
		t.Fatal(err)
	}
	oldAppID := rec.AppID
	oldAdminToken, err := srv.rt.orgSigner.Sign(rec.AdminEmail, tenantID, []string{"admin"})
	if err != nil {
		t.Fatal(err)
	}
	const oldDeviceID = "device-old-123"
	oldRefresh, err := registerClientEnrollmentContext(context.Background(), srv.rt.fleetStore, srv.rt.refreshStore, &FleetDevice{
		DeviceID: oldDeviceID, TenantID: tenantID, AppID: oldAppID,
		DeviceCredentialID: uuid.NewString(), EnrolledAt: now, LastSeenAt: now,
	})
	if err != nil {
		t.Fatal(err)
	}
	hash := sha256.Sum256([]byte("lifecycle-invitation-" + tenantID))
	if _, err := db.Exec(`INSERT INTO demo.org_invitations
		(tenant_id, token_hash, invitee_hash, role, created_by_hmac, expires_at)
		VALUES ($1, $2, $3, 'member', $4, $5)`,
		tenantID, hash[:], hash[:], hash[:], now.Add(24*time.Hour)); err != nil {
		t.Fatal(err)
	}
	exactBudgetKey := "budget:rpm:" + tenantID + ":subject"
	neighborBudgetKey := "budget:rpm:" + tenantID + "-neighbor:subject"
	if _, err := db.Exec(`INSERT INTO demo.gateway_budget_counters (counter_key, counter_value)
		VALUES ($1, 1), ($2, 1) ON CONFLICT (counter_key) DO UPDATE SET counter_value = EXCLUDED.counter_value`,
		exactBudgetKey, neighborBudgetKey); err != nil {
		t.Fatal(err)
	}

	deleted := performSuperAdminMutation(t, srv, cookie, csrf,
		"/api/super-admin/tenants/"+tenantID+"/lifecycle/schedule-delete",
		`{"confirm_tenant_id":"`+tenantID+`","reason":"Customer requested account recovery hold","current_password":"Correct-Horse-For-Tests-47!","expected_revision":1}`)
	if deleted.Code != http.StatusOK {
		t.Fatalf("schedule-delete status=%d body=%s", deleted.Code, deleted.Body.String())
	}
	pending, err := srv.rt.orgRegistry.LookupByTenantIncludingDeleted(context.Background(), tenantID)
	if err != nil {
		t.Fatal(err)
	}
	if pending.LifecycleState != orgLifecycleDeletionPending || pending.LifecycleRevision != 2 ||
		pending.AppID == oldAppID || pending.RecoveryExpiresAt == nil {
		t.Fatalf("pending tenant = %+v", pending)
	}
	var activeRefresh, activeDevices, activeInvites, lifecycleAudits, exactBudget, neighborBudget int
	if err := db.QueryRow(`SELECT count(*) FROM demo.refresh_tokens WHERE tenant_id=$1 AND revoked_at IS NULL`, tenantID).Scan(&activeRefresh); err != nil {
		t.Fatal(err)
	}
	if err := db.QueryRow(`SELECT count(*) FROM demo.fleet_devices WHERE tenant_id=$1 AND revoked_at IS NULL`, tenantID).Scan(&activeDevices); err != nil {
		t.Fatal(err)
	}
	if err := db.QueryRow(`SELECT count(*) FROM demo.org_invitations WHERE tenant_id=$1 AND consumed_at IS NULL AND revoked_at IS NULL`, tenantID).Scan(&activeInvites); err != nil {
		t.Fatal(err)
	}
	if err := db.QueryRow(`SELECT count(*) FROM public.audit_admin WHERE tenant_id=$1 AND action='super_admin.tenant_schedule_delete'`, tenantID).Scan(&lifecycleAudits); err != nil {
		t.Fatal(err)
	}
	if err := db.QueryRow(`SELECT count(*) FROM demo.gateway_budget_counters WHERE counter_key=$1`, exactBudgetKey).Scan(&exactBudget); err != nil {
		t.Fatal(err)
	}
	if err := db.QueryRow(`SELECT count(*) FROM demo.gateway_budget_counters WHERE counter_key=$1`, neighborBudgetKey).Scan(&neighborBudget); err != nil {
		t.Fatal(err)
	}
	if activeRefresh != 0 || activeDevices != 0 || activeInvites != 0 || lifecycleAudits != 1 ||
		exactBudget != 0 || neighborBudget != 1 {
		t.Fatalf("deleted state refresh=%d devices=%d invites=%d audits=%d budget=%d neighbor=%d",
			activeRefresh, activeDevices, activeInvites, lifecycleAudits, exactBudget, neighborBudget)
	}
	if _, err := srv.rt.tStore.Get(context.Background(), tenantID); !errors.Is(err, tenant.ErrTenantNotFound) {
		t.Fatalf("pending runtime tenant error = %v", err)
	}
	authReq := httptest.NewRequest(http.MethodGet, "/api/admin/roles?tenant_id="+tenantID, nil)
	authReq.Header.Set("Authorization", "Bearer "+oldAdminToken)
	if _, err := srv.authOnboardingUser(authReq); err == nil {
		t.Fatal("trusted admin JWT remained valid after scheduled deletion")
	}

	now = now.Add(2 * time.Second)
	restored := performSuperAdminMutation(t, srv, cookie, csrf,
		"/api/super-admin/tenants/"+tenantID+"/lifecycle/restore",
		`{"confirm_tenant_id":"`+tenantID+`","reason":"Platform owner approved tenant recovery","current_password":"Correct-Horse-For-Tests-47!","expected_revision":2}`)
	if restored.Code != http.StatusOK {
		t.Fatalf("restore status=%d body=%s", restored.Code, restored.Body.String())
	}
	active, err := srv.rt.orgRegistry.LookupByTenant(context.Background(), tenantID)
	if err != nil {
		t.Fatal(err)
	}
	if active.LifecycleRevision != 3 || active.AppID == oldAppID || active.AppID == pending.AppID {
		t.Fatalf("restored tenant = %+v", active)
	}
	if _, err := srv.rt.tStore.Get(context.Background(), tenantID); err != nil {
		t.Fatalf("restored runtime tenant error = %v", err)
	}
	if _, _, err := srv.rt.refreshStore.Rotate(context.Background(), oldRefresh, oldAppID, oldDeviceID); !errors.Is(err, errInvalidRefreshToken) {
		t.Fatalf("old refresh revived after restore: %v", err)
	}
	if _, activeDevice, err := srv.rt.fleetStore.DeviceCredentialContext(context.Background(), tenantID, oldDeviceID); err != nil || activeDevice {
		t.Fatalf("old device active=%t err=%v after restore", activeDevice, err)
	}
	if _, err := srv.authenticateControlPlane(authReq); err == nil {
		t.Fatal("trusted pre-deletion admin JWT revived after restore")
	}
}

func TestPGSuperAdminScheduledDeletionRollsBackWhenAuditAppendFails(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Second)
	srv, db, tenantID := newPGSuperAdminLifecycleTestServer(t, &now)
	cookie, csrf := loginSuperAdminForTest(t, srv, false)
	rec, err := srv.rt.orgRegistry.LookupByTenant(context.Background(), tenantID)
	if err != nil {
		t.Fatal(err)
	}
	const deviceID = "device-rollback-123"
	refresh, err := registerClientEnrollmentContext(context.Background(), srv.rt.fleetStore, srv.rt.refreshStore, &FleetDevice{
		DeviceID: deviceID, TenantID: tenantID, AppID: rec.AppID,
		DeviceCredentialID: uuid.NewString(), EnrolledAt: now, LastSeenAt: now,
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`ALTER TABLE public.audit_admin
		ADD CONSTRAINT audit_test_reject_super_admin_lifecycle
		CHECK (reason IS DISTINCT FROM 'force lifecycle audit rollback') NOT VALID`); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_, _ = db.Exec(`ALTER TABLE public.audit_admin DROP CONSTRAINT IF EXISTS audit_test_reject_super_admin_lifecycle`)
	})

	res := performSuperAdminMutation(t, srv, cookie, csrf,
		"/api/super-admin/tenants/"+tenantID+"/lifecycle/schedule-delete",
		`{"confirm_tenant_id":"`+tenantID+`","reason":"force lifecycle audit rollback","current_password":"Correct-Horse-For-Tests-47!","expected_revision":1}`)
	if res.Code != http.StatusServiceUnavailable {
		t.Fatalf("forced audit failure status=%d body=%s", res.Code, res.Body.String())
	}
	stillActive, err := srv.rt.orgRegistry.LookupByTenant(context.Background(), tenantID)
	if err != nil || stillActive.LifecycleRevision != 1 || stillActive.AppID != rec.AppID {
		t.Fatalf("audit rollback tenant = %+v, %v", stillActive, err)
	}
	if _, _, err := srv.rt.refreshStore.Rotate(context.Background(), refresh, rec.AppID, deviceID); err != nil {
		t.Fatalf("audit rollback revoked refresh credential: %v", err)
	}
	if _, active, err := srv.rt.fleetStore.DeviceCredentialContext(context.Background(), tenantID, deviceID); err != nil || !active {
		t.Fatalf("audit rollback device active=%t err=%v", active, err)
	}
}

func TestPGSuperAdminRestoreAfterRecoveryExpiryLeavesTombstoneAndRevocations(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Second)
	srv, db, tenantID := newPGSuperAdminLifecycleTestServer(t, &now)
	cookie, csrf := loginSuperAdminForTest(t, srv, false)
	rec, err := srv.rt.orgRegistry.LookupByTenant(context.Background(), tenantID)
	if err != nil {
		t.Fatal(err)
	}
	const deviceID = "device-expiry-123"
	if _, err := registerClientEnrollmentContext(context.Background(), srv.rt.fleetStore, srv.rt.refreshStore, &FleetDevice{
		DeviceID: deviceID, TenantID: tenantID, AppID: rec.AppID,
		DeviceCredentialID: uuid.NewString(), EnrolledAt: now, LastSeenAt: now,
	}); err != nil {
		t.Fatal(err)
	}
	deleted := performSuperAdminMutation(t, srv, cookie, csrf,
		"/api/super-admin/tenants/"+tenantID+"/lifecycle/schedule-delete",
		`{"confirm_tenant_id":"`+tenantID+`","reason":"Customer requested account recovery hold","current_password":"Correct-Horse-For-Tests-47!","expected_revision":1}`)
	if deleted.Code != http.StatusOK {
		t.Fatalf("schedule-delete status=%d body=%s", deleted.Code, deleted.Body.String())
	}
	pending, err := srv.rt.orgRegistry.LookupByTenantIncludingDeleted(context.Background(), tenantID)
	if err != nil || pending.RecoveryExpiresAt == nil {
		t.Fatalf("pending tenant = %+v err=%v", pending, err)
	}
	tombstoneAppID := pending.AppID
	now = pending.RecoveryExpiresAt.Add(time.Second)
	cookie, csrf = loginSuperAdminForTest(t, srv, false)
	restore := performSuperAdminMutation(t, srv, cookie, csrf,
		"/api/super-admin/tenants/"+tenantID+"/lifecycle/restore",
		`{"confirm_tenant_id":"`+tenantID+`","reason":"Late recovery attempt must not mutate","current_password":"Correct-Horse-For-Tests-47!","expected_revision":2}`)
	if restore.Code != http.StatusGone {
		t.Fatalf("expired restore status=%d body=%s", restore.Code, restore.Body.String())
	}
	stillPending, err := srv.rt.orgRegistry.LookupByTenantIncludingDeleted(context.Background(), tenantID)
	if err != nil || stillPending.LifecycleState != orgLifecycleDeletionPending ||
		stillPending.LifecycleRevision != 2 || stillPending.AppID != tombstoneAppID ||
		stillPending.RecoveryExpiresAt == nil || !stillPending.RecoveryExpiresAt.Equal(*pending.RecoveryExpiresAt) {
		t.Fatalf("expired restore mutated tombstone: %+v err=%v", stillPending, err)
	}
	var activeRefresh, activeDevices, restoreAudits int
	if err := db.QueryRow(`SELECT count(*) FROM demo.refresh_tokens WHERE tenant_id=$1 AND revoked_at IS NULL`, tenantID).Scan(&activeRefresh); err != nil {
		t.Fatal(err)
	}
	if err := db.QueryRow(`SELECT count(*) FROM demo.fleet_devices WHERE tenant_id=$1 AND revoked_at IS NULL`, tenantID).Scan(&activeDevices); err != nil {
		t.Fatal(err)
	}
	if err := db.QueryRow(`SELECT count(*) FROM public.audit_admin WHERE tenant_id=$1 AND action='super_admin.tenant_restore'`, tenantID).Scan(&restoreAudits); err != nil {
		t.Fatal(err)
	}
	if activeRefresh != 0 || activeDevices != 0 || restoreAudits != 0 {
		t.Fatalf("expired restore changed revocations/audit: refresh=%d devices=%d restore_audits=%d",
			activeRefresh, activeDevices, restoreAudits)
	}
}
