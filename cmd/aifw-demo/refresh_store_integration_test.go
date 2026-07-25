//go:build integration

package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	storepkg "github.com/aifw/aifw/internal/store"
	"github.com/aifw/aifw/internal/store/migrate"
	"github.com/aifw/aifw/internal/store/pgstore"
	"github.com/google/uuid"
	"github.com/pressly/goose/v3"
)

func newPGRefreshTestStore(t *testing.T) (*RefreshStore, *sql.DB) {
	t.Helper()
	dsn := os.Getenv("TEST_DATABASE_URL")
	if dsn == "" {
		t.Skip("TEST_DATABASE_URL is required for refresh-store integration tests")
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
	if _, err := db.Exec(`TRUNCATE demo.fleet_activity_events`); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`TRUNCATE demo.refresh_tokens`); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`TRUNCATE demo.fleet_devices`); err != nil {
		t.Fatal(err)
	}
	if err := NewPGFleetStore(db).RegisterDevice(&FleetDevice{
		DeviceID: "device-123", TenantID: "tenant-a", AppID: "app-a",
		Hostname: "refresh-test", EnrolledAt: time.Now(), LastSeenAt: time.Now(),
	}); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = db.Exec(`TRUNCATE demo.refresh_tokens`) })
	t.Cleanup(func() { _, _ = db.Exec(`TRUNCATE demo.fleet_devices`) })
	t.Cleanup(func() { _, _ = db.Exec(`TRUNCATE demo.fleet_activity_events`) })
	return NewPGRefreshStore(db), db
}

func assertPGAuthSourceRecoveryPrivileges(t *testing.T, db *sql.DB) {
	t.Helper()
	var (
		securityDefiner bool
		fixedSearchPath bool
		owner           string
		publicExecute   bool
	)
	if err := db.QueryRow(`
		SELECT proc.prosecdef,
		       COALESCE('search_path=pg_catalog' = ANY(proc.proconfig), FALSE),
		       pg_get_userbyid(proc.proowner),
		       EXISTS (
		         SELECT 1
		         FROM aclexplode(COALESCE(proc.proacl, acldefault('f', proc.proowner))) AS privilege
		         WHERE privilege.grantee = 0
		           AND privilege.privilege_type = 'EXECUTE'
		       )
		FROM pg_proc AS proc
		WHERE proc.oid =
		  'demo.bind_legacy_org_admin_auth_source(text,text,text,bytea,text)'::regprocedure
	`).Scan(&securityDefiner, &fixedSearchPath, &owner, &publicExecute); err != nil {
		t.Fatal(err)
	}
	if !securityDefiner || !fixedSearchPath || publicExecute || owner == "aifw_admin_role" {
		t.Fatalf("recovery function security = definer:%t fixed-search-path:%t owner:%q public-execute:%t",
			securityDefiner, fixedSearchPath, owner, publicExecute)
	}

	var adminRoleExists bool
	if err := db.QueryRow(`SELECT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'aifw_admin_role')`).Scan(&adminRoleExists); err != nil {
		t.Fatal(err)
	}
	if !adminRoleExists {
		return
	}
	var orgDML, fleetDML, refreshDML, functionExecute, schemaUsage bool
	if err := db.QueryRow(`
		SELECT has_table_privilege(
		         'aifw_admin_role', 'demo.org_registry', 'SELECT,INSERT,UPDATE,DELETE'
		       ),
		       has_table_privilege(
		         'aifw_admin_role', 'demo.fleet_devices', 'SELECT,INSERT,UPDATE,DELETE'
		       ),
		       has_table_privilege(
		         'aifw_admin_role', 'demo.refresh_tokens', 'SELECT,INSERT,UPDATE,DELETE'
		       ),
		       has_function_privilege(
		         'aifw_admin_role',
		         'demo.bind_legacy_org_admin_auth_source(text,text,text,bytea,text)',
		         'EXECUTE'
		       ),
		       has_schema_privilege('aifw_admin_role', 'demo', 'USAGE')
	`).Scan(&orgDML, &fleetDML, &refreshDML, &functionExecute, &schemaUsage); err != nil {
		t.Fatal(err)
	}
	if orgDML || fleetDML || refreshDML || !functionExecute || !schemaUsage {
		t.Fatalf("admin recovery privileges = org-dml:%t fleet-dml:%t refresh-dml:%t function:%t schema:%t",
			orgDML, fleetDML, refreshDML, functionExecute, schemaUsage)
	}
}

func TestPGRefreshStorePersistsRotationAndReplayRevocation(t *testing.T) {
	store, db := newPGRefreshTestStore(t)
	ctx := context.Background()
	first, err := store.Store("app-a", "admin@example.com", "tenant-a", "device-123", []string{"admin"})
	if err != nil {
		t.Fatal(err)
	}
	var familyID string
	var generation int64
	if err := db.QueryRow(`SELECT family_id, generation FROM demo.refresh_tokens WHERE token = $1`, refreshTokenDigest(first)).
		Scan(&familyID, &generation); err != nil {
		t.Fatal(err)
	}
	if familyID == "" || generation != 0 {
		t.Fatalf("initial family metadata = %q/%d", familyID, generation)
	}

	_, second, err := store.Rotate(ctx, first, "app-a", "device-123")
	if err != nil {
		t.Fatal(err)
	}
	var consumed bool
	if err := db.QueryRow(`SELECT consumed_at IS NOT NULL FROM demo.refresh_tokens WHERE token = $1`, refreshTokenDigest(first)).Scan(&consumed); err != nil {
		t.Fatal(err)
	}
	if !consumed {
		t.Fatal("consumed token was not retained as a durable replay marker")
	}
	if err := db.QueryRow(`SELECT family_id, generation FROM demo.refresh_tokens WHERE token = $1`, refreshTokenDigest(second)).
		Scan(&familyID, &generation); err != nil {
		t.Fatal(err)
	}
	if generation != 1 {
		t.Fatalf("replacement generation = %d, want 1", generation)
	}

	// A new store instance must detect replay from persisted state.
	restarted := NewPGRefreshStore(db)
	if _, _, err := restarted.Rotate(ctx, first, "app-a", "device-123"); !errors.Is(err, errRefreshTokenReplay) {
		t.Fatalf("replay after store restart = %v, want %v", err, errRefreshTokenReplay)
	}
	var unrevoked int
	if err := db.QueryRow(`SELECT count(*) FROM demo.refresh_tokens WHERE family_id = $1 AND revoked_at IS NULL`, familyID).Scan(&unrevoked); err != nil {
		t.Fatal(err)
	}
	if unrevoked != 0 {
		t.Fatalf("family has %d unrevoked rows after replay", unrevoked)
	}
	if _, _, err := restarted.Rotate(ctx, second, "app-a", "device-123"); !errors.Is(err, errInvalidRefreshToken) {
		t.Fatalf("revoked replacement = %v, want invalid token", err)
	}
}

func TestPGRefreshStoreConcurrentReplayRevokesWinner(t *testing.T) {
	store, _ := newPGRefreshTestStore(t)
	first, err := store.Store("app-a", "admin@example.com", "tenant-a", "device-123", []string{"admin"})
	if err != nil {
		t.Fatal(err)
	}

	start := make(chan struct{})
	type result struct {
		replacement string
		err         error
	}
	results := make(chan result, 2)
	var wg sync.WaitGroup
	for range 2 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			_, replacement, err := store.Rotate(context.Background(), first, "app-a", "device-123")
			results <- result{replacement: replacement, err: err}
		}()
	}
	close(start)
	wg.Wait()
	close(results)

	var replacement string
	var successes, replays int
	for result := range results {
		switch {
		case result.err == nil:
			successes++
			replacement = result.replacement
		case errors.Is(result.err, errRefreshTokenReplay):
			replays++
		default:
			t.Fatalf("unexpected concurrent rotation error: %v", result.err)
		}
	}
	if successes != 1 || replays != 1 {
		t.Fatalf("successes/replays = %d/%d, want 1/1", successes, replays)
	}
	if _, _, err := store.Rotate(context.Background(), replacement, "app-a", "device-123"); !errors.Is(err, errInvalidRefreshToken) {
		t.Fatalf("winner replacement survived replay revocation: %v", err)
	}
}

func TestPGRefreshStoreRollsBackConsumeWhenReplacementFails(t *testing.T) {
	store, db := newPGRefreshTestStore(t)
	ctx := context.Background()
	first, err := store.Store("app-a", "admin@example.com", "tenant-a", "device-123", []string{"admin"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`ALTER TABLE demo.refresh_tokens
		ADD CONSTRAINT refresh_test_reject_replacement CHECK (generation = 0)`); err != nil {
		t.Fatal(err)
	}
	constraintPresent := true
	t.Cleanup(func() {
		if constraintPresent {
			_, _ = db.Exec(`ALTER TABLE demo.refresh_tokens DROP CONSTRAINT IF EXISTS refresh_test_reject_replacement`)
		}
	})

	if _, _, err := store.Rotate(ctx, first, "app-a", "device-123"); err == nil {
		t.Fatal("rotation unexpectedly succeeded while replacement inserts were rejected")
	}
	var consumed bool
	if err := db.QueryRow(`SELECT consumed_at IS NOT NULL FROM demo.refresh_tokens WHERE token = $1`, refreshTokenDigest(first)).Scan(&consumed); err != nil {
		t.Fatal(err)
	}
	if consumed {
		t.Fatal("failed replacement left the original token consumed")
	}
	if _, err := db.Exec(`ALTER TABLE demo.refresh_tokens DROP CONSTRAINT refresh_test_reject_replacement`); err != nil {
		t.Fatal(err)
	}
	constraintPresent = false
	if _, replacement, err := store.Rotate(ctx, first, "app-a", "device-123"); err != nil || replacement == "" {
		t.Fatalf("original token was not usable after rollback: replacement=%q err=%v", replacement, err)
	}
}

func TestPGClientEnrollmentIsAtomicAndSupersedesPriorRefreshFamily(t *testing.T) {
	refreshStore, db := newPGRefreshTestStore(t)
	fleetStore := NewPGFleetStore(db)
	ctx := context.Background()
	const (
		appID    = "app-enrollment-atomic"
		tenantID = "tenant-enrollment-atomic"
		deviceID = "device-enrollment-atomic"
	)
	device := &FleetDevice{
		DeviceID: deviceID, Hostname: "atomic-test", OS: "windows",
		TenantID: tenantID, AppID: appID, EnrolledAt: time.Now(), LastSeenAt: time.Now(),
		DeviceCredentialID: uuid.NewString(),
	}
	if _, err := db.ExecContext(ctx, `INSERT INTO demo.org_registry
		(tenant_id, app_id, admin_email, admin_auth_source, sso_provider, groups, created_at)
		VALUES ($1, $2, $3, $4, 'none', '[]'::jsonb, CURRENT_TIMESTAMP)`,
		tenantID, appID, "atomic@example.test", authSourceBuiltin); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = db.Exec(`DELETE FROM demo.org_registry WHERE tenant_id=$1`, tenantID) })

	if _, err := db.Exec(`ALTER TABLE demo.refresh_tokens
		DROP CONSTRAINT IF EXISTS refresh_test_reject_enrollment`); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`ALTER TABLE demo.refresh_tokens
		ADD CONSTRAINT refresh_test_reject_enrollment CHECK (app_id <> 'app-enrollment-atomic')`); err != nil {
		t.Fatal(err)
	}
	constraintPresent := true
	t.Cleanup(func() {
		if constraintPresent {
			_, _ = db.Exec(`ALTER TABLE demo.refresh_tokens DROP CONSTRAINT IF EXISTS refresh_test_reject_enrollment`)
		}
	})

	if _, err := registerClientEnrollmentContext(ctx, fleetStore, refreshStore, device); !errors.Is(err, errClientEnrollmentTokenIssue) {
		t.Fatalf("enrollment error = %v, want refresh issuance failure", err)
	}
	var deviceRows, refreshRows int
	if err := db.QueryRow(`SELECT count(*) FROM demo.fleet_devices WHERE tenant_id = $1 AND device_id = $2`, tenantID, deviceID).Scan(&deviceRows); err != nil {
		t.Fatal(err)
	}
	if err := db.QueryRow(`SELECT count(*) FROM demo.refresh_tokens WHERE tenant_id = $1 AND device_id = $2`, tenantID, deviceID).Scan(&refreshRows); err != nil {
		t.Fatal(err)
	}
	if deviceRows != 0 || refreshRows != 0 {
		t.Fatalf("failed transaction left device/token rows = %d/%d", deviceRows, refreshRows)
	}

	if _, err := db.Exec(`ALTER TABLE demo.refresh_tokens DROP CONSTRAINT refresh_test_reject_enrollment`); err != nil {
		t.Fatal(err)
	}
	constraintPresent = false
	first, err := registerClientEnrollmentContext(ctx, fleetStore, refreshStore, device)
	if err != nil {
		t.Fatal(err)
	}
	device.DeviceCredentialID = uuid.NewString()
	second, err := registerClientEnrollmentContext(ctx, fleetStore, refreshStore, device)
	if err != nil {
		t.Fatal(err)
	}
	subject := deviceSubject(tenantID, deviceID)
	var activeRefreshRows int
	if err := db.QueryRow(`SELECT count(*) FROM demo.refresh_tokens
		WHERE tenant_id = $1 AND device_id = $2 AND email = $3
		  AND consumed_at IS NULL AND revoked_at IS NULL`, tenantID, deviceID, subject).Scan(&activeRefreshRows); err != nil {
		t.Fatal(err)
	}
	if err := db.QueryRow(`SELECT count(*) FROM demo.fleet_devices WHERE tenant_id = $1 AND device_id = $2`, tenantID, deviceID).Scan(&deviceRows); err != nil {
		t.Fatal(err)
	}
	if deviceRows != 1 || activeRefreshRows != 1 {
		t.Fatalf("successful retries left device/active refresh rows = %d/%d, want 1/1", deviceRows, activeRefreshRows)
	}
	if _, _, err := refreshStore.Rotate(ctx, first, appID, deviceID); !errors.Is(err, errInvalidRefreshToken) {
		t.Fatalf("superseded token error = %v, want invalid token", err)
	}
	if _, _, err := refreshStore.Rotate(ctx, second, appID, deviceID); err != nil {
		t.Fatalf("latest token was not active: %v", err)
	}
}

func TestPGAuthSourceRecoveryReenrollsWithoutRevivingOldCredentials(t *testing.T) {
	refreshStore, db := newPGRefreshTestStore(t)
	ctx := t.Context()
	suffix := uuid.NewString()[:8]
	tenantA := "tenant-recovery-" + suffix
	tenantB := "tenant-unrelated-" + suffix
	tenantC := "tenant-v31-recovery-" + suffix
	oldAppA := "app-recovery-old-" + suffix
	appB := "app-unrelated-" + suffix
	oldAppC := "app-v31-recovery-old-" + suffix
	deviceA := "device-recovery-" + suffix
	deviceB := "device-unrelated-" + suffix
	deviceC := "device-v31-recovery-" + suffix
	permanentDevice := "device-permanent-" + suffix

	for _, org := range []struct {
		tenantID, appID, email, source string
	}{
		{tenantA, oldAppA, "legacy-" + suffix + "@example.test", authSourceLegacy},
		{tenantB, appB, "unrelated-" + suffix + "@example.test", authSourceBuiltin},
		{tenantC, oldAppC, "v31-legacy-" + suffix + "@example.test", authSourceLegacy},
	} {
		if _, err := db.ExecContext(ctx, `INSERT INTO demo.org_registry
			(tenant_id, app_id, admin_email, admin_auth_source, sso_provider, groups, created_at)
			VALUES ($1, $2, $3, $4, 'none', '[]'::jsonb, CURRENT_TIMESTAMP)`,
			org.tenantID, org.appID, org.email, org.source); err != nil {
			t.Fatal(err)
		}
	}
	t.Cleanup(func() {
		_, _ = db.Exec(`DELETE FROM audit_admin WHERE tenant_id IN ($1, $2, $3)`, tenantA, tenantB, tenantC)
		_, _ = db.Exec(`DELETE FROM demo.org_registry WHERE tenant_id IN ($1, $2, $3)`, tenantA, tenantB, tenantC)
	})

	signer, err := LoadOrCreateOrgTokenSigner(db)
	if err != nil {
		t.Fatal(err)
	}
	srv := &demoServer{rt: &demoRuntime{
		orgRegistry:  NewPGOrgRegistry(db),
		orgSigner:    signer,
		refreshStore: refreshStore,
		fleetStore:   NewPGFleetStore(db),
		logger:       slog.New(slog.NewTextHandler(io.Discard, nil)),
	}}
	type enrollment struct {
		AccessToken  string `json:"auth_token"`
		RefreshToken string `json:"refresh_token"`
	}
	enroll := func(appID, deviceID string, wantStatus int) enrollment {
		t.Helper()
		body, err := json.Marshal(map[string]any{
			"app_id": appID, "device_id": deviceID,
			"device": map[string]string{"hostname": "recovery-integration", "os": "windows"},
		})
		if err != nil {
			t.Fatal(err)
		}
		res := httptest.NewRecorder()
		srv.handleClientEnroll(res, httptest.NewRequest(http.MethodPost, "/api/client/enroll", bytes.NewReader(body)))
		if res.Code != wantStatus {
			t.Fatalf("enroll %s status = %d, want %d: %s", deviceID, res.Code, wantStatus, res.Body.String())
		}
		if wantStatus != http.StatusOK {
			return enrollment{}
		}
		var result enrollment
		if err := json.NewDecoder(res.Body).Decode(&result); err != nil {
			t.Fatal(err)
		}
		if result.AccessToken == "" || result.RefreshToken == "" {
			t.Fatalf("enrollment returned incomplete credentials: %+v", result)
		}
		return result
	}
	authenticate := func(rec *OrgRecord, deviceID, accessToken string) error {
		t.Helper()
		req := httptest.NewRequest(http.MethodGet, "/api/client/policy", nil)
		req.Header.Set("Authorization", "Bearer "+accessToken)
		return srv.authClientDevice(req, rec, deviceID)
	}
	if err := srv.rt.fleetStore.RegisterDevice(&FleetDevice{
		DeviceID: deviceC, Hostname: "legacy-v31-recovery", OS: "windows",
		TenantID: tenantC, AppID: oldAppC, EnrolledAt: time.Now(), LastSeenAt: time.Now(),
	}); err != nil {
		t.Fatal(err)
	}

	firstA := enroll(oldAppA, deviceA, http.StatusOK)
	firstB := enroll(appB, deviceB, http.StatusOK)
	recA, err := srv.rt.orgRegistry.LookupByAppID(ctx, oldAppA)
	if err != nil {
		t.Fatal(err)
	}
	recB, err := srv.rt.orgRegistry.LookupByAppID(ctx, appB)
	if err != nil {
		t.Fatal(err)
	}
	if err := authenticate(recA, deviceA, firstA.AccessToken); err != nil {
		t.Fatalf("pre-recovery access token A was rejected: %v", err)
	}
	if err := authenticate(recB, deviceB, firstB.AccessToken); err != nil {
		t.Fatalf("pre-recovery access token B was rejected: %v", err)
	}
	humanB, err := refreshStore.Store(appB, recB.AdminEmail, tenantB, deviceB, []string{"admin"})
	if err != nil {
		t.Fatal(err)
	}

	permanentCredentialID := uuid.NewString()
	permanentRefresh, err := registerClientEnrollmentContext(ctx, srv.rt.fleetStore, refreshStore, &FleetDevice{
		DeviceID: permanentDevice, Hostname: "permanent-revocation", OS: "windows",
		TenantID: tenantA, AppID: oldAppA, DeviceCredentialID: permanentCredentialID,
		EnrolledAt: time.Now(), LastSeenAt: time.Now(),
	})
	if err != nil {
		t.Fatal(err)
	}
	if revoked, err := srv.rt.fleetStore.RevokeDevice(ctx, tenantA, permanentDevice); err != nil || !revoked {
		t.Fatalf("permanent revoke = %t, %v", revoked, err)
	}
	if _, _, err := refreshStore.Rotate(ctx, permanentRefresh, oldAppA, permanentDevice); !errors.Is(err, errInvalidRefreshToken) {
		t.Fatalf("permanently revoked refresh error = %v, want invalid token", err)
	}

	dsn := os.Getenv("TEST_DATABASE_URL")
	recoveryStore, err := pgstore.Open(ctx, pgstore.Options{
		DSN: dsn, DevMode: true, MinConns: 1, MaxConns: 4,
		Logger: slog.New(slog.NewTextHandler(io.Discard, nil)),
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = recoveryStore.Close() })
	assertPGAuthSourceRecoveryPrivileges(t, db)

	actorDigest := sha256.Sum256([]byte("integration-operator"))
	const rollbackReason = "force recovery audit rollback"
	if _, err := db.Exec(`ALTER TABLE audit_admin
		DROP CONSTRAINT IF EXISTS audit_test_reject_auth_source_recovery`); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`ALTER TABLE audit_admin
		ADD CONSTRAINT audit_test_reject_auth_source_recovery
		CHECK (reason IS DISTINCT FROM 'force recovery audit rollback') NOT VALID`); err != nil {
		t.Fatal(err)
	}
	rollbackConstraintPresent := true
	t.Cleanup(func() {
		if rollbackConstraintPresent {
			_, _ = db.Exec(`ALTER TABLE audit_admin
				DROP CONSTRAINT IF EXISTS audit_test_reject_auth_source_recovery`)
		}
	})
	if _, err := recoveryStore.BindLegacyOrgAdminAuthSource(ctx, pgstore.BindLegacyOrgAdminAuthSourceInput{
		TenantID: tenantA, Source: authSourceBuiltin,
		Reason: rollbackReason, ActorHMAC: actorDigest[:],
	}); err == nil {
		t.Fatal("recovery succeeded despite the forced audit failure")
	}
	var rollbackAppID, rollbackSource string
	if err := db.QueryRowContext(ctx, `SELECT app_id, admin_auth_source
		FROM demo.org_registry WHERE tenant_id = $1`, tenantA).Scan(&rollbackAppID, &rollbackSource); err != nil {
		t.Fatal(err)
	}
	var activeFleet, activeRefresh, rollbackAudits int
	if err := db.QueryRowContext(ctx, `SELECT count(*) FROM demo.fleet_devices
		WHERE tenant_id = $1 AND device_id = $2 AND revoked_at IS NULL`, tenantA, deviceA).Scan(&activeFleet); err != nil {
		t.Fatal(err)
	}
	if err := db.QueryRowContext(ctx, `SELECT count(*) FROM demo.refresh_tokens
		WHERE token = $1 AND revoked_at IS NULL`, refreshTokenDigest(firstA.RefreshToken)).Scan(&activeRefresh); err != nil {
		t.Fatal(err)
	}
	if err := db.QueryRowContext(ctx, `SELECT count(*) FROM audit_admin
		WHERE tenant_id = $1 AND action = 'org.bind_auth_source'`, tenantA).Scan(&rollbackAudits); err != nil {
		t.Fatal(err)
	}
	if rollbackAppID != oldAppA || rollbackSource != authSourceLegacy ||
		activeFleet != 1 || activeRefresh != 1 || rollbackAudits != 0 {
		t.Fatalf("failed recovery state = app:%q source:%q fleet:%d refresh:%d audits:%d",
			rollbackAppID, rollbackSource, activeFleet, activeRefresh, rollbackAudits)
	}
	if _, err := db.Exec(`ALTER TABLE audit_admin
		DROP CONSTRAINT audit_test_reject_auth_source_recovery`); err != nil {
		t.Fatal(err)
	}
	rollbackConstraintPresent = false

	recoveryStore2, err := pgstore.Open(ctx, pgstore.Options{
		DSN: dsn, DevMode: true, MinConns: 1, MaxConns: 4,
		Logger: slog.New(slog.NewTextHandler(io.Discard, nil)),
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = recoveryStore2.Close() })
	type bindResult struct {
		appID string
		err   error
	}
	start := make(chan struct{})
	results := make(chan bindResult, 2)
	for _, bindingStore := range []*pgstore.PG{recoveryStore, recoveryStore2} {
		go func(bindingStore *pgstore.PG) {
			<-start
			appID, err := bindingStore.BindLegacyOrgAdminAuthSource(ctx, pgstore.BindLegacyOrgAdminAuthSourceInput{
				TenantID: tenantA, Source: authSourceBuiltin,
				Reason: "integration test verified ownership", ActorHMAC: actorDigest[:],
			})
			results <- bindResult{appID: appID, err: err}
		}(bindingStore)
	}
	close(start)
	var newAppA string
	winners, alreadyBound := 0, 0
	for range 2 {
		result := <-results
		switch {
		case result.err == nil:
			winners++
			newAppA = result.appID
		case errors.Is(result.err, pgstore.ErrOrgAdminAuthSourceNotLegacy):
			alreadyBound++
		default:
			t.Fatalf("concurrent recovery returned unexpected error: %v", result.err)
		}
	}
	if winners != 1 || alreadyBound != 1 {
		t.Fatalf("concurrent recovery results = winners:%d already-bound:%d, want 1/1", winners, alreadyBound)
	}
	if newAppA == oldAppA || newAppA == "" {
		t.Fatalf("recovery App ID = %q, want a rotated value", newAppA)
	}
	if _, err := recoveryStore.BindLegacyOrgAdminAuthSource(ctx, pgstore.BindLegacyOrgAdminAuthSourceInput{
		TenantID: tenantA + "-missing", Source: authSourceBuiltin,
		Reason: "verify missing-tenant mapping", ActorHMAC: actorDigest[:],
	}); !errors.Is(err, storepkg.ErrNotFound) {
		t.Fatalf("missing-tenant recovery error = %v, want store.ErrNotFound", err)
	}
	var successfulAudits int
	if err := db.QueryRowContext(ctx, `SELECT count(*) FROM audit_admin
		WHERE tenant_id = $1 AND action = 'org.bind_auth_source'`, tenantA).Scan(&successfulAudits); err != nil {
		t.Fatal(err)
	}
	if successfulAudits != 1 {
		t.Fatalf("successful recovery audit rows = %d, want 1", successfulAudits)
	}
	if err := authenticate(recA, deviceA, firstA.AccessToken); err == nil {
		t.Fatal("pre-recovery access token remained valid after recovery")
	}
	if _, _, err := refreshStore.Rotate(ctx, firstA.RefreshToken, oldAppA, deviceA); !errors.Is(err, errInvalidRefreshToken) {
		t.Fatalf("pre-recovery refresh error = %v, want invalid token", err)
	}
	staleDevice := &FleetDevice{
		DeviceID: deviceA, Hostname: "stale-app-race", OS: "windows",
		TenantID: tenantA, AppID: oldAppA, DeviceCredentialID: uuid.NewString(),
		EnrolledAt: time.Now(), LastSeenAt: time.Now(),
	}
	if _, err := registerClientEnrollmentContext(ctx, srv.rt.fleetStore, refreshStore, staleDevice); !errors.Is(err, errClientEnrollmentAppChanged) {
		t.Fatalf("stale pre-recovery App ID enrollment error = %v, want App-ID change", err)
	}
	if err := authenticate(recB, deviceB, firstB.AccessToken); err != nil {
		t.Fatalf("other tenant access token was affected by recovery: %v", err)
	}
	if _, _, err := refreshStore.Rotate(ctx, humanB, appB, deviceB); err != nil {
		t.Fatalf("other tenant human session was affected by recovery: %v", err)
	}

	// A normal administrative revocation must remain permanent. Only rows that
	// were active at provider recovery receive the controlled recovery marker.
	enroll(newAppA, permanentDevice, http.StatusForbidden)
	secondA := enroll(newAppA, deviceA, http.StatusOK)
	recA, err = srv.rt.orgRegistry.LookupByAppID(ctx, newAppA)
	if err != nil {
		t.Fatal(err)
	}
	if err := authenticate(recA, deviceA, firstA.AccessToken); err == nil {
		t.Fatal("pre-recovery access token revived after stable-ID re-enrollment")
	}
	if err := authenticate(recA, deviceA, secondA.AccessToken); err != nil {
		t.Fatalf("new access token was rejected after recovery: %v", err)
	}
	if _, _, err := refreshStore.Rotate(ctx, secondA.RefreshToken, newAppA, deviceA); err != nil {
		t.Fatalf("new refresh token was rejected after recovery: %v", err)
	}

	migrationDown := false
	t.Cleanup(func() {
		if migrationDown {
			_ = migrate.Up(context.Background(), db, nil)
		}
	})
	migrationDown = true
	if err := migrate.Down(ctx, db, 30); err == nil || !strings.Contains(err.Error(), "migration 31 downgrade refused") {
		t.Fatalf("v31 downgrade error = %v, want explicit-binding refusal", err)
	}
	version, err := migrate.CurrentVersion(ctx, db)
	if err != nil {
		t.Fatal(err)
	}
	if version != 31 {
		t.Fatalf("schema version after refused v31 downgrade = %d, want 31", version)
	}
	var credentialID, persistedSource, functionDefinition string
	var revoked bool
	if err := db.QueryRowContext(ctx, `SELECT device_credential_id, revoked_at IS NOT NULL
		FROM demo.fleet_devices WHERE tenant_id=$1 AND device_id=$2`, tenantA, deviceA).Scan(&credentialID, &revoked); err != nil {
		t.Fatal(err)
	}
	if credentialID != recoveryDeviceCredentialID || !revoked {
		t.Fatalf("v32 down state = %q revoked=%t, want recovery/revoked", credentialID, revoked)
	}
	if err := db.QueryRowContext(ctx, `SELECT admin_auth_source FROM demo.org_registry
		WHERE tenant_id = $1`, tenantA).Scan(&persistedSource); err != nil {
		t.Fatal(err)
	}
	if persistedSource != authSourceBuiltin {
		t.Fatalf("provider binding after refused downgrade = %q, want %q", persistedSource, authSourceBuiltin)
	}
	if err := db.QueryRowContext(ctx, `SELECT pg_get_functiondef(
		'demo.bind_legacy_org_admin_auth_source(text,text,text,bytea,text)'::regprocedure
	)`).Scan(&functionDefinition); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(functionDefinition, "device_credential_id") {
		t.Fatal("v32 Down discarded credential-aware recovery semantics")
	}
	newAppC, err := recoveryStore.BindLegacyOrgAdminAuthSource(ctx, pgstore.BindLegacyOrgAdminAuthSourceInput{
		TenantID: tenantC, Source: authSourceNative,
		Reason: "verify recovery while schema reports v31", ActorHMAC: actorDigest[:],
	})
	if err != nil {
		t.Fatalf("v31 auth-source recovery failed: %v", err)
	}
	if err := db.QueryRowContext(ctx, `SELECT device_credential_id, revoked_at IS NOT NULL
		FROM demo.fleet_devices WHERE tenant_id=$1 AND device_id=$2`, tenantC, deviceC).Scan(&credentialID, &revoked); err != nil {
		t.Fatal(err)
	}
	if credentialID != recoveryDeviceCredentialID || !revoked {
		t.Fatalf("v31 recovery device state = %q revoked=%t, want recovery/revoked", credentialID, revoked)
	}
	if err := authenticate(recA, deviceA, secondA.AccessToken); err == nil {
		t.Fatal("generation-bound token survived migration downgrade")
	}
	if err := migrate.Up(ctx, db, nil); err != nil {
		t.Fatal(err)
	}
	migrationDown = false
	thirdC := enroll(newAppC, deviceC, http.StatusOK)
	recC, err := srv.rt.orgRegistry.LookupByAppID(ctx, newAppC)
	if err != nil {
		t.Fatal(err)
	}
	if err := authenticate(recC, deviceC, thirdC.AccessToken); err != nil {
		t.Fatalf("v31-recovered stable device could not re-enroll after v32 up: %v", err)
	}
	thirdA := enroll(newAppA, deviceA, http.StatusOK)
	if err := authenticate(recA, deviceA, firstA.AccessToken); err == nil {
		t.Fatal("pre-recovery token revived after migration down/up")
	}
	if err := authenticate(recA, deviceA, secondA.AccessToken); err == nil {
		t.Fatal("pre-downgrade token revived after migration down/up")
	}
	if err := authenticate(recA, deviceA, thirdA.AccessToken); err != nil {
		t.Fatalf("post-migration re-enrollment token was rejected: %v", err)
	}
}

func TestPGAuthSourceRecoveryAtFreshV31SurvivesV32Upgrade(t *testing.T) {
	_, db := newPGRefreshTestStore(t)
	ctx := t.Context()
	if err := migrate.Down(ctx, db, 30); err != nil {
		t.Fatalf("migrate to v30: %v", err)
	}
	// Migration 32 intentionally retains its additive credential column on Down.
	// Remove it here to model a database that has genuinely never applied v32.
	if _, err := db.ExecContext(ctx, `ALTER TABLE demo.fleet_devices
		DROP CONSTRAINT IF EXISTS fleet_devices_device_credential_id_valid,
		DROP COLUMN IF EXISTS device_credential_id`); err != nil {
		t.Fatalf("restore virgin v30 fleet schema: %v", err)
	}
	restoreSchema := true
	t.Cleanup(func() {
		if restoreSchema {
			_ = migrate.Up(context.Background(), db, nil)
		}
	})

	goose.SetBaseFS(migrate.FS())
	if err := goose.SetDialect("postgres"); err != nil {
		t.Fatal(err)
	}
	if err := goose.UpToContext(ctx, db, "sql", 31); err != nil {
		t.Fatalf("apply only migration 31: %v", err)
	}
	version, err := migrate.CurrentVersion(ctx, db)
	if err != nil {
		t.Fatal(err)
	}
	if version != 31 {
		t.Fatalf("schema version = %d, want genuine v31", version)
	}
	var credentialColumnExists bool
	if err := db.QueryRowContext(ctx, `SELECT EXISTS (
		SELECT 1 FROM pg_catalog.pg_attribute AS attribute
		JOIN pg_catalog.pg_class AS relation ON relation.oid = attribute.attrelid
		JOIN pg_catalog.pg_namespace AS namespace ON namespace.oid = relation.relnamespace
		WHERE namespace.nspname = 'demo' AND relation.relname = 'fleet_devices'
		  AND attribute.attname = 'device_credential_id'
		  AND attribute.attnum > 0 AND NOT attribute.attisdropped
	)`).Scan(&credentialColumnExists); err != nil {
		t.Fatal(err)
	}
	if credentialColumnExists {
		t.Fatal("virgin v31 schema unexpectedly contains the v32 credential column")
	}

	suffix := uuid.NewString()[:8]
	tenantID := "tenant-fresh-v31-" + suffix
	oldAppID := "app-fresh-v31-" + suffix
	activeDeviceID := "device-fresh-v31-active-" + suffix
	permanentDeviceID := "device-fresh-v31-permanent-" + suffix
	if _, err := db.ExecContext(ctx, `INSERT INTO demo.org_registry
		(tenant_id, app_id, admin_email, admin_auth_source, sso_provider, groups, created_at)
		VALUES ($1, $2, $3, 'legacy', 'none', '[]'::jsonb, CURRENT_TIMESTAMP)`,
		tenantID, oldAppID, "fresh-v31-"+suffix+"@example.test"); err != nil {
		t.Fatal(err)
	}
	if _, err := db.ExecContext(ctx, `INSERT INTO demo.fleet_devices
		(device_id, hostname, os, tenant_id, app_id, enrolled_at, last_seen_at, revoked_at)
		VALUES
		  ($1, 'fresh-v31-active', 'windows', $3, $4, CURRENT_TIMESTAMP, CURRENT_TIMESTAMP, NULL),
		  ($2, 'fresh-v31-permanent', 'windows', $3, $4, CURRENT_TIMESTAMP, CURRENT_TIMESTAMP, CURRENT_TIMESTAMP)`,
		activeDeviceID, permanentDeviceID, tenantID, oldAppID); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_, _ = db.Exec(`DELETE FROM audit_admin WHERE tenant_id = $1`, tenantID)
		_, _ = db.Exec(`DELETE FROM demo.refresh_tokens WHERE tenant_id = $1`, tenantID)
		_, _ = db.Exec(`DELETE FROM demo.fleet_devices WHERE tenant_id = $1`, tenantID)
		_, _ = db.Exec(`DELETE FROM demo.org_registry WHERE tenant_id = $1`, tenantID)
	})

	recoveryStore, err := pgstore.Open(ctx, pgstore.Options{
		DSN: os.Getenv("TEST_DATABASE_URL"), DevMode: true, MinConns: 1, MaxConns: 4,
		Logger: slog.New(slog.NewTextHandler(io.Discard, nil)),
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = recoveryStore.Close() })
	actorDigest := sha256.Sum256([]byte("fresh-v31-integration-operator"))
	newAppID, err := recoveryStore.BindLegacyOrgAdminAuthSource(ctx, pgstore.BindLegacyOrgAdminAuthSourceInput{
		TenantID: tenantID, Source: authSourceBuiltin,
		Reason: "verify genuine v31 recovery upgrade", ActorHMAC: actorDigest[:],
	})
	if err != nil {
		t.Fatalf("recover organization at genuine v31: %v", err)
	}

	var activePending, permanentPending bool
	if err := db.QueryRowContext(ctx, `SELECT
		(SELECT auth_source_recovery_pending FROM demo.fleet_devices WHERE device_id = $1),
		(SELECT auth_source_recovery_pending FROM demo.fleet_devices WHERE device_id = $2)`,
		activeDeviceID, permanentDeviceID).Scan(&activePending, &permanentPending); err != nil {
		t.Fatal(err)
	}
	if !activePending || permanentPending {
		t.Fatalf("v31 recovery markers = active:%t permanent:%t, want true/false", activePending, permanentPending)
	}

	if err := migrate.Up(ctx, db, nil); err != nil {
		t.Fatalf("upgrade recovered v31 schema to v32: %v", err)
	}
	restoreSchema = false
	var markerColumnExists bool
	if err := db.QueryRowContext(ctx, `SELECT EXISTS (
		SELECT 1 FROM pg_catalog.pg_attribute AS attribute
		JOIN pg_catalog.pg_class AS relation ON relation.oid = attribute.attrelid
		JOIN pg_catalog.pg_namespace AS namespace ON namespace.oid = relation.relnamespace
		WHERE namespace.nspname = 'demo' AND relation.relname = 'fleet_devices'
		  AND attribute.attname = 'auth_source_recovery_pending'
		  AND attribute.attnum > 0 AND NOT attribute.attisdropped
	)`).Scan(&markerColumnExists); err != nil {
		t.Fatal(err)
	}
	if markerColumnExists {
		t.Fatal("temporary v31 recovery marker remained after v32 upgrade")
	}
	var activeCredential, permanentCredential string
	if err := db.QueryRowContext(ctx, `SELECT
		(SELECT device_credential_id FROM demo.fleet_devices WHERE device_id = $1),
		(SELECT device_credential_id FROM demo.fleet_devices WHERE device_id = $2)`,
		activeDeviceID, permanentDeviceID).Scan(&activeCredential, &permanentCredential); err != nil {
		t.Fatal(err)
	}
	if activeCredential != recoveryDeviceCredentialID || permanentCredential != legacyDeviceCredentialID {
		t.Fatalf("v32 credentials = active:%q permanent:%q, want recovery/legacy",
			activeCredential, permanentCredential)
	}

	fleetStore := NewPGFleetStore(db)
	refreshStore := NewPGRefreshStore(db)
	if _, err := registerClientEnrollmentContext(ctx, fleetStore, refreshStore, &FleetDevice{
		DeviceID: activeDeviceID, Hostname: "re-enrolled", OS: "windows",
		TenantID: tenantID, AppID: newAppID, DeviceCredentialID: uuid.NewString(),
		EnrolledAt: time.Now(), LastSeenAt: time.Now(),
	}); err != nil {
		t.Fatalf("v31-recovered stable device could not re-enroll at v32: %v", err)
	}
	if _, err := registerClientEnrollmentContext(ctx, fleetStore, refreshStore, &FleetDevice{
		DeviceID: permanentDeviceID, Hostname: "must-stay-revoked", OS: "windows",
		TenantID: tenantID, AppID: newAppID, DeviceCredentialID: uuid.NewString(),
		EnrolledAt: time.Now(), LastSeenAt: time.Now(),
	}); !errors.Is(err, errDeviceRevoked) {
		t.Fatalf("permanently revoked device enrollment error = %v, want revoked", err)
	}
}

func TestPGAuthSourceBindingSerializesWithMigration31Down(t *testing.T) {
	_, db := newPGRefreshTestStore(t)
	ctx := t.Context()
	if err := migrate.Down(ctx, db, 31); err != nil {
		t.Fatal(err)
	}

	suffix := uuid.NewString()[:8]
	tenantID := "tenant-bind-down-race-" + suffix
	oldAppID := "app-bind-down-race-" + suffix
	if _, err := db.ExecContext(ctx, `INSERT INTO demo.org_registry
		(tenant_id, app_id, admin_email, admin_auth_source, sso_provider, groups, created_at)
		VALUES ($1, $2, $3, 'legacy', 'none', '[]'::jsonb, CURRENT_TIMESTAMP)`,
		tenantID, oldAppID, "bind-down-"+suffix+"@example.test"); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_, _ = db.Exec(`DELETE FROM audit_admin WHERE tenant_id = $1`, tenantID)
		_, _ = db.Exec(`DELETE FROM demo.org_registry WHERE tenant_id = $1`, tenantID)
		_ = migrate.Up(context.Background(), db, nil)
	})

	recoveryStore, err := pgstore.Open(ctx, pgstore.Options{
		DSN: os.Getenv("TEST_DATABASE_URL"), DevMode: true, MinConns: 1, MaxConns: 2,
		Logger: slog.New(slog.NewTextHandler(io.Discard, nil)),
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = recoveryStore.Close() })
	actorDigest := sha256.Sum256([]byte("bind-down-race-operator"))
	type bindResult struct {
		appID string
		err   error
	}
	start := make(chan struct{})
	bindDone := make(chan bindResult, 1)
	downDone := make(chan error, 1)
	go func() {
		<-start
		appID, err := recoveryStore.BindLegacyOrgAdminAuthSource(ctx, pgstore.BindLegacyOrgAdminAuthSourceInput{
			TenantID: tenantID, Source: authSourceFirebase,
			Reason: "race recovery against migration 31 down", ActorHMAC: actorDigest[:],
		})
		bindDone <- bindResult{appID: appID, err: err}
	}()
	go func() {
		<-start
		downDone <- migrate.Down(ctx, db, 30)
	}()
	close(start)
	bind := <-bindDone
	downErr := <-downDone
	version, err := migrate.CurrentVersion(ctx, db)
	if err != nil {
		t.Fatal(err)
	}

	switch {
	case bind.err == nil:
		if bind.appID == "" || downErr == nil || !strings.Contains(downErr.Error(), "migration 31 downgrade refused") {
			t.Fatalf("binding won race: app=%q down-error=%v", bind.appID, downErr)
		}
		if version != 31 {
			t.Fatalf("binding won but schema version = %d, want 31", version)
		}
		var source string
		if err := db.QueryRowContext(ctx, `SELECT admin_auth_source FROM demo.org_registry
			WHERE tenant_id = $1`, tenantID).Scan(&source); err != nil {
			t.Fatal(err)
		}
		if source != authSourceFirebase {
			t.Fatalf("binding won but source = %q, want %q", source, authSourceFirebase)
		}
	case downErr == nil:
		if bind.err == nil {
			t.Fatal("migration down and provider binding both reported success")
		}
		if version != 30 {
			t.Fatalf("migration won but schema version = %d, want 30", version)
		}
	default:
		t.Fatalf("binding and migration both failed: bind=%v down=%v", bind.err, downErr)
	}
}

func TestPGRefreshRotationMigrationDownAndUp(t *testing.T) {
	_, db := newPGRefreshTestStore(t)
	ctx := context.Background()
	if err := migrate.Down(ctx, db, 22); err != nil {
		t.Fatal(err)
	}
	var columns int
	if err := db.QueryRow(`SELECT count(*) FROM information_schema.columns
		WHERE table_schema = 'demo' AND table_name = 'refresh_tokens'
		AND column_name IN ('family_id', 'generation', 'consumed_at', 'revoked_at')`).Scan(&columns); err != nil {
		t.Fatal(err)
	}
	if columns != 0 {
		t.Fatalf("rotation columns after down migration = %d, want 0", columns)
	}
	var activeIndexExists bool
	if err := db.QueryRow(`SELECT EXISTS (
		SELECT 1 FROM pg_indexes WHERE schemaname = 'demo'
		AND tablename = 'refresh_tokens' AND indexname = 'refresh_tokens_family_active'
	)`).Scan(&activeIndexExists); err != nil {
		t.Fatal(err)
	}
	if activeIndexExists {
		t.Fatal("active-family index still exists after down migration")
	}
	if err := migrate.Up(ctx, db, nil); err != nil {
		t.Fatal(err)
	}
	if err := db.QueryRow(`SELECT count(*) FROM information_schema.columns
		WHERE table_schema = 'demo' AND table_name = 'refresh_tokens'
		AND column_name IN ('family_id', 'generation', 'consumed_at', 'revoked_at')`).Scan(&columns); err != nil {
		t.Fatal(err)
	}
	if columns != 4 {
		t.Fatalf("rotation columns after up migration = %d, want 4", columns)
	}
	if err := db.QueryRow(`SELECT EXISTS (
		SELECT 1 FROM pg_indexes WHERE schemaname = 'demo'
		AND tablename = 'refresh_tokens' AND indexname = 'refresh_tokens_family_active'
	)`).Scan(&activeIndexExists); err != nil {
		t.Fatal(err)
	}
	if !activeIndexExists {
		t.Fatal("active-family index is missing after up migration")
	}
}
