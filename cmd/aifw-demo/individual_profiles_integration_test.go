//go:build integration

package main

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"os"
	"sync"
	"testing"
	"time"

	"github.com/aifw/aifw/internal/store/migrate"
	"github.com/google/uuid"
)

func newPGIndividualProfileTestStore(t *testing.T) (*IndividualProfileStore, *sql.DB, string) {
	t.Helper()
	dsn := os.Getenv("TEST_DATABASE_URL")
	if dsn == "" {
		t.Skip("TEST_DATABASE_URL is required for individual-profile integration tests")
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
	suffix := uuid.NewString()[:8]
	tenantID := "join-" + suffix
	registry := NewPGOrgRegistry(db)
	if err := registry.Create(&OrgRecord{
		TenantID: tenantID, AppID: "app-" + suffix, AdminEmail: "admin-" + suffix + "@example.test",
		AdminAuthSource: authSourceBuiltin, SSOProvider: "none", CreatedAt: time.Now(),
	}); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_, _ = db.Exec(`DELETE FROM public.audit_admin
			WHERE tenant_id = $1 OR target = $1 OR target IN
			(SELECT tenant_id FROM demo.individual_profiles WHERE joined_tenant_id = $1)`, tenantID)
		_, _ = db.Exec(`DELETE FROM demo.onboarding_idempotency WHERE identity_hash IN
			(SELECT email_hash FROM demo.individual_profiles WHERE joined_tenant_id = $1)`, tenantID)
		_, _ = db.Exec(`DELETE FROM demo.org_invitations WHERE tenant_id = $1`, tenantID)
		_, _ = db.Exec(`DELETE FROM demo.org_memberships WHERE tenant_id = $1`, tenantID)
		_, _ = db.Exec(`DELETE FROM demo.individual_profiles WHERE joined_tenant_id = $1`, tenantID)
		_, _ = db.Exec(`DELETE FROM demo.org_registry WHERE tenant_id = $1`, tenantID)
	})
	return NewPGIndividualProfileStore(db), db, tenantID
}

func TestPGIndividualProfilePersistsSkipJoinAuditAndIdempotency(t *testing.T) {
	store, db, tenantID := newPGIndividualProfileTestStore(t)
	actor := onboardingActorForTest()
	email := "member-" + tenantID + "@example.test"

	active, created, err := store.Skip(t.Context(), email, authSourceNative, actor)
	if err != nil || !created {
		t.Fatalf("skip = (%+v, %t, %v)", active, created, err)
	}
	restarted := NewPGIndividualProfileStore(db)
	reloaded, err := restarted.Get(t.Context(), email, authSourceNative)
	if err != nil || reloaded.TenantID != active.TenantID || reloaded.Revision != active.Revision {
		t.Fatalf("reloaded profile = (%+v, %v), want %+v", reloaded, err, active)
	}

	token, _, err := restarted.CreateInvitation(t.Context(), tenantID, email, organizationRoleViewer,
		time.Now().Add(time.Hour), actor)
	if err != nil {
		t.Fatal(err)
	}
	joined, err := restarted.JoinByInvitation(t.Context(), email, authSourceNative, token,
		active.Revision, "pg-join-0001", actor)
	if err != nil {
		t.Fatal(err)
	}
	if joined.Kind != onboardingJoinedLater || joined.Profile.TenantID != active.TenantID ||
		joined.Membership.TenantID != tenantID || joined.Membership.Role != organizationRoleViewer {
		t.Fatalf("joined = %+v", joined)
	}

	replayed, err := NewPGIndividualProfileStore(db).JoinByInvitation(t.Context(), email, authSourceNative,
		token, active.Revision, "pg-join-0001", actor)
	if err != nil || !replayed.Replayed || replayed.Profile.Revision != joined.Profile.Revision {
		t.Fatalf("replayed = (%+v, %v)", replayed, err)
	}
	if _, err := restarted.PreviewInvitation(t.Context(), email, token); !errors.Is(err, ErrInvitationUsed) {
		t.Fatalf("consumed invitation preview error = %v", err)
	}

	var membershipCount, receiptCount, skipAuditCount, joinAuditCount int
	if err := db.QueryRow(`SELECT count(*) FROM demo.org_memberships WHERE tenant_id = $1`, tenantID).Scan(&membershipCount); err != nil {
		t.Fatal(err)
	}
	if err := db.QueryRow(`SELECT count(*) FROM demo.onboarding_idempotency WHERE request_key = 'pg-join-0001'`).Scan(&receiptCount); err != nil {
		t.Fatal(err)
	}
	if err := db.QueryRow(`SELECT count(*) FROM public.audit_admin WHERE action = 'onboarding.skip' AND target = $1`, active.TenantID).Scan(&skipAuditCount); err != nil {
		t.Fatal(err)
	}
	if err := db.QueryRow(`SELECT count(*) FROM public.audit_admin WHERE action = 'onboarding.join' AND tenant_id = $1 AND target = $2`, tenantID, active.TenantID).Scan(&joinAuditCount); err != nil {
		t.Fatal(err)
	}
	if membershipCount != 1 || receiptCount != 1 || skipAuditCount != 1 || joinAuditCount != 1 {
		t.Fatalf("durable counts membership=%d receipt=%d skip-audit=%d join-audit=%d",
			membershipCount, receiptCount, skipAuditCount, joinAuditCount)
	}
}

func TestPGIndividualProfileJoinIsAtomicAndInvitationHasOneWinner(t *testing.T) {
	store, db, tenantID := newPGIndividualProfileTestStore(t)
	actor := onboardingActorForTest()

	// A target that does not exist fails its FK and rolls back the generated
	// personal profile, membership, receipt, and audit row together.
	failedEmail := "rollback-" + tenantID + "@example.test"
	_, err := store.JoinByAppID(t.Context(), failedEmail, authSourceNative,
		"missing-"+tenantID, "app-missing", 0, "pg-fail-0001", actor)
	if err == nil {
		t.Fatal("join to a missing organization succeeded")
	}
	identity, _, err := individualProfileIdentity(failedEmail, authSourceNative)
	if err != nil {
		t.Fatal(err)
	}
	for name, query := range map[string]string{
		"profile":    `SELECT count(*) FROM demo.individual_profiles WHERE email_hash = $1`,
		"membership": `SELECT count(*) FROM demo.org_memberships WHERE identity_hash = $1`,
		"receipt":    `SELECT count(*) FROM demo.onboarding_idempotency WHERE identity_hash = $1`,
	} {
		var count int
		if err := db.QueryRow(query, identity).Scan(&count); err != nil || count != 0 {
			t.Fatalf("%s after rollback = %d, err=%v", name, count, err)
		}
	}

	email := "race-" + tenantID + "@example.test"
	token, _, err := store.CreateInvitation(t.Context(), tenantID, email, organizationRoleMember,
		time.Now().Add(time.Hour), actor)
	if err != nil {
		t.Fatal(err)
	}
	type joinAttempt struct {
		result OrganizationJoinResult
		err    error
	}
	attempts := make(chan joinAttempt, 2)
	var wg sync.WaitGroup
	for _, source := range []string{authSourceNative, authSourceFirebase} {
		source := source
		wg.Add(1)
		go func() {
			defer wg.Done()
			result, joinErr := NewPGIndividualProfileStore(db).JoinByInvitation(context.Background(),
				email, source, token, 0, fmt.Sprintf("pg-race-%s", source), actor)
			attempts <- joinAttempt{result: result, err: joinErr}
		}()
	}
	wg.Wait()
	close(attempts)
	successes, used := 0, 0
	for attempt := range attempts {
		switch {
		case attempt.err == nil:
			successes++
		case errors.Is(attempt.err, ErrInvitationUsed):
			used++
		default:
			t.Fatalf("unexpected race result: %+v, err=%v", attempt.result, attempt.err)
		}
	}
	if successes != 1 || used != 1 {
		t.Fatalf("invitation race successes=%d used=%d", successes, used)
	}
}
