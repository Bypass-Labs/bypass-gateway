//go:build integration

package pgstore_test

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"os"
	"testing"
	"time"

	"github.com/aifw/aifw/internal/store"
	"github.com/aifw/aifw/internal/store/migrate"
	"github.com/aifw/aifw/internal/store/pgstore"
	"github.com/aifw/aifw/internal/tenant"
	"github.com/jackc/pgx/v5"
)

func testDSN(t *testing.T) string {
	t.Helper()
	if v := os.Getenv("TEST_DATABASE_URL"); v != "" {
		return v
	}
	t.Skip("TEST_DATABASE_URL is required for pgstore integration tests")
	return ""
}

// freshSchema creates a unique per-test Postgres schema, points the
// returned DSN at it via search_path, applies migrations, and
// registers t.Cleanup to drop it.
func freshSchema(t *testing.T) (*pgstore.PG, context.Context) {
	t.Helper()
	if os.Getenv("AIFW_DEV") == "" {
		t.Setenv("AIFW_DEV", "1")
	}
	base := testDSN(t)
	// Random schema name.
	var b [8]byte
	_, _ = rand.Read(b[:])
	schema := "aifw_test_" + hex.EncodeToString(b[:])
	// Connect once with the base DSN to create the schema.
	cfg, err := pgx.ParseConfig(base)
	if err != nil {
		t.Fatal(err)
	}
	conn, err := pgx.ConnectConfig(context.Background(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := conn.Exec(context.Background(), fmt.Sprintf("CREATE SCHEMA %s", schema)); err != nil {
		conn.Close(context.Background())
		t.Fatal(err)
	}
	conn.Close(context.Background())

	// Reconnect with search_path forced to ONLY the test schema so
	// leftover tables in public never shadow the fresh ones.
	dsn := base
	if contains(dsn, "?") {
		dsn += "&search_path=" + schema
	} else {
		dsn += "?search_path=" + schema
	}
	pg, err := pgstore.Open(context.Background(), pgstore.Options{
		DSN:                 dsn,
		Logger:              nil,
		DevMode:             true,
		AuthQueryTimeout:    5 * time.Second,
		ReadQueryTimeout:    5 * time.Second,
		MigrateQueryTimeout: 30 * time.Second,
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := migrate.Up(context.Background(), pg.DB(), nil); err != nil {
		pg.Close()
		t.Fatal(err)
	}
	t.Cleanup(func() {
		pg.Close()
		cleanupCfg, _ := pgx.ParseConfig(base)
		conn, err := pgx.ConnectConfig(context.Background(), cleanupCfg)
		if err != nil {
			return
		}
		defer conn.Close(context.Background())
		_, _ = conn.Exec(context.Background(), fmt.Sprintf("DROP SCHEMA %s CASCADE", schema))
	})
	return pg, context.Background()
}

func contains(s, sub string) bool {
	for i := 0; i+len(sub) <= len(s); i++ {
		if s[i:i+len(sub)] == sub {
			return true
		}
	}
	return false
}

func TestPG_SQLDBReflectsConfiguredConnectionLimit(t *testing.T) {
	pg, err := pgstore.Open(context.Background(), pgstore.Options{
		DSN:      testDSN(t),
		MaxConns: 1,
		MinConns: 1,
		DevMode:  true,
	})
	if err != nil {
		t.Fatalf("open one-connection pgstore: %v", err)
	}
	t.Cleanup(func() { _ = pg.Close() })

	if got := pg.DB().Stats().MaxOpenConnections; got != 1 {
		t.Fatalf("database/sql max open connections = %d, want 1", got)
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	err = migrate.Up(ctx, pg.DB(), nil)
	if err == nil || !contains(err.Error(), "require at least 2 database connections") {
		t.Fatalf("migrate.Up() error = %v, want minimum connection error", err)
	}
}

func newTenant(id string) *tenant.Tenant {
	return &tenant.Tenant{
		ID:             id,
		Issuers:        []string{"https://issuer." + id},
		Audience:       "aifw://" + id,
		MaxJWTLifetime: 5 * time.Minute,
		AllowedAlgs:    []string{"RS256"},
		JWKSURLs:       []string{"https://issuer." + id + "/jwks"},
	}
}

func TestPG_TenantCRUD(t *testing.T) {
	pg, ctx := freshSchema(t)
	if err := pg.UpsertTenant(ctx, newTenant("acme"), nil); err != nil {
		t.Fatal(err)
	}
	got, err := pg.GetTenant(ctx, "acme")
	if err != nil {
		t.Fatal(err)
	}
	if got.ID != "acme" || got.Audience != "aifw://acme" {
		t.Fatalf("bad tenant: %+v", got)
	}
	if len(got.Issuers) != 1 || got.Issuers[0] != "https://issuer.acme" {
		t.Fatalf("issuers not round-tripped: %+v", got.Issuers)
	}
	list, err := pg.ListTenants(ctx)
	if err != nil || len(list) != 1 {
		t.Fatalf("List: len=%d err=%v", len(list), err)
	}
}

// TestPG_TenantsByIssuer_CrossTenantDiscovery is the regression guard
// for the original Slice 5 RLS bug: tenant_issuers had a read-scoped
// policy that silently returned zero rows for unauthenticated
// cross-tenant discovery, which broke the JWT auth path because the
// resolver could not route (iss, aud) to a tenant before the tenant
// was known. Migration 0010 makes tenant_issuers readable
// unconditionally (writes stay tenant-scoped). This test proves the
// discovery query returns the expected tenant and also proves
// fetchTenant populates Issuers correctly downstream.
func TestPG_TenantsByIssuer_CrossTenantDiscovery(t *testing.T) {
	pg, ctx := freshSchema(t)
	if err := pg.UpsertTenant(ctx, newTenant("acme"), nil); err != nil {
		t.Fatal(err)
	}
	if err := pg.UpsertTenant(ctx, newTenant("beta"), nil); err != nil {
		t.Fatal(err)
	}
	ts, err := pg.TenantsByIssuer(ctx, "https://issuer.acme")
	if err != nil {
		t.Fatal(err)
	}
	if len(ts) != 1 || ts[0].ID != "acme" {
		t.Fatalf("TenantsByIssuer(https://issuer.acme): got %d tenants, want 1 (acme)", len(ts))
	}
	if len(ts[0].Issuers) != 1 || ts[0].Issuers[0] != "https://issuer.acme" {
		t.Fatalf("resolved tenant issuers not populated: %+v", ts[0].Issuers)
	}
	// Unknown issuer must return empty, not error.
	ts, err = pg.TenantsByIssuer(ctx, "https://issuer.unknown")
	if err != nil {
		t.Fatal(err)
	}
	if len(ts) != 0 {
		t.Fatalf("unknown issuer returned %d tenants", len(ts))
	}
}

func TestPG_APIKeyCreateLookup(t *testing.T) {
	pg, ctx := freshSchema(t)
	if err := pg.UpsertTenant(ctx, newTenant("acme"), nil); err != nil {
		t.Fatal(err)
	}
	res, err := pg.CreateAPIKey(ctx, store.CreateAPIKeyInput{
		TenantID: "acme", Sub: "alice", Roles: []string{"analyst"},
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Plaintext) < 40 {
		t.Fatalf("plaintext too short: %d", len(res.Plaintext))
	}
	active, err := pg.LookupActiveAPIKeys(ctx, "acme")
	if err != nil || len(active) != 1 {
		t.Fatalf("active: len=%d err=%v", len(active), err)
	}
	if len(active[0].HashSHA256) != 64 {
		t.Fatalf("hash not 64-char hex: %q", active[0].HashSHA256)
	}
	if err := pg.RevokeAPIKey(ctx, "acme", res.ID, "test", nil); err != nil {
		t.Fatal(err)
	}
	active, _ = pg.LookupActiveAPIKeys(ctx, "acme")
	if len(active) != 0 {
		t.Fatalf("post-revoke active: %d", len(active))
	}
}

func TestPG_RoleVersioning(t *testing.T) {
	pg, ctx := freshSchema(t)
	id, err := pg.CreateRoleVersion(ctx, store.CreateRoleVersionInput{
		Name: "default", SpecYAML: []byte("roles: []\n"),
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := pg.PromoteRoleVersion(ctx, id, nil); err != nil {
		t.Fatal(err)
	}
	raw, ver, err := pg.GetLiveRoleSetYAML(ctx)
	if err != nil || string(raw) == "" || ver == "" {
		t.Fatalf("live: raw=%q ver=%q err=%v", raw, ver, err)
	}
}

func TestPG_SeedStateIdempotent(t *testing.T) {
	pg, ctx := freshSchema(t)
	if err := pg.MarkSeeded(ctx, "abc", nil); err != nil {
		t.Fatal(err)
	}
	if err := pg.MarkSeeded(ctx, "abc", nil); err != nil {
		t.Fatalf("re-seed same hash: %v", err)
	}
	if err := pg.MarkSeeded(ctx, "different", nil); err != store.ErrSeeded {
		t.Fatalf("want ErrSeeded got %v", err)
	}
}

func TestPG_Shred(t *testing.T) {
	pg, ctx := freshSchema(t)
	if err := pg.UpsertTenant(ctx, newTenant("acme"), nil); err != nil {
		t.Fatal(err)
	}
	salt, err := pg.GetTenantSalt(ctx, "acme")
	if err != nil || len(salt) != 32 {
		t.Fatalf("salt: len=%d err=%v", len(salt), err)
	}
	if err := pg.ShredTenantSalt(ctx, "acme", nil); err != nil {
		t.Fatal(err)
	}
	if _, err := pg.GetTenantSalt(ctx, "acme"); err != store.ErrSaltShredded {
		t.Fatalf("post-shred: want ErrSaltShredded got %v", err)
	}
}

func TestPG_AuditAdmin(t *testing.T) {
	pg, ctx := freshSchema(t)
	reason := "unit"
	if err := pg.WriteAdminAudit(ctx, store.AdminAuditEvent{
		Action: "apikey.revoke", Target: "t1", Reason: &reason, Outcome: "ok",
	}); err != nil {
		t.Fatal(err)
	}
}

func TestPG_MigrationVerifyIsIdempotent(t *testing.T) {
	pg, _ := freshSchema(t)
	// Re-run Verify twice; second call must also succeed.
	if err := migrate.Verify(context.Background(), pg.DB()); err != nil {
		t.Fatal(err)
	}
	if err := migrate.Verify(context.Background(), pg.DB()); err != nil {
		t.Fatal(err)
	}
}

func TestPG_AssertNotNewerThanBinary(t *testing.T) {
	pg, _ := freshSchema(t)
	if err := migrate.AssertNotNewerThanBinary(context.Background(), pg.DB()); err != nil {
		t.Fatal(err)
	}
}

// Each freshSchema has its own goose ledger, while schema-qualified demo
// tables are shared. Replaying migrations must preserve existing preferences.
func TestPG_MigrationsPreserveSharedUserPreferences(t *testing.T) {
	first, ctx := freshSchema(t)
	var identity [32]byte
	if _, err := rand.Read(identity[:]); err != nil {
		t.Fatal(err)
	}
	if _, err := first.DB().ExecContext(ctx, `INSERT INTO demo.user_preferences
		(identity_hash, auth_source, language) VALUES ($1, 'native', 'ar')`, identity[:]); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if _, err := first.DB().ExecContext(context.Background(),
			`DELETE FROM demo.user_preferences WHERE identity_hash=$1`, identity[:]); err != nil {
			t.Errorf("clean shared preference: %v", err)
		}
	})
	var createdBefore, updatedBefore time.Time
	if err := first.DB().QueryRowContext(ctx,
		`SELECT created_at, updated_at FROM demo.user_preferences WHERE identity_hash=$1`, identity[:]).
		Scan(&createdBefore, &updatedBefore); err != nil {
		t.Fatal(err)
	}

	second, ctx := freshSchema(t)
	if err := migrate.Up(ctx, second.DB(), nil); err != nil {
		t.Fatalf("repeat migration in the second ledger: %v", err)
	}
	if err := migrate.Down(ctx, second.DB(), 43); err == nil || !contains(err.Error(), "durable user preferences exist") {
		t.Fatalf("nonempty preference downgrade = %v, want refusal", err)
	}
	var source, language string
	var createdAfter, updatedAfter time.Time
	if err := second.DB().QueryRowContext(ctx,
		`SELECT auth_source, language, created_at, updated_at FROM demo.user_preferences WHERE identity_hash=$1`, identity[:]).
		Scan(&source, &language, &createdAfter, &updatedAfter); err != nil {
		t.Fatal(err)
	}
	if source != "native" || language != "ar" || !createdAfter.Equal(createdBefore) || !updatedAfter.Equal(updatedBefore) {
		t.Fatalf("migration replay or refused downgrade changed preference: source=%q language=%q created=%v updated=%v",
			source, language, createdAfter, updatedAfter)
	}
	var version int64
	if err := second.DB().QueryRowContext(ctx, `SELECT max(version_id) FROM goose_db_version WHERE is_applied`).Scan(&version); err != nil || version != migrate.MaxKnownVersion {
		t.Fatalf("migration version after refused downgrade = %d, error=%v, want %d", version, err, migrate.MaxKnownVersion)
	}
}
