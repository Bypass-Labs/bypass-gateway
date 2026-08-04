package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"flag"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/aifw/aifw/internal/audit"
	"github.com/aifw/aifw/internal/compliance"
	"github.com/aifw/aifw/internal/controlplane"
	"github.com/aifw/aifw/internal/store"
	"github.com/aifw/aifw/internal/store/migrate"
	"github.com/aifw/aifw/internal/store/pgstore"
	"github.com/aifw/aifw/internal/store/seed"
	"github.com/google/uuid"
)

// --- migrate ---

func runMigrate(ctx context.Context, logger *slog.Logger, gf globalFlags, args []string) int {
	if len(args) == 0 {
		fmt.Fprintln(os.Stderr, "usage: aifw-admin migrate up|down|status|verify")
		return 2
	}
	switch args[0] {
	case "up":
		if len(args) != 1 {
			return unexpectedArgs("migrate up", args[1:])
		}
		pg, err := openStore(ctx, gf, logger)
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			return 1
		}
		defer pg.Close()
		if err := migrate.Up(ctx, pg.DB(), logger); err != nil {
			fmt.Fprintln(os.Stderr, err)
			return 1
		}
		if err := migrate.Verify(ctx, pg.DB()); err != nil {
			fmt.Fprintln(os.Stderr, err)
			return 3
		}
		fmt.Println("migrations applied")
	case "status":
		if len(args) != 1 {
			return unexpectedArgs("migrate status", args[1:])
		}
		pg, err := openStore(ctx, gf, logger)
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			return 1
		}
		defer pg.Close()
		if err := migrate.Status(ctx, pg.DB()); err != nil {
			fmt.Fprintln(os.Stderr, err)
			return 1
		}
	case "verify":
		if len(args) != 1 {
			return unexpectedArgs("migrate verify", args[1:])
		}
		pg, err := openStore(ctx, gf, logger)
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			return 1
		}
		defer pg.Close()
		if err := migrate.Verify(ctx, pg.DB()); err != nil {
			fmt.Fprintln(os.Stderr, err)
			return 3
		}
		fmt.Println("ok")
	case "down":
		fs := flag.NewFlagSet("migrate down", flag.ContinueOnError)
		var to int64
		confirm := fs.String("confirm", "", "")
		yes := fs.Bool("yes", false, "")
		fs.Int64Var(&to, "to", 0, "")
		if err := fs.Parse(args[1:]); err != nil {
			return 2
		}
		if fs.NArg() != 0 {
			return unexpectedArgs("migrate down", fs.Args())
		}
		if !hasFlag(args[1:], "to") || to < 0 {
			fmt.Fprintln(os.Stderr, "migrate down requires an explicit non-negative --to version")
			return 2
		}
		if *confirm != "DOWN" || !*yes {
			fmt.Fprintln(os.Stderr, "refusing destructive migrate down without --confirm=DOWN --yes")
			return 2
		}
		pg, err := openStore(ctx, gf, logger)
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			return 1
		}
		defer pg.Close()
		if err := migrate.Down(ctx, pg.DB(), to); err != nil {
			fmt.Fprintln(os.Stderr, err)
			return 1
		}
		fmt.Println("migrated down to", to)
	default:
		fmt.Fprintln(os.Stderr, "unknown migrate subcommand")
		return 2
	}
	return 0
}

// --- seed ---

func runSeed(ctx context.Context, logger *slog.Logger, gf globalFlags, args []string) int {
	fs := flag.NewFlagSet("seed", flag.ContinueOnError)
	tenantsDir := fs.String("tenants-dir", "", "")
	rolesPath := fs.String("roles", "", "")
	catalogPath := fs.String("catalog", "", "")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if fs.NArg() != 0 {
		return unexpectedArgs("seed", fs.Args())
	}
	*tenantsDir = strings.TrimSpace(*tenantsDir)
	*rolesPath = strings.TrimSpace(*rolesPath)
	*catalogPath = strings.TrimSpace(*catalogPath)
	if *tenantsDir == "" {
		fmt.Fprintln(os.Stderr, "usage: aifw-admin seed --tenants-dir D [--roles R] [--catalog C]")
		return 2
	}
	pg, err := openStore(ctx, gf, logger)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 1
	}
	defer pg.Close()
	if err := seed.FromDir(ctx, pg, *tenantsDir, *rolesPath, *catalogPath); err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 1
	}
	fmt.Println("seeded")
	return 0
}

// --- tenant ---

func runTenant(ctx context.Context, logger *slog.Logger, gf globalFlags, args []string) int {
	if len(args) == 0 {
		fmt.Fprintln(os.Stderr, "usage: aifw-admin tenant list|get ID")
		return 2
	}
	switch args[0] {
	case "list":
		if len(args) != 1 {
			return unexpectedArgs("tenant list", args[1:])
		}
		pg, err := openStore(ctx, gf, logger)
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			return 1
		}
		defer pg.Close()
		ts, err := pg.ListTenants(ctx)
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			return 1
		}
		for _, t := range ts {
			fmt.Println(t.ID)
		}
	case "get":
		if len(args) != 2 || strings.TrimSpace(args[1]) == "" {
			fmt.Fprintln(os.Stderr, "tenant get <id>")
			return 2
		}
		pg, err := openStore(ctx, gf, logger)
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			return 1
		}
		defer pg.Close()
		t, err := pg.GetTenant(ctx, strings.TrimSpace(args[1]))
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			return 1
		}
		b, _ := json.MarshalIndent(t, "", "  ")
		fmt.Println(string(b))
	default:
		fmt.Fprintln(os.Stderr, "unknown tenant subcommand")
		return 2
	}
	return 0
}

// --- legacy organization auth-source recovery ---

func runOrg(ctx context.Context, logger *slog.Logger, gf globalFlags, args []string) int {
	if len(args) == 0 || args[0] != "bind-auth-source" {
		fmt.Fprintln(os.Stderr, "usage: aifw-admin org bind-auth-source --tenant T --source builtin|firebase|native --actor OPERATOR --reason R --confirm=BIND:T:SOURCE --yes")
		return 2
	}

	fs := flag.NewFlagSet("org bind-auth-source", flag.ContinueOnError)
	tenantID := fs.String("tenant", "", "organization tenant ID")
	source := fs.String("source", "", "builtin, firebase, or native")
	actor := fs.String("actor", "", "operator identity (stored as a digest)")
	reason := fs.String("reason", "", "reason for the recovery")
	confirm := fs.String("confirm", "", "exact BIND:TENANT:SOURCE confirmation")
	yes := fs.Bool("yes", false, "confirm binding and revocation of existing device sessions")
	if err := fs.Parse(args[1:]); err != nil {
		return 2
	}
	if fs.NArg() != 0 {
		return unexpectedArgs("org bind-auth-source", fs.Args())
	}

	*tenantID = strings.TrimSpace(*tenantID)
	*source = strings.TrimSpace(*source)
	*actor = strings.TrimSpace(*actor)
	*reason = strings.TrimSpace(*reason)
	if *tenantID == "" {
		fmt.Fprintln(os.Stderr, "--tenant required")
		return 2
	}
	switch *source {
	case "builtin", "firebase", "native":
	default:
		fmt.Fprintln(os.Stderr, "--source must be builtin, firebase, or native")
		return 2
	}
	if *actor == "" {
		fmt.Fprintln(os.Stderr, "--actor required")
		return 2
	}
	if *reason == "" {
		fmt.Fprintln(os.Stderr, "--reason required")
		return 2
	}
	expectedConfirmation := "BIND:" + *tenantID + ":" + *source
	if !*yes || *confirm != expectedConfirmation {
		fmt.Fprintf(os.Stderr, "refusing auth-source binding without --confirm=%s --yes\n", expectedConfirmation)
		return 2
	}

	pg, err := openStore(ctx, gf, logger)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 1
	}
	defer pg.Close()
	actorHMAC := (controlplane.Principal{Subject: *actor}).ActorHMAC()
	newAppID, err := pg.BindLegacyOrgAdminAuthSource(ctx, pgstore.BindLegacyOrgAdminAuthSourceInput{
		TenantID:  *tenantID,
		Source:    *source,
		Reason:    *reason,
		ActorHMAC: actorHMAC,
	})
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 1
	}
	fmt.Printf("bound tenant=%s admin_auth_source=%s new_app_id=%s; revoked existing devices and refresh sessions; client re-enrollment required\n", *tenantID, *source, newAppID)
	return 0
}

// --- apikey ---

func runAPIKey(ctx context.Context, logger *slog.Logger, gf globalFlags, args []string) int {
	if len(args) == 0 {
		fmt.Fprintln(os.Stderr, "usage: aifw-admin apikey create|list|revoke ...")
		return 2
	}
	switch args[0] {
	case "create":
		if len(args) < 2 || strings.TrimSpace(args[1]) == "" {
			fmt.Fprintln(os.Stderr, "apikey create <tenant>")
			return 2
		}
		tenantID := strings.TrimSpace(args[1])
		fs := flag.NewFlagSet("apikey create", flag.ContinueOnError)
		sub := fs.String("sub", "", "")
		var roles rolesFlag
		fs.Var(&roles, "role", "role (repeatable)")
		if err := fs.Parse(args[2:]); err != nil {
			return 2
		}
		if fs.NArg() != 0 {
			return unexpectedArgs("apikey create", fs.Args())
		}
		*sub = strings.TrimSpace(*sub)
		if *sub == "" {
			fmt.Fprintln(os.Stderr, "--sub required")
			return 2
		}
		if len(roles) == 0 {
			fmt.Fprintln(os.Stderr, "at least one --role is required")
			return 2
		}
		for i, role := range roles {
			roles[i] = strings.TrimSpace(role)
			if roles[i] == "" {
				fmt.Fprintln(os.Stderr, "--role must not be empty")
				return 2
			}
		}
		pg, err := openStore(ctx, gf, logger)
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			return 1
		}
		defer pg.Close()
		res, err := pg.CreateAPIKey(ctx, store.CreateAPIKeyInput{
			TenantID: tenantID,
			Sub:      *sub,
			Roles:    roles,
		})
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			return 1
		}
		fmt.Printf("id=%s prefix=%s\nplaintext=%s\n", res.ID, res.Prefix, string(res.Plaintext))
		for i := range res.Plaintext {
			res.Plaintext[i] = 0
		}
	case "list":
		if len(args) != 2 || strings.TrimSpace(args[1]) == "" {
			fmt.Fprintln(os.Stderr, "apikey list <tenant>")
			return 2
		}
		pg, err := openStore(ctx, gf, logger)
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			return 1
		}
		defer pg.Close()
		keys, err := pg.ListAPIKeys(ctx, strings.TrimSpace(args[1]))
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			return 1
		}
		for _, k := range keys {
			rv := ""
			if k.RevokedAt != nil {
				rv = " REVOKED"
			}
			fmt.Printf("%s %s sub=%s%s\n", k.Key.ID, k.Prefix, k.Key.Sub, rv)
		}
	case "revoke":
		if len(args) < 3 || strings.TrimSpace(args[1]) == "" || strings.TrimSpace(args[2]) == "" {
			fmt.Fprintln(os.Stderr, "apikey revoke <tenant> <id>")
			return 2
		}
		fs := flag.NewFlagSet("apikey revoke", flag.ContinueOnError)
		reason := fs.String("reason", "", "")
		confirm := fs.String("confirm", "", "")
		yes := fs.Bool("yes", false, "")
		if err := fs.Parse(args[3:]); err != nil {
			return 2
		}
		if fs.NArg() != 0 {
			return unexpectedArgs("apikey revoke", fs.Args())
		}
		*reason = strings.TrimSpace(*reason)
		if *reason == "" {
			fmt.Fprintln(os.Stderr, "--reason required")
			return 2
		}
		if *confirm != "REVOKE" || !*yes {
			fmt.Fprintln(os.Stderr, "refusing without --confirm=REVOKE --yes")
			return 2
		}
		pg, err := openStore(ctx, gf, logger)
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			return 1
		}
		defer pg.Close()
		tenantID := strings.TrimSpace(args[1])
		keyID := strings.TrimSpace(args[2])
		if err := pg.RevokeAPIKey(ctx, tenantID, keyID, *reason, nil); err != nil {
			fmt.Fprintln(os.Stderr, err)
			return 1
		}
		if err := pg.WriteAdminAudit(ctx, store.AdminAuditEvent{
			Action: "apikey.revoke", Target: keyID,
			TenantID: &tenantID, Reason: reason, Outcome: "ok",
		}); err != nil {
			fmt.Fprintln(os.Stderr, "API key was revoked, but the admin audit write failed:", err)
			return 1
		}
		fmt.Println("revoked")
	default:
		fmt.Fprintln(os.Stderr, "unknown apikey subcommand")
		return 2
	}
	return 0
}

// --- role ---

func runRole(ctx context.Context, logger *slog.Logger, gf globalFlags, args []string) int {
	if len(args) == 0 {
		fmt.Fprintln(os.Stderr, "usage: aifw-admin role create-version|promote ...")
		return 2
	}
	switch args[0] {
	case "create-version":
		fs := flag.NewFlagSet("role create-version", flag.ContinueOnError)
		path := fs.String("from-file", "", "")
		if err := fs.Parse(args[1:]); err != nil {
			return 2
		}
		if fs.NArg() != 0 {
			return unexpectedArgs("role create-version", fs.Args())
		}
		*path = strings.TrimSpace(*path)
		if *path == "" {
			fmt.Fprintln(os.Stderr, "--from-file required")
			return 2
		}
		pg, err := openStore(ctx, gf, logger)
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			return 1
		}
		defer pg.Close()
		raw, err := os.ReadFile(*path)
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			return 1
		}
		id, err := pg.CreateRoleVersion(ctx, store.CreateRoleVersionInput{
			Name: "default", SpecYAML: raw,
		})
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			return 1
		}
		fmt.Println(id)
	case "promote":
		if len(args) < 2 || strings.TrimSpace(args[1]) == "" {
			fmt.Fprintln(os.Stderr, "role promote <versionID>")
			return 2
		}
		fs := flag.NewFlagSet("role promote", flag.ContinueOnError)
		confirm := fs.String("confirm", "", "")
		yes := fs.Bool("yes", false, "")
		if err := fs.Parse(args[2:]); err != nil {
			return 2
		}
		if fs.NArg() != 0 {
			return unexpectedArgs("role promote", fs.Args())
		}
		if *confirm != "PROMOTE" || !*yes {
			fmt.Fprintln(os.Stderr, "refusing without --confirm=PROMOTE --yes")
			return 2
		}
		pg, err := openStore(ctx, gf, logger)
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			return 1
		}
		defer pg.Close()
		versionID := strings.TrimSpace(args[1])
		if err := pg.PromoteRoleVersion(ctx, versionID, nil); err != nil {
			fmt.Fprintln(os.Stderr, err)
			return 1
		}
		if err := pg.WriteAdminAudit(ctx, store.AdminAuditEvent{
			Action: "role.promote", Target: versionID, VersionTo: &versionID, Outcome: "ok",
		}); err != nil {
			fmt.Fprintln(os.Stderr, "role was promoted, but the admin audit write failed:", err)
			return 1
		}
		fmt.Println("promoted")
	default:
		fmt.Fprintln(os.Stderr, "unknown role subcommand")
		return 2
	}
	return 0
}

// --- gdpr ---

func runGDPR(ctx context.Context, logger *slog.Logger, gf globalFlags, args []string) int {
	if len(args) == 0 {
		fmt.Fprintln(os.Stderr, "usage: aifw-admin gdpr shred|erase ...")
		return 2
	}
	if args[0] == "erase" {
		return runGDPRErase(ctx, logger, gf, args[1:])
	}
	if args[0] != "shred" {
		fmt.Fprintln(os.Stderr, "usage: aifw-admin gdpr shred --tenant ID --confirm=SHRED --yes")
		return 2
	}
	fs := flag.NewFlagSet("gdpr shred", flag.ContinueOnError)
	tenantID := fs.String("tenant", "", "")
	confirm := fs.String("confirm", "", "")
	yes := fs.Bool("yes", false, "")
	if err := fs.Parse(args[1:]); err != nil {
		return 2
	}
	if fs.NArg() != 0 {
		return unexpectedArgs("gdpr shred", fs.Args())
	}
	*tenantID = strings.TrimSpace(*tenantID)
	if *tenantID == "" {
		fmt.Fprintln(os.Stderr, "--tenant required")
		return 2
	}
	if *confirm != "SHRED" || !*yes {
		fmt.Fprintln(os.Stderr, "refusing without --confirm=SHRED --yes")
		return 2
	}
	pg, err := openStore(ctx, gf, logger)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 1
	}
	defer pg.Close()
	if err := pg.ShredTenantSalt(ctx, *tenantID, nil); err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 1
	}
	if err := pg.WriteAdminAudit(ctx, store.AdminAuditEvent{
		Action: "gdpr.shred", Target: *tenantID,
		TenantID: tenantID, Outcome: "ok",
	}); err != nil {
		fmt.Fprintln(os.Stderr, "tenant salt was shredded, but the admin audit write failed:", err)
		return 1
	}
	fmt.Println("shredded")
	return 0
}

// runGDPRErase performs GDPR crypto-erasure: deletes the tenant salt and
// records a proof-of-erasure certificate.
func runGDPRErase(ctx context.Context, logger *slog.Logger, gf globalFlags, args []string) int {
	fs := flag.NewFlagSet("gdpr erase", flag.ContinueOnError)
	tenantID := fs.String("tenant", "", "")
	reason := fs.String("reason", "", "")
	confirm := fs.String("confirm", "", "")
	yes := fs.Bool("yes", false, "")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if fs.NArg() != 0 {
		return unexpectedArgs("gdpr erase", fs.Args())
	}
	*tenantID = strings.TrimSpace(*tenantID)
	*reason = strings.TrimSpace(*reason)
	if *tenantID == "" {
		fmt.Fprintln(os.Stderr, "--tenant required")
		return 2
	}
	if *reason == "" {
		fmt.Fprintln(os.Stderr, "--reason required")
		return 2
	}
	// gdpr erase is irreversible crypto-erasure (destroys the tenant salt) — gate
	// it like every other destructive command so a typo can't wipe the wrong tenant.
	if *confirm != "ERASE" || !*yes {
		fmt.Fprintln(os.Stderr, "refusing irreversible erase without --confirm=ERASE --yes")
		return 2
	}

	pg, err := openStore(ctx, gf, logger)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 1
	}
	defer pg.Close()

	pool := pg.Pool()
	tx, err := pool.Begin(ctx)
	if err != nil {
		fmt.Fprintln(os.Stderr, "begin tx:", err)
		return 1
	}
	defer tx.Rollback(ctx)

	// Read salt to confirm it exists.
	var salt []byte
	if err := tx.QueryRow(ctx,
		"SELECT salt FROM tenant_salts WHERE tenant_id=$1", *tenantID).Scan(&salt); err != nil {
		fmt.Fprintln(os.Stderr, "read salt:", err)
		return 1
	}
	defer func() {
		for i := range salt {
			salt[i] = 0
		}
	}()

	// Count affected audit records.
	var count int
	if err := tx.QueryRow(ctx,
		"SELECT COUNT(*) FROM audit_records WHERE tenant=$1", *tenantID).Scan(&count); err != nil {
		fmt.Fprintln(os.Stderr, "count records:", err)
		return 1
	}

	// Delete the salt (hard delete — makes HMAC re-identification impossible).
	if _, err := tx.Exec(ctx,
		"DELETE FROM tenant_salts WHERE tenant_id=$1", *tenantID); err != nil {
		fmt.Fprintln(os.Stderr, "delete salt:", err)
		return 1
	}

	// Build certificate.
	now := time.Now().UTC()
	type certRecord struct {
		Tenant          string    `json:"tenant"`
		ErasedAt        time.Time `json:"erased_at"`
		Reason          string    `json:"reason"`
		RecordsAffected int       `json:"records_affected"`
		SaltDestroyed   bool      `json:"salt_destroyed"`
	}
	cert := certRecord{
		Tenant:          *tenantID,
		ErasedAt:        now,
		Reason:          *reason,
		RecordsAffected: count,
		SaltDestroyed:   true,
	}

	certJSON, err := json.Marshal(cert)
	if err != nil {
		fmt.Fprintln(os.Stderr, "marshal cert:", err)
		return 1
	}
	h := sha256.Sum256(certJSON)
	certHash := hex.EncodeToString(h[:])

	// Insert certificate.
	var certID string
	if err := tx.QueryRow(ctx, `
		INSERT INTO gdpr_erasure_certificates (tenant, erased_at, reason, records_affected, salt_destroyed, certificate_hash)
		VALUES ($1, $2, $3, $4, $5, $6)
		RETURNING id`,
		cert.Tenant, cert.ErasedAt, cert.Reason, cert.RecordsAffected, cert.SaltDestroyed, h[:],
	).Scan(&certID); err != nil {
		fmt.Fprintln(os.Stderr, "insert certificate:", err)
		return 1
	}
	if _, err := tx.Exec(ctx, `
		INSERT INTO audit_admin (tenant_id, actor_hmac, action, target, reason, outcome)
		VALUES ($1, $2, 'gdpr.erase', $1, $3, 'ok')`, *tenantID, []byte{}, *reason); err != nil {
		fmt.Fprintln(os.Stderr, "insert admin audit:", err)
		return 1
	}

	if err := tx.Commit(ctx); err != nil {
		fmt.Fprintln(os.Stderr, "commit:", err)
		return 1
	}

	fmt.Printf("erased tenant=%s records=%d certificate_id=%s hash=%s\n",
		*tenantID, count, certID, certHash)
	return 0
}

// --- report ---

func runReport(ctx context.Context, logger *slog.Logger, gf globalFlags, args []string) int {
	if len(args) == 0 {
		fmt.Fprintln(os.Stderr, "usage: aifw-admin report generate|verify-chain|diagnose-chain ...")
		return 2
	}
	switch args[0] {
	case "generate":
		return runReportGenerate(ctx, logger, gf, args[1:])
	case "verify-chain":
		return runReportVerifyChain(ctx, logger, gf, args[1:])
	case "diagnose-chain":
		return runReportDiagnoseChain(ctx, logger, gf, args[1:])
	default:
		fmt.Fprintf(os.Stderr, "unknown report subcommand %q\n", args[0])
		return 2
	}
}

func runReportDiagnoseChain(ctx context.Context, logger *slog.Logger, gf globalFlags, args []string) int {
	fs := flag.NewFlagSet("report diagnose-chain", flag.ContinueOnError)
	tenantID := fs.String("tenant", "", "exact tenant ID")
	recordID := fs.String("record-id", "", "exact audit record UUID")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if fs.NArg() != 0 {
		return unexpectedArgs("report diagnose-chain", fs.Args())
	}
	*tenantID = strings.TrimSpace(*tenantID)
	*recordID = strings.TrimSpace(*recordID)
	if *tenantID == "" || len(*tenantID) > 128 || *recordID == "" {
		fmt.Fprintln(os.Stderr, "--tenant and --record-id are required")
		return 2
	}
	parsedRecordID, err := uuid.Parse(*recordID)
	if err != nil || parsedRecordID.String() != strings.ToLower(*recordID) {
		fmt.Fprintln(os.Stderr, "--record-id must be an exact UUID")
		return 2
	}

	pg, err := openStore(ctx, gf, logger)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 1
	}
	defer pg.Close()

	diagnostic, err := audit.NewPGAuditStore(pg.Pool()).DiagnoseRecord(ctx, *tenantID, *recordID)
	if err != nil {
		fmt.Fprintln(os.Stderr, "diagnose record:", err)
		return 1
	}
	encoder := json.NewEncoder(os.Stdout)
	encoder.SetIndent("", "  ")
	if err := encoder.Encode(diagnostic); err != nil {
		fmt.Fprintln(os.Stderr, "encode diagnostic:", err)
		return 1
	}
	return 0
}

func runReportGenerate(ctx context.Context, logger *slog.Logger, gf globalFlags, args []string) int {
	fs := flag.NewFlagSet("report generate", flag.ContinueOnError)
	tenantID := fs.String("tenant", "", "")
	frameworksRaw := fs.String("framework", "", "comma-separated framework names")
	fromStr := fs.String("from", "", "start date YYYY-MM-DD")
	toStr := fs.String("to", "", "end date YYYY-MM-DD (exclusive)")
	format := fs.String("format", "json", "pdf|json|oscal")
	output := fs.String("output", "", "output file path")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if fs.NArg() != 0 {
		return unexpectedArgs("report generate", fs.Args())
	}
	*tenantID = strings.TrimSpace(*tenantID)
	*frameworksRaw = strings.TrimSpace(*frameworksRaw)
	*output = strings.TrimSpace(*output)
	if *tenantID == "" || *frameworksRaw == "" || *fromStr == "" || *toStr == "" || *output == "" {
		fmt.Fprintln(os.Stderr, "usage: aifw-admin report generate --tenant T --framework F[,F] --from DATE --to DATE --format pdf|json|oscal --output FILE")
		return 2
	}

	from, err := time.Parse("2006-01-02", *fromStr)
	if err != nil {
		fmt.Fprintln(os.Stderr, "--from:", err)
		return 2
	}
	to, err := time.Parse("2006-01-02", *toStr)
	if err != nil {
		fmt.Fprintln(os.Stderr, "--to:", err)
		return 2
	}
	if !from.Before(to) {
		fmt.Fprintln(os.Stderr, "--from must be before --to")
		return 2
	}

	frameworks := strings.Split(*frameworksRaw, ",")
	for i := range frameworks {
		frameworks[i] = strings.TrimSpace(frameworks[i])
		if frameworks[i] == "" {
			fmt.Fprintln(os.Stderr, "--framework must not contain empty values")
			return 2
		}
	}
	switch *format {
	case "json", "pdf", "oscal":
	default:
		fmt.Fprintf(os.Stderr, "unknown format %q — use pdf, json, or oscal\n", *format)
		return 2
	}

	pg, err := openStore(ctx, gf, logger)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 1
	}
	defer pg.Close()

	auditStore := audit.NewPGAuditStore(pg.Pool())

	mappings, err := compliance.LoadEmbeddedMappings()
	if err != nil {
		fmt.Fprintln(os.Stderr, "load mappings:", err)
		return 1
	}

	reporter := compliance.NewReporter(auditStore, mappings)
	report, err := reporter.Generate(ctx, compliance.ReportRequest{
		Tenant:     *tenantID,
		Frameworks: frameworks,
		From:       from,
		To:         to,
	})
	if err != nil {
		fmt.Fprintln(os.Stderr, "generate report:", err)
		return 1
	}

	var data []byte
	switch *format {
	case "json":
		data, err = compliance.RenderJSON(report)
	case "pdf":
		data, err = compliance.RenderPDF(report)
	case "oscal":
		data, err = compliance.RenderOSCAL(report)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "render:", err)
		return 1
	}

	if err := writePrivateFileAtomic(*output, data); err != nil {
		fmt.Fprintln(os.Stderr, "write output:", err)
		return 1
	}
	fmt.Printf("report written to %s (%d bytes)\n", *output, len(data))
	return 0
}

func runReportVerifyChain(ctx context.Context, logger *slog.Logger, gf globalFlags, args []string) int {
	fs := flag.NewFlagSet("report verify-chain", flag.ContinueOnError)
	tenantID := fs.String("tenant", "", "")
	fromStr := fs.String("from", "", "start date YYYY-MM-DD")
	toStr := fs.String("to", "", "end date YYYY-MM-DD (exclusive)")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if fs.NArg() != 0 {
		return unexpectedArgs("report verify-chain", fs.Args())
	}
	*tenantID = strings.TrimSpace(*tenantID)
	if *tenantID == "" {
		fmt.Fprintln(os.Stderr, "--tenant required")
		return 2
	}

	var from, to time.Time
	var err error
	if *fromStr != "" {
		from, err = time.Parse("2006-01-02", *fromStr)
		if err != nil {
			fmt.Fprintln(os.Stderr, "--from:", err)
			return 2
		}
	}
	if *toStr != "" {
		to, err = time.Parse("2006-01-02", *toStr)
		if err != nil {
			fmt.Fprintln(os.Stderr, "--to:", err)
			return 2
		}
	}
	if !from.IsZero() && !to.IsZero() && !from.Before(to) {
		fmt.Fprintln(os.Stderr, "--from must be before --to")
		return 2
	}

	pg, err := openStore(ctx, gf, logger)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 1
	}
	defer pg.Close()

	auditStore := audit.NewPGAuditStore(pg.Pool())
	scan, err := auditStore.ScanChain(ctx, audit.RecordQuery{
		Tenant: *tenantID,
		From:   from,
		To:     to,
	}, audit.DefaultChainScanPageSize, nil)
	if err != nil {
		fmt.Fprintln(os.Stderr, "scan records:", err)
		return 1
	}
	if scan.OK {
		fmt.Printf("OK — %d of %d records verified\n", scan.Scanned, scan.Total)
		return 0
	}
	if scan.BrokenAtID != "" {
		fmt.Fprintf(os.Stderr, "BROKEN at record %s: %s\n", scan.BrokenAtID, scan.Message)
	} else {
		fmt.Fprintln(os.Stderr, "BROKEN:", scan.Message)
	}
	return 1
}

// --- helpers ---

type rolesFlag []string

func (r *rolesFlag) String() string     { return strings.Join(*r, ",") }
func (r *rolesFlag) Set(s string) error { *r = append(*r, s); return nil }

func unexpectedArgs(command string, args []string) int {
	if len(args) == 0 {
		return 0
	}
	fmt.Fprintf(os.Stderr, "%s: unexpected argument %q\n", command, args[0])
	return 2
}

func hasFlag(args []string, name string) bool {
	prefix := "--" + name
	for _, arg := range args {
		if arg == prefix || strings.HasPrefix(arg, prefix+"=") {
			return true
		}
	}
	return false
}

func writePrivateFileAtomic(path string, data []byte) (retErr error) {
	if strings.TrimSpace(path) == "" {
		return fmt.Errorf("output path is empty")
	}
	dir := filepath.Dir(path)
	tmp, err := os.CreateTemp(dir, ".aifw-report-*")
	if err != nil {
		return err
	}
	tmpPath := tmp.Name()
	defer func() {
		_ = tmp.Close()
		if retErr != nil {
			_ = os.Remove(tmpPath)
		}
	}()
	if err := tmp.Chmod(0o600); err != nil {
		return err
	}
	if _, err := tmp.Write(data); err != nil {
		return err
	}
	if err := tmp.Sync(); err != nil {
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpPath, path); err != nil {
		return err
	}
	return nil
}
