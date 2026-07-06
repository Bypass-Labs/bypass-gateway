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
	"strings"
	"time"

	"github.com/aifw/aifw/internal/audit"
	"github.com/aifw/aifw/internal/compliance"
	"github.com/aifw/aifw/internal/store"
	"github.com/aifw/aifw/internal/store/migrate"
	"github.com/aifw/aifw/internal/store/seed"
)

// --- migrate ---

func runMigrate(ctx context.Context, logger *slog.Logger, gf globalFlags, args []string) int {
	if len(args) == 0 {
		fmt.Fprintln(os.Stderr, "usage: aifw-admin migrate up|down|status|verify")
		return 2
	}
	pg, err := openStore(ctx, gf, logger)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 1
	}
	defer pg.Close()

	switch args[0] {
	case "up":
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
		if err := migrate.Status(ctx, pg.DB()); err != nil {
			fmt.Fprintln(os.Stderr, err)
			return 1
		}
	case "verify":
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
		if *confirm != "DOWN" || !*yes {
			fmt.Fprintln(os.Stderr, "refusing destructive migrate down without --confirm=DOWN --yes")
			return 2
		}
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
	pg, err := openStore(ctx, gf, logger)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 1
	}
	defer pg.Close()
	switch args[0] {
	case "list":
		ts, err := pg.ListTenants(ctx)
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			return 1
		}
		for _, t := range ts {
			fmt.Println(t.ID)
		}
	case "get":
		if len(args) < 2 {
			fmt.Fprintln(os.Stderr, "tenant get <id>")
			return 2
		}
		t, err := pg.GetTenant(ctx, args[1])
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

// --- apikey ---

func runAPIKey(ctx context.Context, logger *slog.Logger, gf globalFlags, args []string) int {
	if len(args) == 0 {
		fmt.Fprintln(os.Stderr, "usage: aifw-admin apikey create|list|revoke ...")
		return 2
	}
	pg, err := openStore(ctx, gf, logger)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 1
	}
	defer pg.Close()
	switch args[0] {
	case "create":
		if len(args) < 2 {
			fmt.Fprintln(os.Stderr, "apikey create <tenant>")
			return 2
		}
		tenantID := args[1]
		fs := flag.NewFlagSet("apikey create", flag.ContinueOnError)
		sub := fs.String("sub", "", "")
		var roles rolesFlag
		fs.Var(&roles, "role", "role (repeatable)")
		if err := fs.Parse(args[2:]); err != nil {
			return 2
		}
		if *sub == "" {
			fmt.Fprintln(os.Stderr, "--sub required")
			return 2
		}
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
		if len(args) < 2 {
			fmt.Fprintln(os.Stderr, "apikey list <tenant>")
			return 2
		}
		keys, err := pg.ListAPIKeys(ctx, args[1])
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
		if len(args) < 3 {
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
		if *confirm != "REVOKE" || !*yes {
			fmt.Fprintln(os.Stderr, "refusing without --confirm=REVOKE --yes")
			return 2
		}
		if err := pg.RevokeAPIKey(ctx, args[1], args[2], *reason, nil); err != nil {
			fmt.Fprintln(os.Stderr, err)
			return 1
		}
		_ = pg.WriteAdminAudit(ctx, store.AdminAuditEvent{
			Action: "apikey.revoke", Target: args[2],
			TenantID: strPtr(args[1]), Reason: reason, Outcome: "ok",
		})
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
	pg, err := openStore(ctx, gf, logger)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 1
	}
	defer pg.Close()
	switch args[0] {
	case "create-version":
		fs := flag.NewFlagSet("role create-version", flag.ContinueOnError)
		path := fs.String("from-file", "", "")
		if err := fs.Parse(args[1:]); err != nil {
			return 2
		}
		if *path == "" {
			fmt.Fprintln(os.Stderr, "--from-file required")
			return 2
		}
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
		if len(args) < 2 {
			fmt.Fprintln(os.Stderr, "role promote <versionID>")
			return 2
		}
		fs := flag.NewFlagSet("role promote", flag.ContinueOnError)
		confirm := fs.String("confirm", "", "")
		yes := fs.Bool("yes", false, "")
		if err := fs.Parse(args[2:]); err != nil {
			return 2
		}
		if *confirm != "PROMOTE" || !*yes {
			fmt.Fprintln(os.Stderr, "refusing without --confirm=PROMOTE --yes")
			return 2
		}
		if err := pg.PromoteRoleVersion(ctx, args[1], nil); err != nil {
			fmt.Fprintln(os.Stderr, err)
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
	_ = pg.WriteAdminAudit(ctx, store.AdminAuditEvent{
		Action: "gdpr.shred", Target: *tenantID,
		TenantID: tenantID, Outcome: "ok",
	})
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
		fmt.Fprintln(os.Stderr, "usage: aifw-admin report generate|verify-chain ...")
		return 2
	}
	switch args[0] {
	case "generate":
		return runReportGenerate(ctx, logger, gf, args[1:])
	case "verify-chain":
		return runReportVerifyChain(ctx, logger, gf, args[1:])
	default:
		fmt.Fprintf(os.Stderr, "unknown report subcommand %q\n", args[0])
		return 2
	}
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

	frameworks := strings.Split(*frameworksRaw, ",")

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
	default:
		fmt.Fprintf(os.Stderr, "unknown format %q — use pdf, json, or oscal\n", *format)
		return 2
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "render:", err)
		return 1
	}

	if err := os.WriteFile(*output, data, 0o644); err != nil {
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

	pg, err := openStore(ctx, gf, logger)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 1
	}
	defer pg.Close()

	auditStore := audit.NewPGAuditStore(pg.Pool())
	records, total, err := auditStore.QueryRecords(ctx, audit.RecordQuery{
		Tenant: *tenantID,
		From:   from,
		To:     to,
		Limit:  100000, // fetch all for chain verification
	})
	if err != nil {
		fmt.Fprintln(os.Stderr, "query records:", err)
		return 1
	}
	// Fail closed if the query was truncated: verifying only the newest 100000
	// and printing "OK" would leave tampering in older records undetected.
	if len(records) < total {
		fmt.Fprintf(os.Stderr, "BROKEN: only %d of %d records fetched (limit exceeded); cannot verify the full chain\n", len(records), total)
		return 1
	}

	ordered, ok := audit.OrderRecordsByChain(records)
	if !ok {
		fmt.Println("BROKEN: chain links are branched or incomplete")
		return 1
	}

	v := audit.Verifier{}
	result := v.Verify(ordered)
	if result.OK {
		fmt.Printf("OK — %d of %d records verified\n", len(records), total)
		return 0
	}
	fmt.Fprintf(os.Stderr, "BROKEN at record %s\n", result.BrokenAtID)
	return 1
}

// --- helpers ---

type rolesFlag []string

func (r *rolesFlag) String() string     { return strings.Join(*r, ",") }
func (r *rolesFlag) Set(s string) error { *r = append(*r, s); return nil }

func strPtr(s string) *string { return &s }
