package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"log/slog"
	"os"
	"strings"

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
	if len(args) == 0 || args[0] != "shred" {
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

// --- helpers ---

type rolesFlag []string

func (r *rolesFlag) String() string     { return strings.Join(*r, ",") }
func (r *rolesFlag) Set(s string) error { *r = append(*r, s); return nil }

func strPtr(s string) *string { return &s }
