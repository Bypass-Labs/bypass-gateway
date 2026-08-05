// Command aifw-admin is the operational CLI for the AI Firewall.
//
// Slice 5 adds Postgres-backed store management: migrations, seed,
// tenants, API keys, roles, catalog, and GDPR crypto-shred. Every
// destructive operation is guarded by a --confirm=WORD + --yes gate.
package main

import (
	"context"
	"flag"
	"fmt"
	"log/slog"
	"os"
	"strings"
	"time"

	"github.com/aifw/aifw/internal/store/pgstore"
	"github.com/aifw/aifw/internal/version"
)

// globalFlags hold the flags parsed before the subcommand name.
type globalFlags struct {
	databaseURL string
	devMode     bool
}

func main() {
	os.Exit(runCLI(os.Args[1:]))
}

func runCLI(args []string) int {
	flag.Usage = usage
	// Pre-parse --database-url so it can appear before or after the
	// subcommand. Any unknown flag triggers usage.
	gf := globalFlags{
		databaseURL: os.Getenv("DATABASE_URL"),
		devMode:     os.Getenv("AIFW_DEV") == "1",
	}

	rest := []string{}
	for i := 0; i < len(args); i++ {
		a := args[i]
		switch {
		case a == "--database-url":
			if i+1 >= len(args) || args[i+1] == "" {
				fmt.Fprintln(os.Stderr, "aifw-admin: --database-url requires a value")
				return 2
			}
			gf.databaseURL = args[i+1]
			i++
		case strings.HasPrefix(a, "--database-url="):
			gf.databaseURL = strings.TrimPrefix(a, "--database-url=")
			if gf.databaseURL == "" {
				fmt.Fprintln(os.Stderr, "aifw-admin: --database-url requires a value")
				return 2
			}
		case a == "--dev":
			gf.devMode = true
		default:
			rest = append(rest, a)
		}
	}
	if len(rest) == 0 {
		usage()
		return 2
	}

	logger := slog.New(slog.NewTextHandler(os.Stderr, nil))
	ctx := context.Background()

	cmd := rest[0]
	cargs := rest[1:]

	var exit int
	switch cmd {
	case "help", "--help", "-h":
		if len(cargs) != 0 {
			fmt.Fprintln(os.Stderr, "aifw-admin: help does not accept arguments")
			exit = 2
			break
		}
		usage()
	case "version":
		if len(cargs) != 0 {
			fmt.Fprintln(os.Stderr, "aifw-admin: version does not accept arguments")
			exit = 2
		} else {
			fmt.Printf("aifw-admin %s\n", version.Version)
		}
	case "migrate":
		exit = runMigrate(ctx, logger, gf, cargs)
	case "seed":
		exit = runSeed(ctx, logger, gf, cargs)
	case "tenant":
		exit = runTenant(ctx, logger, gf, cargs)
	case "org":
		exit = runOrg(ctx, logger, gf, cargs)
	case "apikey":
		exit = runAPIKey(ctx, logger, gf, cargs)
	case "role":
		exit = runRole(ctx, logger, gf, cargs)
	case "gdpr":
		exit = runGDPR(ctx, logger, gf, cargs)
	case "report":
		exit = runReport(ctx, logger, gf, cargs)
	default:
		fmt.Fprintf(os.Stderr, "aifw-admin: unknown subcommand %q\n", cmd)
		usage()
		exit = 2
	}
	return exit
}

func usage() {
	fmt.Fprintln(os.Stderr, `usage: aifw-admin [--database-url DSN] <subcommand> [flags]

Subcommands:
  version                              print build version
  migrate up|down|status|verify        apply or inspect migrations
  seed --tenants-dir D --roles R --catalog C
                                       seed store from YAML (once per DB)
  tenant list | get ID                 query tenants
  org bind-auth-source --tenant T --source builtin|firebase|native
          --actor OPERATOR --reason R --confirm=BIND:T:SOURCE --yes
                                       bind one pre-v31 legacy organization
  apikey create TENANT --sub S --role R [--role R...]
                                       create a new API key (plaintext once)
  apikey list TENANT                   list API keys for a tenant
  apikey revoke TENANT ID --reason R --confirm=REVOKE --yes
                                       revoke an API key
  role create-version --from-file F    upload a new role version
  role promote VERSIONID --confirm=PROMOTE --yes
                                       make a role version live
  gdpr shred --tenant ID --confirm=SHRED --yes
                                       zero the tenant salt
  gdpr erase --tenant ID --reason R --confirm=ERASE --yes   GDPR crypto-erase (delete salt + certificate)
  report generate --tenant T --framework F[,F] --from DATE --to DATE
          --format pdf|json|oscal --output FILE
                                       generate compliance report
  report verify-chain --tenant T --from DATE --to DATE
                                       verify audit hash chain
  report diagnose-chain --tenant T --record-id UUID
                                       print a sanitized exact-record diagnosis

Global:
	  --database-url DSN                 or $DATABASE_URL
  --dev                                allow sslmode=disable / require`)
}

// openStore is the common pgstore open path for every subcommand.
func openStore(ctx context.Context, gf globalFlags, logger *slog.Logger) (*pgstore.PG, error) {
	if strings.TrimSpace(gf.databaseURL) == "" {
		return nil, fmt.Errorf("aifw-admin: --database-url or $DATABASE_URL required")
	}
	return pgstore.Open(ctx, pgstore.Options{
		DSN:                 gf.databaseURL,
		Logger:              logger.With("component", "pgstore"),
		DevMode:             gf.devMode,
		AuthQueryTimeout:    5 * time.Second,
		ReadQueryTimeout:    5 * time.Second,
		MigrateQueryTimeout: 30 * time.Second,
	})
}
