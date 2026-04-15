// Command aifw-admin is the operational CLI for the AI Firewall.
//
// It performs one-shot operations that should not require restarting the
// daemon: catalog import, policy validation, audit chain verification,
// GDPR erasure proof generation, etc. Subcommands are added as the
// corresponding internal packages are built out.
package main

import (
	"flag"
	"fmt"
	"os"

	"github.com/aifw/aifw/internal/version"
)

func main() {
	flag.Usage = usage
	flag.Parse()

	args := flag.Args()
	if len(args) == 0 {
		usage()
		os.Exit(2)
	}

	switch args[0] {
	case "version":
		fmt.Printf("aifw-admin %s\n", version.Version)
	default:
		fmt.Fprintf(os.Stderr, "aifw-admin: unknown subcommand %q\n", args[0])
		usage()
		os.Exit(2)
	}
}

func usage() {
	fmt.Fprintln(os.Stderr, `usage: aifw-admin <subcommand> [flags]

Subcommands:
  version              print build version

Coming with Slice 1+:
  catalog import       load a capability catalog YAML
  policy validate      validate a role YAML against the catalog
  audit verify         verify the audit chain end-to-end
  gdpr shred           perform a GDPR right-to-erasure (crypto-shredding)`)
}
