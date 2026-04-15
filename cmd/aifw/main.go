// Command aifw is the AI Firewall proxy daemon.
//
// At this stage of development the binary only loads (later: validates) a
// configuration file and prints its build version. As Slice 1+ packages
// land it will wire identity → policy → detection → proxy together.
package main

import (
	"flag"
	"fmt"
	"os"

	"github.com/aifw/aifw/internal/version"
)

func main() {
	var (
		configPath  = flag.String("config", "", "path to firewall config file (YAML)")
		showVersion = flag.Bool("version", false, "print build version and exit")
	)
	flag.Parse()

	if *showVersion {
		fmt.Printf("aifw %s\n", version.Version)
		return
	}

	if *configPath == "" {
		fmt.Fprintln(os.Stderr, "aifw: --config is required")
		os.Exit(2)
	}

	// TODO(slice-1): load config, init shared store, init identity, start proxy.
	fmt.Printf("aifw %s — config=%s (not yet wired; awaiting Slice 1 implementation)\n",
		version.Version, *configPath)
}
