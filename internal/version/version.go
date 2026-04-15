// Package version exposes the build version embedded by the linker.
//
// The Version variable is set via -ldflags at build time (see Makefile).
// At runtime it is exposed via /version endpoints and stamped into every
// audit record.
package version

// Version is the build version of the firewall, set at link time.
// Defaults to "dev" when built without -ldflags.
var Version = "dev"
