//go:build !windows

package main

import (
	"fmt"
	"os"
)

// showFatalError prints the error to stderr on non-Windows platforms.
func showFatalError(msg string) {
	fmt.Fprintln(os.Stderr, "FATAL:", msg)
}
