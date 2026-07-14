//go:build !windows

package main

import "fmt"

func runWindowsCATrustHelperMode(string) error {
	return fmt.Errorf("windows CA trust helper is unavailable on this platform")
}

func runWindowsCATrustLauncherMode(string) error {
	return fmt.Errorf("windows CA trust launcher is unavailable on this platform")
}

func windowsCATrustProcessExitCode(error) int { return 1 }
