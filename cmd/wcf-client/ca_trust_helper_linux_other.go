//go:build !linux

package main

import "fmt"

func runLinuxCATrustHelperMode(string) error {
	return fmt.Errorf("linux CA trust helper is unavailable on this platform")
}

func linuxCATrustProcessExitCode(error) int { return 1 }
