//go:build !windows

package main

func validateMSIUserContext(_ string, _ bool) error {
	return nil
}

func validateNoOrphanedWindowsRouting() error { return nil }
