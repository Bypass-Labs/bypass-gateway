//go:build !windows

package main

// installCATrust is not yet implemented on non-Windows platforms.
func installCATrust(_ string) error { return nil }

// isCATrusted returns false on non-Windows platforms.
func isCATrusted() bool { return false }

// removeCATrust is a no-op on non-Windows platforms.
func removeCATrust() error { return nil }
