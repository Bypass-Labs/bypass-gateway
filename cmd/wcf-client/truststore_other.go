//go:build !windows && !darwin

package main

// installCATrust is not yet implemented on this platform.
func installCATrust(_ string) error { return nil }

// isCATrusted returns false on this platform.
func isCATrusted() bool { return false }

// removeCATrust is a no-op on this platform.
func removeCATrust() error { return nil }
