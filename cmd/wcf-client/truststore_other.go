//go:build !windows && !darwin && !linux

package main

// installCATrust is not yet implemented on this platform.
func installCATrust(_ string) error { return nil }

// isCATrusted returns false on this platform.
func isCATrusted(_ string) bool { return false }

func isCATrustCleanupRequired() bool { return false }

// removeCATrust is a no-op on this platform.
func removeCATrust(_ string) error { return nil }
