//go:build !windows

package main

// setSystemProxy is not yet implemented on non-Windows platforms.
// Users should set HTTPS_PROXY/HTTP_PROXY manually (see dashboard Setup Guide).
func setSystemProxy(_, _ string) error { return nil }

// clearSystemProxy is a no-op on non-Windows platforms.
func clearSystemProxy(_ string) error { return nil }

// isSystemProxySet always returns false on non-Windows platforms.
func isSystemProxySet(_ string) bool { return false }
