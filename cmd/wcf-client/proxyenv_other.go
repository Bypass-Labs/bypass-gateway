//go:build !windows && !darwin

package main

func systemProxySupported() bool { return false }

// setSystemProxy is not yet implemented on this platform.
// Users should set HTTPS_PROXY/HTTP_PROXY manually (see dashboard Setup Guide).
func setSystemProxy(_, _, _ string) error { return nil }

// clearSystemProxy is a no-op on this platform.
func clearSystemProxy(_ string) error { return nil }

// isSystemProxySet always returns false on this platform.
func isSystemProxySet(_ string) bool { return false }
