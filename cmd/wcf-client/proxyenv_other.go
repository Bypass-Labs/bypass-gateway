//go:build !windows && !darwin && !linux

package main

func systemProxySupported() bool { return false }

// setSystemProxy is not yet implemented on this platform.
// Users should set HTTPS_PROXY/HTTP_PROXY manually (see dashboard Setup Guide).
func setSystemProxy(_, _, _ string) error { return nil }

// clearSystemProxy is a no-op on this platform.
func clearSystemProxy(_, _, _ string) error { return nil }

func inspectSystemProxy(_, _ string) systemProxyHealth {
	return systemProxyHealth{
		State: routingStateUnsupported, Code: "routing_unsupported",
		Detail: "Automatic operating system routing is not supported on this platform.",
	}
}
