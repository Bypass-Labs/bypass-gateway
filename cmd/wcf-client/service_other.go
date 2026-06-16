//go:build !windows && !darwin && !linux

package main

import "fmt"

// InstallService is not supported on this platform.
func InstallService(_ *Config) error {
	return fmt.Errorf("service management is not supported on this platform")
}

// RemoveService is not supported on this platform.
func RemoveService() error {
	return fmt.Errorf("service management is not supported on this platform")
}

// applyRegistryConfig is a no-op on unsupported platforms.
func applyRegistryConfig(_ *Config) {}

// RunAsService is not supported on this platform.
func RunAsService() bool { return false }
