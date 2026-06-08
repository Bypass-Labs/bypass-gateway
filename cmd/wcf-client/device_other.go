//go:build !windows && !darwin && !linux

package main

// collectPlatformInfo is a no-op on unsupported platforms.
func collectPlatformInfo(_ *DeviceInfo) {}
