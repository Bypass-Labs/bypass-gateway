//go:build darwin

package main

import "os"

const darwinBackgroundServiceEnvironment = "WCF_BACKGROUND_SERVICE"

// runningAsBackgroundService identifies a process started by the WCF
// LaunchAgent. An explicit plist environment marker is more reliable than
// inspecting the parent process because launchd may re-parent processes and
// the client may already be running when a replacement agent starts.
func runningAsBackgroundService() bool {
	return os.Getenv(darwinBackgroundServiceEnvironment) == "1"
}
