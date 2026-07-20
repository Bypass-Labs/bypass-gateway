//go:build linux

package main

import (
	"os"
	"strconv"
)

// runningAsBackgroundService identifies the process systemd directly started.
// SYSTEMD_EXEC_PID is inherited by descendants, so matching it to our own PID
// avoids treating a client launched from a systemd-managed terminal as a
// background service. This also covers units written by older WCF versions.
func runningAsBackgroundService() bool {
	pid, err := strconv.Atoi(os.Getenv("SYSTEMD_EXEC_PID"))
	return err == nil && pid > 0 && pid == os.Getpid()
}
