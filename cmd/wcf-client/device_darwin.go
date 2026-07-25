//go:build darwin

package main

import (
	"os/exec"
	"strings"
)

// collectPlatformInfo fills macOS-specific fields.
func collectPlatformInfo(d *DeviceInfo) {
	if out, err := exec.Command("/usr/bin/sw_vers", "-productVersion").Output(); err == nil {
		d.OSVersion = "macOS " + strings.TrimSpace(string(out))
	}
}
