//go:build linux

package main

import (
	"os"
	"strings"
)

// collectPlatformInfo fills Linux-specific fields.
func collectPlatformInfo(d *DeviceInfo) {
	if data, err := os.ReadFile("/etc/os-release"); err == nil {
		for _, line := range strings.Split(string(data), "\n") {
			if strings.HasPrefix(line, "PRETTY_NAME=") {
				d.OSVersion = strings.Trim(strings.TrimPrefix(line, "PRETTY_NAME="), `"`)
				return
			}
		}
	}
}
