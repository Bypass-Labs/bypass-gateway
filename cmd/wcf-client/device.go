// device.go — cross-platform device information for enrollment.
package main

import (
	"os"
	"os/user"
	"runtime"
)

// DeviceInfo holds machine metadata sent during enrollment.
type DeviceInfo struct {
	Hostname    string `json:"hostname"`
	OS          string `json:"os"`
	OSVersion   string `json:"os_version"`
	Arch        string `json:"arch"`
	Username    string `json:"username"`
	Domain      string `json:"domain,omitempty"`
	EntraJoined bool   `json:"entra_joined,omitempty"`
	UPN         string `json:"upn,omitempty"`
}

// CollectDeviceInfo gathers machine metadata. Platform-specific details
// (domain, Entra join status, UPN) are filled in by collectPlatformInfo.
func CollectDeviceInfo() DeviceInfo {
	d := DeviceInfo{
		OS:   runtime.GOOS,
		Arch: runtime.GOARCH,
	}
	d.Hostname, _ = os.Hostname()
	if u, err := user.Current(); err == nil {
		d.Username = u.Username
	}
	collectPlatformInfo(&d)
	return d
}
