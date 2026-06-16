//go:build windows

package main

import (
	"log/slog"
	"os/exec"
	"strings"
	"syscall"
	"unsafe"

	"golang.org/x/sys/windows/registry"
)

// collectPlatformInfo fills Windows-specific fields: domain, Entra join
// status, UPN, and OS version.
func collectPlatformInfo(d *DeviceInfo) {
	d.OSVersion = windowsVersion()
	d.Domain, d.Username = netGetJoinInfo(d.Username)
	d.EntraJoined, d.UPN = dsregStatus()

	// If we got a UPN from dsregcmd or the domain is an AD domain,
	// try to get the user's UPN from the registry or environment.
	if d.UPN == "" {
		d.UPN = registryUPN()
	}
}

// windowsVersion reads the OS version from the registry.
func windowsVersion() string {
	k, err := registry.OpenKey(registry.LOCAL_MACHINE,
		`SOFTWARE\Microsoft\Windows NT\CurrentVersion`, registry.READ)
	if err != nil {
		return "unknown"
	}
	defer k.Close()
	prod, _, _ := k.GetStringValue("ProductName")
	build, _, _ := k.GetStringValue("CurrentBuildNumber")
	if prod == "" {
		return "Windows " + build
	}
	if build != "" {
		return prod + " (" + build + ")"
	}
	return prod
}

// netGetJoinInfo calls NetGetJoinInformation to get the domain name
// and strips the domain prefix from the username if present.
func netGetJoinInfo(username string) (domain, cleanUser string) {
	cleanUser = username

	// Strip DOMAIN\user format.
	if i := strings.LastIndex(username, `\`); i >= 0 {
		domain = username[:i]
		cleanUser = username[i+1:]
		return domain, cleanUser
	}

	// Try the Win32 API for the computer's domain.
	netapi32 := syscall.NewLazyDLL("netapi32.dll")
	proc := netapi32.NewProc("NetGetJoinInformation")
	if proc.Find() != nil {
		return "", cleanUser
	}

	var nameBuf *uint16
	var joinStatus uint32
	r1, _, _ := proc.Call(0, uintptr(unsafe.Pointer(&nameBuf)), uintptr(unsafe.Pointer(&joinStatus)))
	if r1 != 0 || nameBuf == nil {
		return "", cleanUser
	}
	defer syscall.NewLazyDLL("netapi32.dll").NewProc("NetApiBufferFree").Call(uintptr(unsafe.Pointer(nameBuf)))

	// joinStatus: 0=Unknown, 1=Unjoined, 2=Workgroup, 3=Domain
	domain = syscall.UTF16ToString((*[256]uint16)(unsafe.Pointer(nameBuf))[:])
	if joinStatus < 3 {
		// Not domain-joined — clear domain but keep the workgroup name.
		domain = ""
	}
	return domain, cleanUser
}

// dsregStatus runs dsregcmd /status and parses the output for Azure AD
// join info and the user's UPN.
func dsregStatus() (entraJoined bool, upn string) {
	cmd := exec.Command("dsregcmd", "/status")
	hideConsole(cmd)
	out, err := cmd.Output()
	if err != nil {
		slog.Debug("dsregcmd failed", "err", err)
		return false, ""
	}
	lines := strings.Split(string(out), "\n")
	for _, line := range lines {
		line = strings.TrimSpace(line)
		if strings.HasPrefix(line, "AzureAdJoined") {
			if strings.Contains(line, "YES") {
				entraJoined = true
			}
		}
		if strings.HasPrefix(line, "WorkplaceJoined") {
			if strings.Contains(line, "YES") {
				entraJoined = true // workplace join also counts
			}
		}
		// The user's UPN appears as "UserEmail" in newer builds
		// or under the "User State" section.
		if strings.HasPrefix(line, "UserEmail") || strings.HasPrefix(line, "UserPrincipalName") {
			parts := strings.SplitN(line, ":", 2)
			if len(parts) == 2 {
				val := strings.TrimSpace(parts[1])
				if val != "" && val != "N/A" {
					upn = val
				}
			}
		}
	}
	return entraJoined, upn
}

// registryUPN reads the user's UPN from common registry locations.
func registryUPN() string {
	// Try the Entra ID / AAD user info.
	for _, path := range []string{
		`SOFTWARE\Microsoft\IdentityStore\Cache`,
		`SOFTWARE\Microsoft\Windows\CurrentVersion\Authentication\LogonUI`,
	} {
		k, err := registry.OpenKey(registry.CURRENT_USER, path, registry.READ)
		if err != nil {
			continue
		}
		if v, _, err := k.GetStringValue("LastLoggedOnSAMUser"); err == nil && strings.Contains(v, "@") {
			k.Close()
			return v
		}
		k.Close()
	}

	// Fall back to USERDOMAIN_ROAMINGPROFILE + USERNAME.
	// This won't be a true UPN but is useful for identification.
	return ""
}
