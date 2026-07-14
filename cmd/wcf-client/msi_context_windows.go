//go:build windows

package main

import (
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"
)

const (
	windowsWCFRegistryKey        = `SOFTWARE\WCF`
	windowsWCFOwnerValue         = "OwnerSID"
	windowsWCFInstallMarkerValue = "CurrentMSIInstalled"
)

func currentWindowsUserSID() (string, error) {
	token := windows.GetCurrentProcessToken()
	user, err := token.GetTokenUser()
	if err != nil {
		return "", fmt.Errorf("inspect Windows process user: %w", err)
	}
	return user.User.Sid.String(), nil
}

func installedWindowsOwnerSID() (string, bool, error) {
	key, err := registry.OpenKey(registry.LOCAL_MACHINE, windowsWCFRegistryKey, registry.QUERY_VALUE)
	if errors.Is(err, registry.ErrNotExist) {
		return "", false, nil
	}
	if err != nil {
		return "", false, fmt.Errorf("read WCF installation owner: %w", err)
	}
	defer key.Close()
	owner, _, err := key.GetStringValue(windowsWCFOwnerValue)
	if errors.Is(err, registry.ErrNotExist) {
		return "", false, nil
	}
	if err != nil {
		return "", false, fmt.Errorf("read WCF installation owner: %w", err)
	}
	owner = strings.TrimSpace(owner)
	if owner == "" {
		return "", false, fmt.Errorf("WCF installation owner record is empty")
	}
	return owner, true, nil
}

func currentWindowsMSIInstalled() (bool, error) {
	key, err := registry.OpenKey(registry.LOCAL_MACHINE, windowsWCFRegistryKey, registry.QUERY_VALUE)
	if errors.Is(err, registry.ErrNotExist) {
		return false, nil
	}
	if err != nil {
		return false, fmt.Errorf("read WCF installation marker: %w", err)
	}
	defer key.Close()
	value, _, err := key.GetIntegerValue(windowsWCFInstallMarkerValue)
	if errors.Is(err, registry.ErrNotExist) {
		return false, nil
	}
	if err != nil {
		return false, fmt.Errorf("read WCF installation marker: %w", err)
	}
	if value != 1 {
		return false, fmt.Errorf("WCF installation marker is invalid")
	}
	return true, nil
}

func validateMSIUserContext(expectedSID string, requireLegacyProfile bool) error {
	token := windows.GetCurrentProcessToken()
	user, err := token.GetTokenUser()
	if err != nil {
		return fmt.Errorf("inspect MSI process user: %w", err)
	}
	serviceAccount := user.User.Sid.IsWellKnown(windows.WinLocalSystemSid) ||
		user.User.Sid.IsWellKnown(windows.WinLocalServiceSid) ||
		user.User.Sid.IsWellKnown(windows.WinNetworkServiceSid)

	interactiveSID, err := windows.CreateWellKnownSid(windows.WinInteractiveSid)
	if err != nil {
		return fmt.Errorf("create Windows interactive SID: %w", err)
	}
	interactiveGroup, err := token.IsMember(interactiveSID)
	if err != nil {
		return fmt.Errorf("inspect MSI interactive token membership: %w", err)
	}
	serviceSID, err := windows.CreateWellKnownSid(windows.WinServiceSid)
	if err != nil {
		return fmt.Errorf("create Windows service SID: %w", err)
	}
	serviceGroup, err := token.IsMember(serviceSID)
	if err != nil {
		return fmt.Errorf("inspect MSI service token membership: %w", err)
	}
	var sessionID uint32
	if err := windows.ProcessIdToSessionId(windows.GetCurrentProcessId(), &sessionID); err != nil {
		return fmt.Errorf("inspect MSI process session: %w", err)
	}
	if err := validateMSIUserContextFacts(msiUserContextFacts{
		serviceAccount:   serviceAccount,
		interactiveGroup: interactiveGroup,
		serviceGroup:     serviceGroup,
		sessionID:        sessionID,
	}); err != nil {
		return err
	}
	actualSID := user.User.Sid.String()
	if err := validateExpectedMSIUserSID(actualSID, expectedSID); err != nil {
		return err
	}
	owner, ownerExists, err := installedWindowsOwnerSID()
	if err != nil {
		return err
	}
	if err := validateInstalledOwnerSID(actualSID, owner, ownerExists); err != nil {
		return err
	}
	if requireLegacyProfile && !ownerExists {
		if err := validateLegacyClientProfile(configDir()); err != nil {
			return fmt.Errorf("cannot assign ownership while upgrading the legacy WCF installation: %w", err)
		}
	}
	return nil
}

func validateLegacyClientProfile(stateDir string) error {
	configFile := filepath.Join(stateDir, "client-config.json")
	data, exists, err := readBoundedRegularFile(configFile, maxUpgradeConfigBytes)
	if err != nil {
		return fmt.Errorf("inspect current-user WCF profile: %w", err)
	}
	if !exists {
		return fmt.Errorf("no WCF profile belongs to the signed-in user; launch v1.0.9 once as its original user, then retry the upgrade")
	}
	cfg, err := decodePersistedClientConfig(data)
	if err != nil {
		return fmt.Errorf("read current-user WCF profile: %w", err)
	}
	if err := validatePersistedClientAddresses(cfg); err != nil {
		return err
	}
	return nil
}

func validateWindowsRuntimeOwner() error {
	owner, exists, err := installedWindowsOwnerSID()
	if err != nil {
		return err
	}
	installed, err := currentWindowsMSIInstalled()
	if err != nil {
		return err
	}
	actual, err := currentWindowsUserSID()
	if err != nil {
		return err
	}
	return validateRuntimeOwnerState(actual, owner, exists, installed)
}

func validateNoOrphanedWindowsRouting() error {
	inetKey, err := registry.OpenKey(registry.CURRENT_USER,
		`Software\Microsoft\Windows\CurrentVersion\Internet Settings`, registry.QUERY_VALUE)
	if err != nil && !errors.Is(err, registry.ErrNotExist) {
		return fmt.Errorf("inspect browser routing before uninstall: %w", err)
	}
	if err == nil {
		defer inetKey.Close()
		pac, readErr := readWindowsRegistryString(inetKey, "AutoConfigURL")
		if readErr != nil {
			return readErr
		}
		if isOwnedPACURL(pac.value, "") {
			return fmt.Errorf("WCF browser routing is active but its ownership configuration is missing")
		}
	}
	envKey, err := registry.OpenKey(registry.CURRENT_USER, `Environment`, registry.QUERY_VALUE)
	if err != nil && !errors.Is(err, registry.ErrNotExist) {
		return fmt.Errorf("inspect process routing before uninstall: %w", err)
	}
	if err == nil {
		defer envKey.Close()
		for _, name := range []string{"HTTP_PROXY", "HTTPS_PROXY", "NODE_EXTRA_CA_CERTS", "REQUESTS_CA_BUNDLE", "SSL_CERT_FILE"} {
			value, readErr := readWindowsRegistryString(envKey, name)
			if readErr != nil {
				return readErr
			}
			lower := strings.ToLower(value.value)
			if (name == "HTTP_PROXY" || name == "HTTPS_PROXY") && strings.HasPrefix(lower, "http://") {
				hostPort := strings.TrimPrefix(lower, "http://")
				host, _, splitErr := net.SplitHostPort(hostPort)
				if splitErr == nil && isLoopbackHostname(host) {
					return fmt.Errorf("loopback process routing is active but WCF ownership configuration is missing")
				}
			}
			pathValue := strings.ReplaceAll(lower, "/", `\`)
			if strings.HasSuffix(pathValue, `\wcf\ca\wfca.crt`) {
				return fmt.Errorf("WCF CA environment is active but its ownership configuration is missing")
			}
		}
	}
	if _, err := os.Lstat(localCATrustIdentityPath()); err == nil {
		return fmt.Errorf("WCF CA ownership evidence exists without client configuration")
	} else if !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("inspect WCF CA ownership evidence: %w", err)
	}
	return nil
}
