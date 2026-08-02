//go:build windows

package main

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"
)

func captureOwnedRoutingSnapshot(proxyAddr, dashboardAddr, caCertPath string) (ownedRoutingSnapshot, error) {
	var snapshot ownedRoutingSnapshot
	proxyURL := "http://" + proxyAddr

	inetKey, err := registry.OpenKey(registry.CURRENT_USER,
		`Software\Microsoft\Windows\CurrentVersion\Internet Settings`, registry.QUERY_VALUE)
	if errors.Is(err, registry.ErrNotExist) {
		return captureOwnedEnvironmentSnapshot(snapshot, proxyURL, caCertPath)
	}
	if err != nil {
		return snapshot, fmt.Errorf("capture browser routing before uninstall: %w", err)
	}
	pac, err := readWindowsRegistryString(inetKey, "AutoConfigURL")
	if err != nil {
		inetKey.Close()
		return snapshot, err
	}
	proxyEnable, err := readWindowsRegistryDWORD(inetKey, "ProxyEnable")
	if err != nil {
		inetKey.Close()
		return snapshot, err
	}
	proxyServer, err := readWindowsRegistryString(inetKey, "ProxyServer")
	if err != nil {
		inetKey.Close()
		return snapshot, err
	}
	proxyOverride, err := readWindowsRegistryString(inetKey, "ProxyOverride")
	inetKey.Close()
	if err != nil {
		return snapshot, err
	}
	snapshot.PAC = isOwnedPACURL(pac.value, dashboardAddr)
	snapshot.LegacyManual, _ = manualProxyOwnership(proxyEnable.value != 0, proxyServer.value, proxyAddr)
	snapshot.LegacyOverride = snapshot.LegacyManual && proxyOverride.value == "localhost;127.0.0.1;<local>"

	return captureOwnedEnvironmentSnapshot(snapshot, proxyURL, caCertPath)
}

func captureOwnedEnvironmentSnapshot(snapshot ownedRoutingSnapshot, proxyURL, caCertPath string) (ownedRoutingSnapshot, error) {
	envKey, err := registry.OpenKey(registry.CURRENT_USER, `Environment`, registry.QUERY_VALUE)
	if errors.Is(err, registry.ErrNotExist) {
		return snapshot, nil
	}
	if err != nil {
		return snapshot, fmt.Errorf("capture process routing before uninstall: %w", err)
	}
	defer envKey.Close()
	for name, target := range map[string]*bool{
		"HTTP_PROXY": &snapshot.HTTPProxy, "HTTPS_PROXY": &snapshot.HTTPSProxy,
		"NODE_EXTRA_CA_CERTS": &snapshot.NodeCA, "REQUESTS_CA_BUNDLE": &snapshot.RequestsCA,
		"SSL_CERT_FILE": &snapshot.SSLCertFile,
	} {
		value, err := readWindowsRegistryString(envKey, name)
		if err != nil {
			return snapshot, err
		}
		desired := caCertPath
		if name == "HTTP_PROXY" || name == "HTTPS_PROXY" {
			desired = proxyURL
		}
		*target = strings.EqualFold(value.value, desired)
	}
	return snapshot, nil
}

func captureOwnedCATrustSnapshot(certPath string) (ownedCATrustSnapshot, error) {
	if err := validateWindowsRuntimeOwner(); err != nil {
		return ownedCATrustSnapshot{}, err
	}
	identities, err := loadWindowsCATrustCleanupIdentities(certPath)
	if err != nil {
		return ownedCATrustSnapshot{}, err
	}
	machineRecord, machineRecordExists, err := loadWindowsMachineCATrustRecordForCurrentOwner(configDir())
	if err != nil {
		return ownedCATrustSnapshot{}, err
	}
	if machineRecordExists {
		for _, identity := range machineRecord.caIdentities() {
			if !containsCAIdentity(identities, identity) {
				identities = append(identities, identity)
			}
		}
	}

	var snapshot ownedCATrustSnapshot
	for _, identity := range identities {
		machinePresent, err := isCAIdentityInMachineRoot(identity)
		if err != nil {
			return ownedCATrustSnapshot{}, fmt.Errorf("capture LocalMachine CA trust before uninstall: %w", err)
		}
		if machinePresent {
			if !machineRecordExists || !containsCAIdentity(machineRecord.caIdentities(), identity) {
				return ownedCATrustSnapshot{}, fmt.Errorf("exact LocalMachine CA trust lacks administrator-protected WCF ownership")
			}
			snapshot.MachineRoot = append(snapshot.MachineRoot, serializeUninstallCATrustIdentity(identity))
		}
		legacyPresent, err := isCAIdentityInCurrentUserRegistryRoot(identity)
		if err != nil {
			return ownedCATrustSnapshot{}, fmt.Errorf("capture legacy CurrentUser CA trust before uninstall: %w", err)
		}
		if legacyPresent {
			snapshot.LegacyCurrentUserRoot = append(snapshot.LegacyCurrentUserRoot, serializeUninstallCATrustIdentity(identity))
		}
	}
	if machineRecordExists && len(snapshot.MachineRoot) != len(machineRecord.caIdentities()) {
		return ownedCATrustSnapshot{}, fmt.Errorf("administrator-protected WCF machine trust record does not match LocalMachine Root")
	}
	sort.Slice(snapshot.MachineRoot, func(i, j int) bool {
		return snapshot.MachineRoot[i].SHA256 < snapshot.MachineRoot[j].SHA256
	})
	sort.Slice(snapshot.LegacyCurrentUserRoot, func(i, j int) bool {
		return snapshot.LegacyCurrentUserRoot[i].SHA256 < snapshot.LegacyCurrentUserRoot[j].SHA256
	})
	if err := validateOwnedCATrustSnapshot(snapshot); err != nil {
		return ownedCATrustSnapshot{}, err
	}
	return snapshot, nil
}

func validateOwnedCATrustRollback(stateDir string, snapshot ownedCATrustSnapshot) error {
	if err := validateOwnedCATrustSnapshot(snapshot); err != nil {
		return err
	}
	for _, serialized := range snapshot.MachineRoot {
		identity := serialized.caIdentity()
		owned, err := isWindowsMachineCATrustIdentityOwned(stateDir, identity)
		if err != nil || !owned {
			return errors.Join(err, fmt.Errorf("rolled-back LocalMachine CA trust ownership is missing"))
		}
		present, err := isCAIdentityInMachineRoot(identity)
		if err != nil || !present {
			return errors.Join(err, fmt.Errorf("rolled-back LocalMachine CA trust is missing"))
		}
	}
	for _, serialized := range snapshot.LegacyCurrentUserRoot {
		present, err := isCAIdentityInCurrentUserRegistryRoot(serialized.caIdentity())
		if err != nil || !present {
			return errors.Join(err, fmt.Errorf("legacy CurrentUser CA trust changed during MSI rollback"))
		}
	}
	return nil
}

func commitOwnedCATrustForUninstall(_ string, snapshot ownedCATrustSnapshot) error {
	if err := validateOwnedCATrustSnapshot(snapshot); err != nil {
		return err
	}
	for _, serialized := range snapshot.LegacyCurrentUserRoot {
		identity := serialized.caIdentity()
		if err := deleteCAIdentityFromCurrentUserRegistryRoot(identity); err != nil {
			return fmt.Errorf("remove legacy CurrentUser CA trust: %w", err)
		}
		present, err := isCAIdentityInCurrentUserRegistryRoot(identity)
		if err != nil || present {
			return errors.Join(err, fmt.Errorf("legacy CurrentUser CA trust remained after MSI commit"))
		}
	}
	return nil
}

func clientMachineTrustFinalizationComplete(stateDir string, snapshot ownedCATrustSnapshot) (bool, error) {
	if err := validateOwnedCATrustSnapshot(snapshot); err != nil {
		return false, err
	}
	if len(snapshot.MachineRoot) == 0 {
		return true, nil
	}
	if _, exists, err := loadWindowsMachineCATrustRecordForCurrentOwner(stateDir); err != nil {
		return false, err
	} else if exists {
		return false, nil
	}
	for _, serialized := range snapshot.MachineRoot {
		present, err := isCAIdentityInMachineRoot(serialized.caIdentity())
		if err != nil {
			return false, err
		}
		if present {
			return false, nil
		}
	}
	return true, nil
}

func removeTransactionalTLSArtifacts() error {
	if err := os.RemoveAll(filepath.Join(configDir(), "ca")); err != nil {
		return fmt.Errorf("remove local CA material: %w", err)
	}
	if err := clearWindowsCATrustCleanupEvidence(); err != nil {
		return fmt.Errorf("remove per-user CA cleanup evidence: %w", err)
	}
	return nil
}

func runMSIMachineTrustAction(action string) error {
	if action == "finalize-install-root" {
		return finalizeWindowsMSIInstallRoot()
	}
	if action == "begin" || action == "recover" {
		ownerSID, exists, err := installedWindowsOwnerSID()
		if err != nil {
			return err
		}
		if !exists {
			return fmt.Errorf("Windows MSI owner is missing before machine trust cleanup")
		}
		stateDir, err := canonicalWindowsOwnerStateDir(ownerSID)
		if err != nil {
			return err
		}
		transaction, _, transactionErr := loadClientUninstallBackup(clientUninstallBackupDir(stateDir))
		if action == "recover" {
			if transactionErr == nil {
				switch transaction.Phase {
				case uninstallPhaseCommitted:
					return commitWindowsMSIMachineTrust(stateDir, ownerSID)
				case uninstallPhaseCommitStarted:
					protected, protectedExists, err := loadWindowsMachineCATrustRecordFor(ownerSID, stateDir)
					if err != nil {
						return err
					}
					expected := uninstallMachineCATrustIdentities(transaction.Trust)
					if len(expected) == 0 {
						if protectedExists {
							return fmt.Errorf("commit-started uninstall has unexpected protected machine CA trust")
						}
						return nil
					}
					if !protectedExists || protected.Phase != windowsMachineCATrustMSIPending ||
						!sameCAIdentitySet(expected, protected.caIdentities()) {
						return fmt.Errorf("commit-started uninstall does not match pending protected machine CA trust")
					}
					return nil
				}
			} else if !errors.Is(transactionErr, os.ErrNotExist) {
				return fmt.Errorf("load interrupted MSI uninstall transaction: %w", transactionErr)
			}
			return recoverInterruptedWindowsMSIMachineTrust(stateDir, ownerSID)
		}
		if transactionErr != nil {
			return fmt.Errorf("load prepared MSI uninstall transaction: %w", transactionErr)
		}
		if transaction.Phase != uninstallPhasePrepared && transaction.Phase != uninstallPhaseCommitted {
			return fmt.Errorf("MSI machine trust cleanup requires a prepared or committed uninstall transaction")
		}
		protected, protectedExists, err := loadWindowsMachineCATrustRecordFor(ownerSID, stateDir)
		if err != nil {
			return err
		}
		expected := uninstallMachineCATrustIdentities(transaction.Trust)
		if len(expected) == 0 {
			if protectedExists {
				return fmt.Errorf("protected LocalMachine CA trust changed after uninstall preparation")
			}
			return nil
		}
		if !protectedExists {
			if transaction.Phase == uninstallPhaseCommitted {
				for _, identity := range expected {
					if present, err := isCAIdentityInMachineRoot(identity); err != nil || present {
						return errors.Join(err, fmt.Errorf("committed LocalMachine CA trust is not finalized"))
					}
				}
				return nil
			}
			return fmt.Errorf("prepared LocalMachine CA trust ownership record is missing")
		}
		if !sameCAIdentitySet(expected, protected.caIdentities()) {
			return fmt.Errorf("prepared LocalMachine CA trust does not match its protected ownership record")
		}
		if transaction.Phase == uninstallPhaseCommitted && protected.Phase != windowsMachineCATrustMSIPending {
			return fmt.Errorf("committed uninstall requires pending protected machine CA trust")
		}
		return beginWindowsMSIMachineTrust(stateDir, ownerSID)
	}
	record, exists, err := loadWindowsMachineCATrustRecord()
	if err != nil {
		return err
	}
	if !exists {
		return nil
	}
	switch action {
	case "rollback":
		return rollbackWindowsMSIMachineTrust(record.StateDir, record.OwnerSID)
	case "commit":
		return commitWindowsMSIMachineTrust(record.StateDir, record.OwnerSID)
	default:
		return fmt.Errorf("invalid Windows MSI machine trust action %q", action)
	}
}

// finalizeWindowsMSIInstallRoot removes the installer-owned HKLM container only
// after all value components and protected CATrust state have committed their
// own removals. Anything unexpected is retained instead of widening ownership.
func finalizeWindowsMSIInstallRoot() error {
	elevated, err := currentWindowsProcessIsElevated()
	if err != nil {
		return err
	}
	if !elevated {
		return fmt.Errorf("finalizing the Windows MSI install registry root requires elevation")
	}
	var cleanupErrs []error
	for _, view := range []struct {
		name  string
		flags uint32
	}{
		{name: "64-bit", flags: registry.WOW64_64KEY},
		{name: "32-bit", flags: registry.WOW64_32KEY},
	} {
		if err := finalizeWindowsMSIInstallRootView(view.name, view.flags); err != nil {
			cleanupErrs = append(cleanupErrs, err)
		}
	}
	return errors.Join(cleanupErrs...)
}

func finalizeWindowsMSIInstallRootView(viewName string, viewFlags uint32) error {
	key, err := registry.OpenKey(
		registry.LOCAL_MACHINE,
		windowsWCFRegistryKey,
		registry.QUERY_VALUE|registry.ENUMERATE_SUB_KEYS|viewFlags,
	)
	if errors.Is(err, registry.ErrNotExist) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("open %s Windows MSI install registry root: %w", viewName, err)
	}
	valueNames, valuesErr := key.ReadValueNames(-1)
	subKeyNames, subKeysErr := key.ReadSubKeyNames(-1)
	closeErr := key.Close()
	if valuesErr != nil || subKeysErr != nil || closeErr != nil {
		var inspectErrs []error
		if valuesErr != nil {
			inspectErrs = append(inspectErrs, fmt.Errorf("inspect Windows MSI install registry values: %w", valuesErr))
		}
		if subKeysErr != nil {
			inspectErrs = append(inspectErrs, fmt.Errorf("inspect Windows MSI install registry subkeys: %w", subKeysErr))
		}
		if closeErr != nil {
			inspectErrs = append(inspectErrs, fmt.Errorf("close Windows MSI install registry root: %w", closeErr))
		}
		return errors.Join(inspectErrs...)
	}
	if len(valueNames) != 0 || len(subKeyNames) != 0 {
		return fmt.Errorf(
			"retain non-empty %s Windows MSI install registry root: values=%v subkeys=%v",
			viewName,
			valueNames,
			subKeyNames,
		)
	}
	software, err := registry.OpenKey(
		registry.LOCAL_MACHINE,
		`SOFTWARE`,
		registry.ALL_ACCESS|viewFlags,
	)
	if err != nil {
		return fmt.Errorf("open Windows registry software root: %w", err)
	}
	deleteErr := registry.DeleteKey(software, "WCF")
	closeErr = software.Close()
	if deleteErr != nil && !errors.Is(deleteErr, registry.ErrNotExist) {
		result := fmt.Errorf("remove empty Windows MSI install registry root: %w", deleteErr)
		if closeErr != nil {
			result = errors.Join(result, fmt.Errorf("close Windows registry software root: %w", closeErr))
		}
		return result
	}
	if closeErr != nil {
		return fmt.Errorf("close Windows registry software root: %w", closeErr)
	}
	verificationKey, err := registry.OpenKey(
		registry.LOCAL_MACHINE,
		windowsWCFRegistryKey,
		registry.QUERY_VALUE|viewFlags,
	)
	if err == nil {
		_ = verificationKey.Close()
		return fmt.Errorf("Windows MSI install registry root remained after deletion")
	}
	if !errors.Is(err, registry.ErrNotExist) {
		return fmt.Errorf("verify Windows MSI install registry root deletion: %w", err)
	}
	return nil
}

func uninstallMachineCATrustIdentities(snapshot ownedCATrustSnapshot) []caCertificateIdentity {
	identities := make([]caCertificateIdentity, 0, len(snapshot.MachineRoot))
	for _, serialized := range snapshot.MachineRoot {
		identities = append(identities, serialized.caIdentity())
	}
	return identities
}

func canonicalWindowsOwnerStateDir(ownerSID string) (string, error) {
	sid, err := windows.StringToSid(ownerSID)
	if err != nil || !strings.EqualFold(sid.String(), ownerSID) {
		return "", fmt.Errorf("Windows MSI owner SID is invalid")
	}
	key, err := registry.OpenKey(
		registry.LOCAL_MACHINE,
		`SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList\`+ownerSID,
		registry.QUERY_VALUE|registry.WOW64_64KEY,
	)
	if err != nil {
		return "", fmt.Errorf("read Windows MSI owner profile: %w", err)
	}
	defer key.Close()
	profile, valueType, err := key.GetStringValue("ProfileImagePath")
	if err != nil {
		return "", fmt.Errorf("read Windows MSI owner profile path: %w", err)
	}
	if valueType == registry.EXPAND_SZ {
		profile, err = registry.ExpandString(profile)
		if err != nil {
			return "", fmt.Errorf("expand Windows MSI owner profile path: %w", err)
		}
	}
	stateDir, err := filepath.Abs(filepath.Join(profile, "AppData", "Roaming", "WCF"))
	if err != nil {
		return "", fmt.Errorf("resolve Windows MSI owner state directory: %w", err)
	}
	if err := validateInstalledWindowsOwnerStateDir(ownerSID, stateDir); err != nil {
		return "", err
	}
	return stateDir, nil
}

func restoreOwnedRoutingSnapshot(proxyAddr, dashboardAddr, caCertPath string, snapshot ownedRoutingSnapshot) error {
	proxyURL := "http://" + proxyAddr
	pacURL := expectedPACURL(dashboardAddr)
	changed := false
	if snapshot.PAC || snapshot.LegacyManual {
		inetKey, err := registry.OpenKey(registry.CURRENT_USER,
			`Software\Microsoft\Windows\CurrentVersion\Internet Settings`, registry.QUERY_VALUE|registry.SET_VALUE)
		if err != nil {
			return fmt.Errorf("restore browser routing: %w", err)
		}
		restoreErr := func() error {
			defer inetKey.Close()
			if snapshot.PAC {
				current, err := readWindowsRegistryString(inetKey, "AutoConfigURL")
				if err != nil {
					return err
				}
				if current.value != "" && !strings.EqualFold(current.value, pacURL) {
					return fmt.Errorf("cannot restore WCF PAC because another PAC is now configured")
				}
				if err := inetKey.SetStringValue("AutoConfigURL", pacURL); err != nil {
					return err
				}
			}
			if snapshot.LegacyManual {
				currentEnable, err := readWindowsRegistryDWORD(inetKey, "ProxyEnable")
				if err != nil {
					return err
				}
				currentServer, err := readWindowsRegistryString(inetKey, "ProxyServer")
				if err != nil {
					return err
				}
				if currentEnable.value != 0 && !isOwnedManualProxy(currentServer.value, proxyAddr) {
					return fmt.Errorf("cannot restore WCF manual proxy because another proxy is now enabled")
				}
				if err := inetKey.SetStringValue("ProxyServer", proxyAddr); err != nil {
					return err
				}
				if snapshot.LegacyOverride {
					if err := inetKey.SetStringValue("ProxyOverride", "localhost;127.0.0.1;<local>"); err != nil {
						return err
					}
				}
				if err := inetKey.SetDWordValue("ProxyEnable", 1); err != nil {
					return err
				}
			}
			return nil
		}()
		if restoreErr != nil {
			return restoreErr
		}
		changed = true
	}

	values := []struct {
		name    string
		desired string
		restore bool
	}{
		{name: "HTTP_PROXY", desired: proxyURL, restore: snapshot.HTTPProxy},
		{name: "HTTPS_PROXY", desired: proxyURL, restore: snapshot.HTTPSProxy},
		{name: "NODE_EXTRA_CA_CERTS", desired: caCertPath, restore: snapshot.NodeCA},
		{name: "REQUESTS_CA_BUNDLE", desired: caCertPath, restore: snapshot.RequestsCA},
		{name: "SSL_CERT_FILE", desired: caCertPath, restore: snapshot.SSLCertFile},
	}
	needsEnvironment := false
	for _, value := range values {
		needsEnvironment = needsEnvironment || value.restore
	}
	if needsEnvironment {
		envKey, err := registry.OpenKey(registry.CURRENT_USER, `Environment`, registry.QUERY_VALUE|registry.SET_VALUE)
		if err != nil {
			return fmt.Errorf("restore process routing: %w", err)
		}
		restoreErr := func() error {
			defer envKey.Close()
			for _, value := range values {
				if !value.restore {
					continue
				}
				current, err := readWindowsRegistryString(envKey, value.name)
				if err != nil {
					return err
				}
				if current.value != "" && !strings.EqualFold(current.value, value.desired) {
					return fmt.Errorf("cannot restore %s because another value is now configured", value.name)
				}
				if err := envKey.SetStringValue(value.name, value.desired); err != nil {
					return err
				}
			}
			return nil
		}()
		if restoreErr != nil {
			return restoreErr
		}
		changed = true
	}
	if changed {
		broadcastSettingChange()
		broadcastInternetSettingChange()
	}
	return nil
}
