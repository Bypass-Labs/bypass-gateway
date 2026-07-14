//go:build windows

package main

import (
	"errors"
	"fmt"
	"os"
	"strings"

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

func ownedCATrustedForSnapshot(certPath string) (bool, error) {
	var certIdentity *caCertificateIdentity
	identity, err := loadCACertificateIdentity(certPath)
	if err == nil {
		certIdentity = &identity
	} else if !errors.Is(err, os.ErrNotExist) {
		return false, err
	}
	var persistedIdentity *caCertificateIdentity
	persisted, err := loadPersistedCATrustIdentity(localCATrustIdentityPath())
	if err == nil {
		persistedIdentity = &persisted
	} else if !errors.Is(err, os.ErrNotExist) {
		return false, err
	}
	identity, found, err := selectCACleanupIdentity(certIdentity, persistedIdentity)
	if err != nil || !found {
		return false, err
	}
	return isCAThumbprintTrusted(identity.SHA1)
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
