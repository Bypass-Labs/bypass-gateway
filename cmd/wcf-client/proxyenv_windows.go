//go:build windows

package main

import (
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"syscall"
	"unsafe"

	"golang.org/x/sys/windows/registry"
	"golang.org/x/sys/windows/svc"
)

func systemProxySupported() bool {
	isService, err := svc.IsWindowsService()
	return err == nil && !isService
}

// setSystemProxy configures the machine so new processes route AI traffic
// through WCF:
//  1. User-level HTTPS_PROXY / HTTP_PROXY env vars (Node, Python, curl, Go)
//  2. WinINET via a PAC (Chrome, Edge, IE, most Windows apps) — ONLY AI hosts
//     go through the proxy; everything else is DIRECT, so if WCF stops, general
//     browsing keeps working instead of the whole machine losing internet.
//  3. CA trust env vars so Node/Python accept the MITM cert
func setSystemProxy(proxyAddr, dashboardAddr, caCertPath string) error {
	if err := validateWindowsRuntimeOwner(); err != nil {
		return &systemProxySetupError{
			State: routingStateDeploymentBlocked, Code: "windows_user_owner_mismatch",
			Message: err.Error(), Cause: err,
		}
	}
	proxyURL := "http://" + proxyAddr
	pacURL := expectedPACURL(dashboardAddr)

	// A PAC is executable policy. Fetching and composing an arbitrary managed
	// PAC safely would require preserving its authentication, failover, DNS, and
	// return semantics. Refuse automatic setup instead of silently bypassing it
	// or reporting coverage that browsers do not have.
	inetKey, err := registry.OpenKey(registry.CURRENT_USER,
		`Software\Microsoft\Windows\CurrentVersion\Internet Settings`,
		registry.QUERY_VALUE|registry.SET_VALUE)
	if err != nil {
		return routingOperationError("opening browser proxy settings", err)
	}
	defer inetKey.Close()
	existingPAC, err := readWindowsRegistryString(inetKey, "AutoConfigURL")
	if err != nil {
		return routingOperationError("reading browser PAC settings", err)
	}
	proxyServer, err := readWindowsRegistryString(inetKey, "ProxyServer")
	if err != nil {
		return routingOperationError("reading manual browser proxy settings", err)
	}
	proxyOverride, err := readWindowsRegistryString(inetKey, "ProxyOverride")
	if err != nil {
		return routingOperationError("reading manual browser proxy bypass settings", err)
	}
	proxyEnable, err := readWindowsRegistryDWORD(inetKey, "ProxyEnable")
	if err != nil {
		return routingOperationError("reading manual browser proxy state", err)
	}
	if existingPAC.value != "" && !isOwnedPACURL(existingPAC.value, "") {
		slog.Warn("wininet_foreign_pac", "code", "foreign_pac_deployment_blocked",
			"detail", "managed PAC left unchanged; automatic WCF routing was not enabled")
		return foreignPACSetupError()
	}
	legacyManualOwned, foreignManual := manualProxyOwnership(
		proxyEnable.value != 0, proxyServer.value, proxyAddr,
	)
	if foreignManual {
		slog.Warn("wininet_foreign_manual_proxy", "code", "foreign_manual_proxy_deployment_blocked",
			"detail", "enabled manual browser proxy left unchanged; automatic WCF routing was not enabled")
		return foreignManualProxySetupError()
	}

	// --- 1. Environment variables ---
	envKey, err := registry.OpenKey(registry.CURRENT_USER, `Environment`, registry.SET_VALUE|registry.QUERY_VALUE)
	if err != nil {
		return routingOperationError("opening process proxy settings", err)
	}
	defer envKey.Close()

	envVars := map[string]string{
		"HTTPS_PROXY": proxyURL,
		"HTTP_PROXY":  proxyURL,
	}
	if caCertPath != "" {
		envVars["NODE_EXTRA_CA_CERTS"] = caCertPath
		envVars["REQUESTS_CA_BUNDLE"] = caCertPath
		envVars["SSL_CERT_FILE"] = caCertPath
	}
	previous := make(map[string]windowsRegistryString, len(envVars))
	for name := range envVars {
		value, readErr := readWindowsRegistryString(envKey, name)
		if readErr != nil {
			return routingOperationError("reading process proxy variables", readErr)
		}
		if registryEnvironmentValueConflicts(value.value, envVars[name]) {
			slog.Warn("foreign_proxy_environment", "code", "foreign_environment_deployment_blocked",
				"var", name, "detail", "existing value left unchanged; automatic WCF routing was not enabled")
			return foreignEnvironmentSetupError(name)
		}
		previous[name] = value
	}
	restoreEnvironment := func() {
		for name, old := range previous {
			restoreWindowsRegistryString(envKey, name, old)
		}
	}
	restoreInternetSettings := func() {
		restoreWindowsRegistryString(inetKey, "AutoConfigURL", existingPAC)
		restoreWindowsRegistryDWORD(inetKey, "ProxyEnable", proxyEnable)
		restoreWindowsRegistryString(inetKey, "ProxyServer", proxyServer)
		restoreWindowsRegistryString(inetKey, "ProxyOverride", proxyOverride)
	}
	for name, val := range envVars {
		if err := envKey.SetStringValue(name, val); err != nil {
			restoreEnvironment()
			return routingOperationError("setting process proxy variables", err)
		}
		slog.Info("proxy_env_set", "var", name, "value", val)
	}

	// --- 2. WinINET via PAC (browsers, WinHTTP-based apps) ---
	// Use a PAC instead of a machine-wide manual proxy so ONLY AI hosts route
	// through WCF and everything else stays DIRECT. This bounds the blast
	// radius: if WCF stops, the OS can't reach the PAC/proxy and falls back to
	// DIRECT, so general browsing survives instead of dying on a dead port.
	if err := inetKey.SetStringValue("AutoConfigURL", pacURL); err != nil {
		restoreEnvironment()
		return routingOperationError("publishing the browser PAC", err)
	}
	// Migrate only an enabled manual proxy from an older WCF version. Disabled
	// fields are inert historical state and may belong to another application.
	if legacyManualOwned {
		if err := inetKey.SetDWordValue("ProxyEnable", 0); err != nil {
			restoreEnvironment()
			restoreInternetSettings()
			return routingOperationError("disabling the legacy browser proxy", err)
		}
		if err := deleteWindowsRegistryValue(inetKey, "ProxyServer"); err != nil {
			restoreEnvironment()
			restoreInternetSettings()
			return routingOperationError("removing the legacy browser proxy", err)
		}
		if proxyOverride.value == "localhost;127.0.0.1;<local>" {
			if err := deleteWindowsRegistryValue(inetKey, "ProxyOverride"); err != nil {
				restoreEnvironment()
				restoreInternetSettings()
				return routingOperationError("removing the legacy browser proxy bypass", err)
			}
		}
	}
	slog.Info("wininet_pac_set")

	broadcastSettingChange()
	broadcastInternetSettingChange()
	return nil
}

// clearSystemProxy removes proxy settings if they point to this proxy.
func clearSystemProxy(proxyAddr, dashboardAddr, caCertPath string) error {
	proxyURL := "http://" + proxyAddr
	var cleanupErrs []error

	// --- 1. Environment variables ---
	envKey, err := registry.OpenKey(registry.CURRENT_USER, `Environment`, registry.SET_VALUE|registry.QUERY_VALUE)
	if err != nil {
		cleanupErrs = append(cleanupErrs, fmt.Errorf("open registry Environment key: %w", err))
	} else {
		defer envKey.Close()
		for _, name := range []string{"HTTPS_PROXY", "HTTP_PROXY"} {
			val, readErr := readWindowsRegistryString(envKey, name)
			if readErr != nil {
				cleanupErrs = append(cleanupErrs, fmt.Errorf("read %s: %w", name, readErr))
				continue
			}
			if strings.EqualFold(val.value, proxyURL) {
				if deleteErr := deleteWindowsRegistryValue(envKey, name); deleteErr != nil {
					cleanupErrs = append(cleanupErrs, fmt.Errorf("delete %s: %w", name, deleteErr))
				} else {
					slog.Info("proxy_env_cleared", "var", name)
				}
			}
		}
		if caCertPath != "" {
			for _, name := range []string{"NODE_EXTRA_CA_CERTS", "REQUESTS_CA_BUNDLE", "SSL_CERT_FILE"} {
				val, readErr := readWindowsRegistryString(envKey, name)
				if readErr != nil {
					cleanupErrs = append(cleanupErrs, fmt.Errorf("read %s: %w", name, readErr))
					continue
				}
				if strings.EqualFold(val.value, caCertPath) {
					if deleteErr := deleteWindowsRegistryValue(envKey, name); deleteErr != nil {
						cleanupErrs = append(cleanupErrs, fmt.Errorf("delete %s: %w", name, deleteErr))
					} else {
						slog.Info("ca_env_cleared", "var", name)
					}
				}
			}
		}
	}

	// --- 2. WinINET ---
	inetKey, err := registry.OpenKey(registry.CURRENT_USER,
		`Software\Microsoft\Windows\CurrentVersion\Internet Settings`,
		registry.SET_VALUE|registry.QUERY_VALUE)
	if err != nil {
		cleanupErrs = append(cleanupErrs, fmt.Errorf("open browser proxy settings: %w", err))
	} else {
		defer inetKey.Close()
		if val, readErr := readWindowsRegistryString(inetKey, "AutoConfigURL"); readErr != nil {
			cleanupErrs = append(cleanupErrs, fmt.Errorf("read browser PAC: %w", readErr))
		} else if isOwnedPACURL(val.value, dashboardAddr) {
			if deleteErr := deleteWindowsRegistryValue(inetKey, "AutoConfigURL"); deleteErr != nil {
				cleanupErrs = append(cleanupErrs, fmt.Errorf("delete browser PAC: %w", deleteErr))
			} else {
				slog.Info("wininet_pac_cleared")
			}
		}
		proxyEnable, enableErr := readWindowsRegistryDWORD(inetKey, "ProxyEnable")
		proxyServer, serverErr := readWindowsRegistryString(inetKey, "ProxyServer")
		if enableErr != nil || serverErr != nil {
			cleanupErrs = append(cleanupErrs, errors.Join(enableErr, serverErr))
		} else if owned, _ := manualProxyOwnership(proxyEnable.value != 0, proxyServer.value, proxyAddr); owned {
			if disableErr := inetKey.SetDWordValue("ProxyEnable", 0); disableErr != nil {
				cleanupErrs = append(cleanupErrs, fmt.Errorf("disable legacy browser proxy: %w", disableErr))
			} else if deleteErr := deleteWindowsRegistryValue(inetKey, "ProxyServer"); deleteErr != nil {
				cleanupErrs = append(cleanupErrs, fmt.Errorf("delete legacy browser proxy: %w", deleteErr))
			} else {
				if override, overrideErr := readWindowsRegistryString(inetKey, "ProxyOverride"); overrideErr != nil {
					cleanupErrs = append(cleanupErrs, overrideErr)
				} else if override.value == "localhost;127.0.0.1;<local>" {
					if deleteErr := deleteWindowsRegistryValue(inetKey, "ProxyOverride"); deleteErr != nil {
						cleanupErrs = append(cleanupErrs, fmt.Errorf("delete legacy browser proxy bypass: %w", deleteErr))
					}
				}
				slog.Info("wininet_proxy_cleared")
			}
		}
	}

	broadcastSettingChange()
	broadcastInternetSettingChange()
	return errors.Join(cleanupErrs...)
}

func inspectSystemProxy(proxyAddr, dashboardAddr string) systemProxyHealth {
	proxyURL := "http://" + proxyAddr
	envKey, err := registry.OpenKey(registry.CURRENT_USER, `Environment`, registry.QUERY_VALUE)
	if err != nil {
		return classifyRoutingCoverage(routingObservation{InspectionError: err})
	}
	defer envKey.Close()
	httpProxy, httpErr := readWindowsRegistryString(envKey, "HTTP_PROXY")
	httpsProxy, httpsErr := readWindowsRegistryString(envKey, "HTTPS_PROXY")
	if httpErr != nil || httpsErr != nil {
		return classifyRoutingCoverage(routingObservation{InspectionError: errors.Join(httpErr, httpsErr)})
	}

	inetKey, err := registry.OpenKey(registry.CURRENT_USER,
		`Software\Microsoft\Windows\CurrentVersion\Internet Settings`, registry.QUERY_VALUE)
	if err != nil {
		return classifyRoutingCoverage(routingObservation{InspectionError: err})
	}
	defer inetKey.Close()
	pacURL, _, pacErr := inetKey.GetStringValue("AutoConfigURL")
	if pacErr != nil && !errors.Is(pacErr, registry.ErrNotExist) {
		return classifyRoutingCoverage(routingObservation{InspectionError: pacErr})
	}
	observation := routingObservation{
		Targets:          1,
		EnvironmentHTTP:  strings.EqualFold(httpProxy.value, proxyURL),
		EnvironmentHTTPS: strings.EqualFold(httpsProxy.value, proxyURL),
	}
	if registryEnvironmentValueConflicts(httpProxy.value, proxyURL) {
		observation.ForeignEnvironmentValues++
	}
	if registryEnvironmentValueConflicts(httpsProxy.value, proxyURL) {
		observation.ForeignEnvironmentValues++
	}
	proxyEnable, enableErr := readWindowsRegistryDWORD(inetKey, "ProxyEnable")
	proxyServer, serverErr := readWindowsRegistryString(inetKey, "ProxyServer")
	if enableErr != nil || serverErr != nil {
		observation.InspectionError = errors.Join(enableErr, serverErr)
		return classifyRoutingCoverage(observation)
	}
	ownedManual, foreignManual := manualProxyOwnership(proxyEnable.value != 0, proxyServer.value, proxyAddr)
	if ownedManual {
		observation.OwnedEnabled = 1
	} else if foreignManual {
		observation.ForeignManualProxies = 1
	}
	if pacURL != "" {
		if isOwnedPACURL(pacURL, dashboardAddr) {
			observation.OwnedEnabled = 1
		} else if isOwnedPACURL(pacURL, "") {
			// A stale WCF PAC is incomplete coverage, but it is safe for WCF to
			// replace and must not be mislabeled as enterprise-managed policy.
		} else {
			observation.ForeignPACs = 1
		}
	}
	return classifyRoutingCoverage(observation)
}

type windowsRegistryString struct {
	value  string
	exists bool
}

type windowsRegistryDWORD struct {
	value  uint64
	exists bool
}

func readWindowsRegistryString(key registry.Key, name string) (windowsRegistryString, error) {
	value, _, err := key.GetStringValue(name)
	if errors.Is(err, registry.ErrNotExist) {
		return windowsRegistryString{}, nil
	}
	if err != nil {
		return windowsRegistryString{}, fmt.Errorf("read registry value %s: %w", name, err)
	}
	return windowsRegistryString{value: value, exists: true}, nil
}

func readWindowsRegistryDWORD(key registry.Key, name string) (windowsRegistryDWORD, error) {
	value, _, err := key.GetIntegerValue(name)
	if errors.Is(err, registry.ErrNotExist) {
		return windowsRegistryDWORD{}, nil
	}
	if err != nil {
		return windowsRegistryDWORD{}, fmt.Errorf("read registry value %s: %w", name, err)
	}
	return windowsRegistryDWORD{value: value, exists: true}, nil
}

func restoreWindowsRegistryString(key registry.Key, name string, value windowsRegistryString) {
	if value.exists {
		_ = key.SetStringValue(name, value.value)
	} else {
		_ = key.DeleteValue(name)
	}
}

func restoreWindowsRegistryDWORD(key registry.Key, name string, value windowsRegistryDWORD) {
	if value.exists {
		_ = key.SetDWordValue(name, uint32(value.value))
	} else {
		_ = key.DeleteValue(name)
	}
}

func deleteWindowsRegistryValue(key registry.Key, name string) error {
	err := key.DeleteValue(name)
	if errors.Is(err, registry.ErrNotExist) {
		return nil
	}
	return err
}

// broadcastSettingChange sends WM_SETTINGCHANGE for Environment so new
// processes pick up env var changes.
func broadcastSettingChange() {
	user32 := syscall.NewLazyDLL("user32.dll")
	sendMessageTimeout := user32.NewProc("SendMessageTimeoutW")

	env, _ := syscall.UTF16PtrFromString("Environment")
	const HWND_BROADCAST = 0xFFFF
	const WM_SETTINGCHANGE = 0x001A
	const SMTO_ABORTIFHUNG = 0x0002

	sendMessageTimeout.Call(
		uintptr(HWND_BROADCAST),
		uintptr(WM_SETTINGCHANGE),
		0,
		uintptr(unsafe.Pointer(env)),
		uintptr(SMTO_ABORTIFHUNG),
		uintptr(5000),
		0,
	)
}

// broadcastInternetSettingChange notifies WinINET consumers (browsers)
// that proxy settings changed.
func broadcastInternetSettingChange() {
	wininet := syscall.NewLazyDLL("wininet.dll")
	internetSetOption := wininet.NewProc("InternetSetOptionW")

	const INTERNET_OPTION_SETTINGS_CHANGED = 39
	const INTERNET_OPTION_REFRESH = 37

	internetSetOption.Call(0, INTERNET_OPTION_SETTINGS_CHANGED, 0, 0)
	internetSetOption.Call(0, INTERNET_OPTION_REFRESH, 0, 0)
}
